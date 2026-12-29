use std::path::PathBuf;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use clipdrift_core::{
    AccentColor, AppConfig, CredentialKind, CredentialStore, DaemonResponse, DaemonStatusSnapshot,
    LogLevel, MAX_LOG_FILE_BYTES, MAX_LOG_FILES, SecretString, ThemeMode, TransportMode,
    UiToDaemonCommand, app_data_dir, clear_log_files, compute_logs_size_bytes, log_event, logs_dir,
    parse_hotkey_binding, read_recent_logs, redact_display_path_or_url,
};
use clipdrift_crypto::{
    KDF_SALT_LEN, MasterKey, decode_kdf_salt, encode_kdf_salt, generate_kdf_salt,
};
use clipdrift_transport::{RelayTransport, SyncTransport, WebDavTransport};
use clipdrift_updater::{
    DEFAULT_UPDATE_MANIFEST_URL, check_for_updates, detect_is_installed_mode,
    download_and_verify_installer, launch_verified_installer, now_unix_secs,
    should_auto_check_now, validate_https_update_url,
};
use serde::{Deserialize, Serialize};
use tao::event_loop::EventLoopProxy;

use crate::platform::{
    OsCredentialStore, is_autostart, is_system_dark, open_folder, send_ipc, set_autostart,
    start_daemon_process,
};
use crate::rpc::{UiHostEvent, UiPushEvent, UiRpcRequest, UiRpcResponse};
use crate::uninstall::{
    detect_uninstall_mode, perform_uninstall, schedule_ui_exit, stop_daemon_gracefully,
};

pub struct UiAppState {
    pub config_path: PathBuf,
    pub initial_tab: String,
    pub config_lock: Mutex<AppConfig>,
}

impl UiAppState {
    pub fn load(initial_tab: String) -> Self {
        let config_path =
            AppConfig::default_path().unwrap_or_else(|_| PathBuf::from("config.json"));
        let mut cfg = AppConfig::load_or_default(&config_path).unwrap_or_default();
        if cfg.kdf_salt_b64.is_none() {
            cfg.kdf_salt_b64 = Some(encode_kdf_salt(&generate_kdf_salt()));
            let _ = cfg.save_atomic(&config_path);
        }
        Self {
            config_path,
            initial_tab,
            config_lock: Mutex::new(cfg),
        }
    }

    pub fn snapshot_config(&self) -> AppConfig {
        self.config_lock
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }
}

#[derive(Serialize)]
pub struct CredentialPresence {
    pub has_passphrase: bool,
    pub has_webdav_password: bool,
    pub has_relay_token: bool,
    pub key_fingerprint: Option<String>,
}

#[derive(Serialize)]
pub struct DiagnosticsPayload {
    pub daemon_online: bool,
    pub daemon: Option<DaemonStatusSnapshot>,
    pub logs_dir_display: String,
    pub logs_bytes: u64,
    pub logs_cap_bytes: u64,
    pub log_lines: Vec<String>,
    pub report_markdown: String,
}

#[derive(Serialize)]
pub struct BootstrapPayload {
    pub version: &'static str,
    pub platform: &'static str,
    pub arch: &'static str,
    pub initial_tab: String,
    pub system_dark: bool,
    pub autostart: bool,
    pub needs_onboarding: bool,
    pub default_manifest_url: &'static str,
    pub is_installed_mode: bool,
    pub uninstall_mode: &'static str,
    pub app_data_dir_display: String,
    pub auto_check_due: bool,
    pub config: AppConfig,
    pub credentials: CredentialPresence,
    pub diagnostics: DiagnosticsPayload,
}

pub fn handle_rpc_async(
    state: &UiAppState,
    req: UiRpcRequest,
    proxy: EventLoopProxy<UiHostEvent>,
) {
    let resp = dispatch_rpc(state, &req, &proxy);
    let _ = proxy.send_event(UiHostEvent::RpcReply(resp));
}

fn dispatch_rpc(
    state: &UiAppState,
    req: &UiRpcRequest,
    proxy: &EventLoopProxy<UiHostEvent>,
) -> UiRpcResponse {
    match req.action.as_str() {
        "bootstrap" => match build_bootstrap(state) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "preview_fingerprint" => {
            #[derive(Deserialize)]
            struct Req {
                passphrase: String,
            }
            let Ok(body) = serde_json::from_value::<Req>(req.payload.clone()) else {
                return UiRpcResponse::err(req.id, "参数格式错误");
            };
            let trimmed = body.passphrase.trim();
            if trimmed.is_empty() {
                return UiRpcResponse::ok(req.id, serde_json::json!({ "fingerprint": null }));
            }
            let cfg = state.snapshot_config();
            let salt = active_salt_of(&cfg);
            match MasterKey::derive(&SecretString::new(trimmed), &salt) {
                Ok(key) => {
                    UiRpcResponse::ok(req.id, serde_json::json!({ "fingerprint": key.fingerprint() }))
                }
                Err(err) => UiRpcResponse::err(req.id, err.to_string()),
            }
        }
        "test_connection" => match handle_test_connection(state, &req.payload) {
            Ok(msg) => UiRpcResponse::ok(req.id, serde_json::json!({ "message": msg })),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "save_channel" => match handle_save_channel(state, &req.payload) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "save_security_privacy" => match handle_save_security_privacy(state, &req.payload) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "save_general" => match handle_save_general(state, &req.payload) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "daemon_control" => match handle_daemon_control(state, &req.payload) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "get_diagnostics" => {
            let cfg = state.snapshot_config();
            let creds = inspect_credentials(&cfg);
            let diag = collect_diagnostics(&cfg, &creds);
            UiRpcResponse::ok(req.id, diag)
        }
        "open_logs_dir" => match logs_dir().map_err(|e| e.to_string()).and_then(|d| open_folder(&d))
        {
            Ok(()) => UiRpcResponse::ok(req.id, serde_json::json!({ "opened": true })),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "clear_logs" => match logs_dir()
            .map_err(|e| e.to_string())
            .and_then(|d| clear_log_files(&d))
        {
            Ok(freed) => {
                let cfg = state.snapshot_config();
                let creds = inspect_credentials(&cfg);
                let diag = collect_diagnostics(&cfg, &creds);
                UiRpcResponse::ok(
                    req.id,
                    serde_json::json!({
                        "freed_bytes": freed,
                        "diagnostics": diag,
                    }),
                )
            }
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "check_update" => match handle_check_update(state, &req.payload) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "save_update_prefs" => match handle_save_update_prefs(state, &req.payload) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "install_update" => match handle_install_update(&req.payload, proxy) {
            Ok(data) => UiRpcResponse::ok(req.id, data),
            Err(err) => UiRpcResponse::err(req.id, err),
        },
        "perform_uninstall" => {
            #[derive(Deserialize)]
            struct Req {
                #[serde(default)]
                remove_user_data: bool,
            }
            let body = serde_json::from_value::<Req>(req.payload.clone()).unwrap_or(Req {
                remove_user_data: false,
            });
            match perform_uninstall(body.remove_user_data, proxy) {
                Ok(data) => UiRpcResponse::ok(req.id, data),
                Err(err) => UiRpcResponse::err(req.id, err),
            }
        }
        other => UiRpcResponse::err(req.id, format!("未知 RPC 动作：{other}")),
    }
}

fn build_bootstrap(state: &UiAppState) -> Result<BootstrapPayload, String> {
    let cfg = state.snapshot_config();
    let creds = inspect_credentials(&cfg);
    let diag = collect_diagnostics(&cfg, &creds);
    let needs_onboarding = !cfg.is_channel_configured() || !creds.has_passphrase;
    let auto_check_due =
        cfg.updates.auto_check && should_auto_check_now(cfg.updates.last_check_unix_secs, now_unix_secs());
    let app_data_dir_display = app_data_dir()
        .map(|d| redact_display_path_or_url(&d.to_string_lossy()))
        .unwrap_or_else(|_| "(本地应用数据目录)".to_owned());

    Ok(BootstrapPayload {
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        initial_tab: state.initial_tab.clone(),
        system_dark: is_system_dark(),
        autostart: is_autostart(),
        needs_onboarding,
        default_manifest_url: DEFAULT_UPDATE_MANIFEST_URL,
        is_installed_mode: detect_is_installed_mode(),
        uninstall_mode: detect_uninstall_mode(),
        app_data_dir_display,
        auto_check_due,
        config: cfg,
        credentials: creds,
        diagnostics: diag,
    })
}

fn inspect_credentials(cfg: &AppConfig) -> CredentialPresence {
    let store = OsCredentialStore::new();
    let pass = store
        .get_secret(CredentialKind::SyncPassphrase)
        .ok()
        .flatten();
    let has_webdav = store
        .get_secret(CredentialKind::WebDavPassword)
        .ok()
        .flatten()
        .is_some();
    let has_relay = store
        .get_secret(CredentialKind::RelayToken)
        .ok()
        .flatten()
        .is_some();

    let salt = active_salt_of(cfg);
    let key_fingerprint = pass
        .as_ref()
        .and_then(|p| MasterKey::derive(p, &salt).ok())
        .map(|k| k.fingerprint().to_owned());

    CredentialPresence {
        has_passphrase: pass.is_some(),
        has_webdav_password: has_webdav,
        has_relay_token: has_relay,
        key_fingerprint,
    }
}

fn active_salt_of(cfg: &AppConfig) -> [u8; KDF_SALT_LEN] {
    cfg.kdf_salt_b64
        .as_deref()
        .and_then(|s| decode_kdf_salt(s).ok())
        .unwrap_or([0xCD; KDF_SALT_LEN])
}

#[derive(Deserialize)]
struct ChannelFormPayload {
    mode: TransportMode,
    #[serde(default)]
    webdav_url: String,
    #[serde(default)]
    webdav_username: String,
    #[serde(default = "default_poll")]
    webdav_poll_secs: u64,
    #[serde(default)]
    webdav_password: String,
    #[serde(default)]
    relay_url: String,
    #[serde(default)]
    relay_room: String,
    #[serde(default)]
    relay_token: String,
    #[serde(default)]
    sync_passphrase: String,
}

fn default_poll() -> u64 {
    5
}

fn handle_test_connection(_state: &UiAppState, payload: &serde_json::Value) -> Result<String, String> {
    let form: ChannelFormPayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    let store = OsCredentialStore::new();

    match form.mode {
        TransportMode::WebDav => {
            let url = form.webdav_url.trim();
            if url.is_empty() {
                return Err("请先填写 WebDAV 同步目录地址（例如 https://dav.jianguoyun.com/dav/ClipDrift/）".to_owned());
            }
            let secret = if !form.webdav_password.is_empty() {
                SecretString::new(form.webdav_password)
            } else {
                store
                    .get_secret(CredentialKind::WebDavPassword)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "请填写 WebDAV 应用密码（密码库中尚无已保存密码）".to_owned())?
            };
            let transport =
                WebDavTransport::new(url, form.webdav_username.trim(), secret, "ui-probe")
                    .map_err(|e| e.to_string())?;
            transport.test_connection().map_err(|e| e.to_string())
        }
        TransportMode::Relay => {
            let url = form.relay_url.trim();
            if url.is_empty() {
                return Err("请先填写自建中继服务地址（例如 https://relay.example.com）".to_owned());
            }
            let room = if form.relay_room.trim().is_empty() {
                "main"
            } else {
                form.relay_room.trim()
            };
            let secret = if !form.relay_token.is_empty() {
                SecretString::new(form.relay_token)
            } else {
                store
                    .get_secret(CredentialKind::RelayToken)
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "请填写 Relay 访问令牌（凭据库中尚无已保存令牌）".to_owned())?
            };
            let transport = RelayTransport::new(url, room, secret, "ui-probe", 30)
                .map_err(|e| e.to_string())?;
            transport.test_connection().map_err(|e| e.to_string())
        }
    }
}

fn handle_save_channel(
    state: &UiAppState,
    payload: &serde_json::Value,
) -> Result<BootstrapPayload, String> {
    let form: ChannelFormPayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    let store = OsCredentialStore::new();

    match form.mode {
        TransportMode::WebDav => {
            if form.webdav_url.trim().is_empty() {
                return Err("WebDAV 同步目录地址不能为空".to_owned());
            }
            let has_existing = store
                .get_secret(CredentialKind::WebDavPassword)
                .map_err(|e| e.to_string())?
                .is_some();
            if form.webdav_password.is_empty() && !has_existing {
                return Err("首次启用 WebDAV 通道请填写应用密码".to_owned());
            }
            if !form.webdav_password.is_empty() {
                store
                    .set_secret(
                        CredentialKind::WebDavPassword,
                        &SecretString::new(form.webdav_password),
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
        TransportMode::Relay => {
            if form.relay_url.trim().is_empty() {
                return Err("自建中继服务地址不能为空".to_owned());
            }
            let has_existing = store
                .get_secret(CredentialKind::RelayToken)
                .map_err(|e| e.to_string())?
                .is_some();
            if form.relay_token.is_empty() && !has_existing {
                return Err("首次启用自建中继通道请填写访问令牌 Token".to_owned());
            }
            if !form.relay_token.is_empty() {
                store
                    .set_secret(
                        CredentialKind::RelayToken,
                        &SecretString::new(form.relay_token),
                    )
                    .map_err(|e| e.to_string())?;
            }
        }
    }

    if !form.sync_passphrase.trim().is_empty() {
        store
            .set_secret(
                CredentialKind::SyncPassphrase,
                &SecretString::new(form.sync_passphrase.trim()),
            )
            .map_err(|e| e.to_string())?;
    }

    {
        let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.mode = form.mode;
        if !form.webdav_url.trim().is_empty() || form.mode == TransportMode::WebDav {
            guard.webdav.endpoint_url = form.webdav_url.trim().to_owned();
            guard.webdav.username = form.webdav_username.trim().to_owned();
            guard.webdav.poll_interval_secs = form.webdav_poll_secs.clamp(2, 300);
        }
        if !form.relay_url.trim().is_empty() || form.mode == TransportMode::Relay {
            guard.relay.endpoint_url = form.relay_url.trim().to_owned();
            guard.relay.room_id = if form.relay_room.trim().is_empty() {
                "main".to_owned()
            } else {
                form.relay_room.trim().to_owned()
            };
        }
        guard
            .save_atomic(&state.config_path)
            .map_err(|e| e.to_string())?;
    }

    log_event(
        "clipdrift-ui",
        LogLevel::Info,
        &format!("已保存同步通道配置（模式：{:?}）", form.mode),
    );
    notify_or_autostart_daemon();
    build_bootstrap(state)
}

#[derive(Deserialize)]
struct SecurityPrivacyPayload {
    #[serde(default)]
    passphrase: String,
    max_text_kib: usize,
    max_image_mib: usize,
    #[serde(default)]
    pause_hotkey: String,
    #[serde(default)]
    excluded_apps: Vec<String>,
}

fn handle_save_security_privacy(
    state: &UiAppState,
    payload: &serde_json::Value,
) -> Result<BootstrapPayload, String> {
    let form: SecurityPrivacyPayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;

    let hotkey_trimmed = form.pause_hotkey.trim();
    if !hotkey_trimmed.is_empty() {
        parse_hotkey_binding(hotkey_trimmed)?;
    }

    let store = OsCredentialStore::new();
    let has_existing_pass = store
        .get_secret(CredentialKind::SyncPassphrase)
        .map_err(|e| e.to_string())?
        .is_some();

    if form.passphrase.trim().is_empty() && !has_existing_pass {
        return Err("请先设置端到端加密同步口令，多台设备输入相同口令即可互通".to_owned());
    }
    if !form.passphrase.trim().is_empty() {
        store
            .set_secret(
                CredentialKind::SyncPassphrase,
                &SecretString::new(form.passphrase.trim()),
            )
            .map_err(|e| e.to_string())?;
    }

    let max_text_bytes = form.max_text_kib.clamp(16, 4096) * 1024;
    let max_image_bytes = form.max_image_mib.clamp(1, 50) * 1024 * 1024;
    let cleaned_apps: Vec<String> = form
        .excluded_apps
        .into_iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();

    {
        let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.privacy.max_text_bytes = max_text_bytes;
        guard.privacy.max_image_bytes = max_image_bytes;
        guard.privacy.excluded_apps = cleaned_apps;
        guard.pause_hotkey = hotkey_trimmed.to_owned();
        guard
            .save_atomic(&state.config_path)
            .map_err(|e| e.to_string())?;
    }

    log_event(
        "clipdrift-ui",
        LogLevel::Info,
        "已更新端到端加密与隐私护栏设置",
    );
    notify_or_autostart_daemon();
    build_bootstrap(state)
}

#[derive(Deserialize)]
struct GeneralPayload {
    device_name: String,
    theme: ThemeMode,
    accent: AccentColor,
    autostart: bool,
}

fn handle_save_general(
    state: &UiAppState,
    payload: &serde_json::Value,
) -> Result<BootstrapPayload, String> {
    let form: GeneralPayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    let name = form.device_name.trim();
    if name.is_empty() {
        return Err("本机设备名称不能为空".to_owned());
    }

    if form.autostart != is_autostart() {
        set_autostart(form.autostart)?;
    }

    {
        let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.device_name = name.to_owned();
        guard.theme = form.theme;
        guard.accent = form.accent;
        guard
            .save_atomic(&state.config_path)
            .map_err(|e| e.to_string())?;
    }

    let _ = send_ipc(&UiToDaemonCommand::ReloadConfig, Duration::from_secs(2));
    build_bootstrap(state)
}

#[derive(Deserialize)]
struct CheckUpdatePayload {
    #[serde(default)]
    manifest_url: String,
}

fn handle_check_update(
    state: &UiAppState,
    payload: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    let req: CheckUpdatePayload =
        serde_json::from_value(payload.clone()).unwrap_or(CheckUpdatePayload {
            manifest_url: String::new(),
        });
    let saved_url = state.snapshot_config().updates.custom_manifest_url;
    let raw_url = if !req.manifest_url.trim().is_empty() {
        req.manifest_url
    } else {
        saved_url
    };

    let result = check_for_updates(&raw_url, env!("CARGO_PKG_VERSION")).map_err(|e| e.message)?;
    let checked_at = now_unix_secs();

    {
        let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.updates.last_check_unix_secs = checked_at;
        let _ = guard.save_atomic(&state.config_path);
    }

    if result.update_available {
        log_event(
            "clipdrift-ui",
            LogLevel::Info,
            &format!(
                "检测到新版本 v{}（当前 v{}）",
                result.latest_version, result.current_version
            ),
        );
    }

    Ok(serde_json::json!({
        "result": result,
        "last_check_unix_secs": checked_at,
    }))
}

#[derive(Deserialize)]
struct UpdatePrefsPayload {
    auto_check: bool,
    #[serde(default)]
    custom_manifest_url: String,
}

fn handle_save_update_prefs(
    state: &UiAppState,
    payload: &serde_json::Value,
) -> Result<BootstrapPayload, String> {
    let form: UpdatePrefsPayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    let trimmed_url = form.custom_manifest_url.trim();
    if !trimmed_url.is_empty() {
        validate_https_update_url(trimmed_url).map_err(|e| e.message)?;
    }

    {
        let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
        guard.updates.auto_check = form.auto_check;
        guard.updates.custom_manifest_url = trimmed_url.to_owned();
        guard
            .save_atomic(&state.config_path)
            .map_err(|e| e.to_string())?;
    }

    log_event(
        "clipdrift-ui",
        LogLevel::Info,
        &format!(
            "已保存远程更新偏好（24h自动检查={}, 自定义镜像={}）",
            form.auto_check,
            !trimmed_url.is_empty()
        ),
    );
    build_bootstrap(state)
}

#[derive(Deserialize)]
struct InstallUpdatePayload {
    installer_url: String,
    expected_sha256: String,
    version: String,
    #[serde(default = "default_true")]
    silent: bool,
}

fn default_true() -> bool {
    true
}

fn handle_install_update(
    payload: &serde_json::Value,
    proxy: &EventLoopProxy<UiHostEvent>,
) -> Result<serde_json::Value, String> {
    let req: InstallUpdatePayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;
    let updates_dir = app_data_dir()
        .map_err(|e| e.to_string())?
        .join("updates");

    let _ = proxy.send_event(UiHostEvent::Push(UiPushEvent::UpdateProgress {
        stage: "downloading".to_owned(),
        downloaded_bytes: 0,
        total_bytes: None,
        percent: Some(0),
        message: "正在连接下载服务器并准备流式 SHA-256 校验...".to_owned(),
    }));

    let mut last_emit = Instant::now();
    let mut last_pct: Option<u8> = None;

    let verified_path = download_and_verify_installer(
        &req.installer_url,
        &req.expected_sha256,
        &req.version,
        &updates_dir,
        |downloaded, total| {
            let pct = total
                .filter(|&t| t > 0)
                .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8);
            let should_emit = last_emit.elapsed() >= Duration::from_millis(120)
                || pct != last_pct
                || total.is_some_and(|t| downloaded >= t);
            if should_emit {
                last_emit = Instant::now();
                last_pct = pct;
                let _ = proxy.send_event(UiHostEvent::Push(UiPushEvent::UpdateProgress {
                    stage: "downloading".to_owned(),
                    downloaded_bytes: downloaded,
                    total_bytes: total,
                    percent: pct,
                    message: match pct {
                        Some(p) => format!("正在下载安装包（{p}%）并实时校验 SHA-256..."),
                        None => "正在流式下载安装包并实时校验 SHA-256...".to_owned(),
                    },
                }));
            }
        },
    )
    .map_err(|e| e.message)?;

    let _ = proxy.send_event(UiHostEvent::Push(UiPushEvent::UpdateProgress {
        stage: "launching".to_owned(),
        downloaded_bytes: 1,
        total_bytes: Some(1),
        percent: Some(100),
        message: "SHA-256 指纹核验通过，正在停止后台守护并拉起安装程序...".to_owned(),
    }));

    log_event(
        "clipdrift-ui",
        LogLevel::Info,
        &format!("新版 v{} 安装包 SHA-256 核验通过，准备升级安装", req.version),
    );

    stop_daemon_gracefully();
    launch_verified_installer(&verified_path, req.silent).map_err(|e| e.message)?;

    let (exit_delay_ms, message) = if cfg!(target_os = "macos") {
        (
            1200,
            "SHA-256 核验通过并已打开 .dmg 安装镜像，后台守护已停止；请将新版 ClipDrift 拖入「应用程序」替换，当前窗口即将自动关闭。",
        )
    } else if req.silent {
        (
            350,
            "SHA-256 核验通过，已启动静默覆盖安装程序；升级完成后将自动重新打开设置中心...",
        )
    } else {
        (
            350,
            "SHA-256 核验通过，已启动 Windows 安装向导，设置窗口即将自动关闭以释放文件占用...",
        )
    };
    schedule_ui_exit(proxy, exit_delay_ms);

    Ok(serde_json::json!({
        "launched": true,
        "message": message,
    }))
}

#[derive(Deserialize)]
struct DaemonControlPayload {
    op: String,
}

fn handle_daemon_control(
    state: &UiAppState,
    payload: &serde_json::Value,
) -> Result<BootstrapPayload, String> {
    let req: DaemonControlPayload =
        serde_json::from_value(payload.clone()).map_err(|e| format!("参数解析失败：{e}"))?;

    match req.op.as_str() {
        "start" => {
            start_daemon_process()?;
            // 稍等守护完成本地 IPC Socket / 命名管道绑定
            for _ in 0..15 {
                thread::sleep(Duration::from_millis(80));
                if send_ipc(&UiToDaemonCommand::Ping, Duration::from_millis(400)).is_ok() {
                    break;
                }
            }
        }
        "pause" => {
            let _ = send_ipc(
                &UiToDaemonCommand::SetPaused { paused: true },
                Duration::from_secs(2),
            )?;
            let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
            guard.paused = true;
        }
        "resume" => {
            let _ = send_ipc(
                &UiToDaemonCommand::SetPaused { paused: false },
                Duration::from_secs(2),
            )?;
            let mut guard = state.config_lock.lock().unwrap_or_else(|p| p.into_inner());
            guard.paused = false;
        }
        "pull_now" => {
            let _ = send_ipc(&UiToDaemonCommand::PullNow, Duration::from_secs(2))?;
        }
        other => return Err(format!("不支持的守护操作：{other}")),
    }

    build_bootstrap(state)
}

fn notify_or_autostart_daemon() {
    if send_ipc(&UiToDaemonCommand::ReloadConfig, Duration::from_secs(2)).is_err() {
        let _ = start_daemon_process();
        for _ in 0..12 {
            thread::sleep(Duration::from_millis(80));
            if send_ipc(&UiToDaemonCommand::Ping, Duration::from_millis(300)).is_ok() {
                break;
            }
        }
    }
}

fn collect_diagnostics(cfg: &AppConfig, creds: &CredentialPresence) -> DiagnosticsPayload {
    let daemon = match send_ipc(&UiToDaemonCommand::GetStatus, Duration::from_millis(1200)) {
        Ok(DaemonResponse::Status { snapshot }) => Some(*snapshot),
        _ => None,
    };
    let daemon_online = daemon.is_some();

    let (logs_dir_display, logs_bytes, log_lines) = match logs_dir() {
        Ok(dir) => {
            let display = redact_display_path_or_url(&dir.to_string_lossy());
            let bytes = compute_logs_size_bytes(&dir);
            let lines = read_recent_logs(&dir, 80);
            (display, bytes, lines)
        }
        Err(_) => ("(未定位到日志目录)".to_owned(), 0, Vec::new()),
    };

    let logs_cap_bytes = MAX_LOG_FILE_BYTES * (MAX_LOG_FILES as u64);
    let report_markdown = build_diagnostic_markdown(
        cfg,
        creds,
        daemon.as_ref(),
        &logs_dir_display,
        logs_bytes,
        logs_cap_bytes,
        &log_lines,
    );

    DiagnosticsPayload {
        daemon_online,
        daemon,
        logs_dir_display,
        logs_bytes,
        logs_cap_bytes,
        log_lines,
        report_markdown,
    }
}

fn build_diagnostic_markdown(
    cfg: &AppConfig,
    creds: &CredentialPresence,
    daemon: Option<&DaemonStatusSnapshot>,
    logs_dir_display: &str,
    logs_bytes: u64,
    logs_cap_bytes: u64,
    log_lines: &[String],
) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("### ClipDrift 脱敏诊断快照\n\n");
    out.push_str(&format!(
        "- **版本 / 平台**：`v{}` (`{}/{}`)\n",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    ));

    match daemon {
        Some(d) => {
            let mem_bytes = d.memory_bytes.unwrap_or(d.rss_bytes);
            out.push_str(&format!(
                "- **后台守护状态**：在线 (`PID {}` · `{}` · 独占内存 `{:.2} MiB` / 含共享库 RSS `{:.2} MiB`)\n",
                d.pid,
                d.status_text,
                mem_bytes as f64 / (1024.0 * 1024.0),
                d.rss_bytes as f64 / (1024.0 * 1024.0)
            ));
        }
        None => {
            out.push_str("- **后台守护状态**：离线（`clipdriftd` 当前未运行）\n");
        }
    }

    let endpoint_redacted = match cfg.mode {
        TransportMode::WebDav => redact_display_path_or_url(&cfg.webdav.endpoint_url),
        TransportMode::Relay => redact_display_path_or_url(&cfg.relay.endpoint_url),
    };
    out.push_str(&format!(
        "- **同步模式**：`{:?}`（端点：`{}`，轮询/心跳：`{}s`）\n",
        cfg.mode,
        if endpoint_redacted.is_empty() {
            "未配置"
        } else {
            &endpoint_redacted
        },
        match cfg.mode {
            TransportMode::WebDav => cfg.webdav.poll_interval_secs,
            TransportMode::Relay => cfg.relay.heartbeat_secs,
        }
    ));

    out.push_str(&format!(
        "- **端到端加密口令**：{}（核对短指纹：`{}`）\n",
        if creds.has_passphrase { "已就绪" } else { "未设置" },
        creds.key_fingerprint.as_deref().unwrap_or("N/A")
    ));
    out.push_str(&format!(
        "- **体积上限与排除应用**：文本 `{} KiB` / PNG 图片 `{} MiB` / 排除应用 `{} 项`\n",
        cfg.privacy.max_text_bytes / 1024,
        cfg.privacy.max_image_bytes / (1024 * 1024),
        cfg.privacy.excluded_apps.len()
    ));
    out.push_str(&format!(
        "- **滚动日志目录**：`{}`（`{:.1} KiB` / `{:.1} MiB` 封顶，已自动脱敏）\n\n",
        logs_dir_display,
        logs_bytes as f64 / 1024.0,
        logs_cap_bytes as f64 / (1024.0 * 1024.0)
    ));

    out.push_str("#### 最近脱敏日志（最新在前）\n\n```text\n");
    if log_lines.is_empty() {
        out.push_str("(暂无持久化告警或状态变更日志)\n");
    } else {
        for line in log_lines.iter().take(30) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("```\n");
    out
}
