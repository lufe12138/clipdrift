use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clipdrift_core::{
    AccentColor, AppConfig, ConnectionHealth, CredentialKind, CredentialStore,
    DaemonStatusSnapshot, DriftEngine, EnvelopeMeta, LocalDecision, LogLevel, PayloadKind,
    RemoteMetaDecision, SecretString, SkipReason, SyncDirection, SyncEventSummary, ThemeMode,
    TransportMode, log_event, now_unix_ms,
};
use clipdrift_crypto::{
    KDF_SALT_LEN, KeyCache, decode_kdf_salt, decrypt_envelope, encode_kdf_salt, encrypt_payload,
    generate_kdf_salt,
};
use clipdrift_transport::{
    BackoffTracker, PollHeadResult, RelayPushEvent, RelaySubscriber, RelayTransport, SyncTransport,
    TransportError, WebDavTransport,
};

use crate::platform::{
    OsCredentialStore, TrayViewModel, notify_sync_state_changed, query_memory, read_clipboard,
    release_unused_memory, write_clipboard,
};

const MAX_RECENT_EVENTS: usize = 20;

/// 主循环发往后台同步工作线程的控制信号。
#[derive(Debug)]
pub enum WorkerSignal {
    LocalClipboardChanged,
    ReloadConfig,
    SetPaused(bool),
    PullNow,
    SleepOrLockChanged(bool),
    Shutdown,
}

/// 跨线程共享的轻量脱敏运行态（供托盘菜单与 IPC `GetStatus` 零阻塞读取）。
#[derive(Debug, Clone)]
pub struct SharedDaemonState {
    pub mode: TransportMode,
    pub health: ConnectionHealth,
    pub status_text: String,
    pub paused: bool,
    pub theme: ThemeMode,
    pub accent: AccentColor,
    pub key_fingerprint: Option<String>,
    pub latest_summary_label: Option<String>,
    pub recent_events: VecDeque<SyncEventSummary>,
}

impl SharedDaemonState {
    pub fn from_initial_config(cfg: &AppConfig) -> Self {
        let (health, status_text) = if cfg.paused {
            (ConnectionHealth::Paused, "同步已暂停".to_owned())
        } else {
            (ConnectionHealth::Connecting, "正在初始化同步通道...".to_owned())
        };
        Self {
            mode: cfg.mode,
            health,
            status_text,
            paused: cfg.paused,
            theme: cfg.theme,
            accent: cfg.accent,
            key_fingerprint: None,
            latest_summary_label: None,
            recent_events: VecDeque::with_capacity(MAX_RECENT_EVENTS),
        }
    }

    pub fn to_tray_view_model(&self) -> TrayViewModel {
        let mem = query_memory();
        let mem_bytes = mem.private_bytes.unwrap_or(mem.rss_bytes);
        let memory_badge = if mem_bytes > 0 {
            format!("{:.1} MB", mem_bytes as f64 / (1024.0 * 1024.0))
        } else {
            String::new()
        };
        let latest_summary = self
            .latest_summary_label
            .clone()
            .unwrap_or_else(|| "最近：暂无同步记录".to_owned());

        TrayViewModel {
            status_label: self.status_text.clone(),
            memory_badge,
            version_label: format!("v{}", env!("CARGO_PKG_VERSION")),
            latest_summary,
            health: self.health,
            is_paused: self.paused,
            theme: self.theme,
            accent: self.accent,
        }
    }

    pub fn to_ipc_snapshot(&self) -> DaemonStatusSnapshot {
        let mem = query_memory();
        DaemonStatusSnapshot {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
            mode: self.mode,
            health: self.health,
            status_text: self.status_text.clone(),
            paused: self.paused,
            key_fingerprint: self.key_fingerprint.clone(),
            memory_bytes: mem.private_bytes,
            rss_bytes: mem.rss_bytes,
            latest_summary_label: self.latest_summary_label.clone(),
            recent_events: self.recent_events.iter().cloned().collect(),
        }
    }
}

pub struct SyncWorkerHandle {
    tx: Sender<WorkerSignal>,
    join: Option<JoinHandle<()>>,
}

impl SyncWorkerHandle {
    pub fn spawn(
        config_path: PathBuf,
        initial_config: AppConfig,
        shared: Arc<RwLock<SharedDaemonState>>,
    ) -> Self {
        let (tx, rx) = mpsc::channel();
        let join = thread::Builder::new()
            .name("clipdrift-sync-worker".to_owned())
            .spawn(move || {
                let mut worker = SyncWorker::new(config_path, initial_config, shared);
                worker.run_loop(rx);
            })
            .expect("spawn clipdrift sync worker");

        Self {
            tx,
            join: Some(join),
        }
    }

    pub fn send(&self, sig: WorkerSignal) {
        let _ = self.tx.send(sig);
    }

    pub fn shutdown(&mut self) {
        let _ = self.tx.send(WorkerSignal::Shutdown);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for SyncWorkerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

enum ActiveBackend {
    Unconfigured { reason: String },
    WebDav {
        transport: WebDavTransport,
        poll_interval: Duration,
        next_poll: Instant,
        last_etag: Option<String>,
    },
    Relay {
        transport: RelayTransport,
        _subscriber: RelaySubscriber,
        push_rx: Receiver<RelayPushEvent>,
    },
}

struct SyncWorker {
    config_path: PathBuf,
    config: AppConfig,
    shared: Arc<RwLock<SharedDaemonState>>,
    passphrase: Option<SecretString>,
    active_salt: [u8; KDF_SALT_LEN],
    key_cache: KeyCache,
    engine: DriftEngine,
    backoff: BackoffTracker,
    asleep_or_locked: bool,
    initial_memory_trimmed: bool,
    backend: ActiveBackend,
}

impl SyncWorker {
    fn new(
        config_path: PathBuf,
        mut config: AppConfig,
        shared: Arc<RwLock<SharedDaemonState>>,
    ) -> Self {
        let active_salt = ensure_config_salt(&mut config, &config_path);
        let mut engine = DriftEngine::new(config.device_id.clone(), config.privacy.clone());
        engine.set_paused(config.paused);

        // 启动时静默登记当前本机剪贴板为初始基线，防止启动瞬间把旧剪贴板误推覆盖另一台设备
        if let Ok(snap) = read_clipboard()
            && let Some(payload) = snap.payload
        {
            engine.record_local_uploaded(payload.fingerprint());
        }

        let mut worker = Self {
            config_path,
            config,
            shared,
            passphrase: None,
            active_salt,
            key_cache: KeyCache::new(),
            engine,
            backoff: BackoffTracker::new(),
            asleep_or_locked: false,
            initial_memory_trimmed: false,
            backend: ActiveBackend::Unconfigured {
                reason: "正在初始化...".to_owned(),
            },
        };
        worker.rebuild_backend();
        worker
    }

    fn run_loop(&mut self, rx: Receiver<WorkerSignal>) {
        loop {
            let wait_timeout = self.compute_wait_timeout();
            match rx.recv_timeout(wait_timeout) {
                Ok(sig) => {
                    if !self.handle_signal(sig, &rx) {
                        break;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }

            self.pump_backend_events();
        }
        log_event("clipdriftd", LogLevel::Info, "同步工作线程已优雅停止");
    }

    fn compute_wait_timeout(&self) -> Duration {
        if self.config.paused || self.asleep_or_locked {
            return Duration::from_secs(2);
        }
        match &self.backend {
            ActiveBackend::Unconfigured { .. } => Duration::from_secs(5),
            ActiveBackend::Relay { .. } => Duration::from_millis(120),
            ActiveBackend::WebDav { next_poll, .. } => next_poll
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(1)),
        }
    }

    fn handle_signal(&mut self, first: WorkerSignal, rx: &Receiver<WorkerSignal>) -> bool {
        let mut pending_clip_change = false;
        let mut pending_pull = false;
        let mut pending_reload = false;

        let mut current = Some(first);
        while let Some(sig) = current {
            match sig {
                WorkerSignal::Shutdown => return false,
                WorkerSignal::LocalClipboardChanged => pending_clip_change = true,
                WorkerSignal::PullNow => pending_pull = true,
                WorkerSignal::ReloadConfig => pending_reload = true,
                WorkerSignal::SetPaused(paused) => {
                    self.config.paused = paused;
                    self.engine.set_paused(paused);
                    if paused {
                        self.publish_status(ConnectionHealth::Paused, "同步已暂停");
                        log_event("clipdriftd", LogLevel::Info, "用户已暂停剪贴板同步");
                    } else {
                        log_event("clipdriftd", LogLevel::Info, "用户已恢复剪贴板同步");
                        self.backoff.reset();
                        pending_pull = true;
                        self.refresh_status_after_resume();
                    }
                }
                WorkerSignal::SleepOrLockChanged(asleep) => {
                    self.asleep_or_locked = asleep;
                    if !asleep && !self.config.paused {
                        pending_pull = true;
                    }
                }
            }
            current = rx.try_recv().ok();
        }

        if pending_reload {
            self.reload_from_disk();
        }
        if pending_clip_change && !self.config.paused {
            self.handle_local_clipboard_change();
        }
        if pending_pull && !self.config.paused {
            self.backoff.reset();
            self.poll_active_backend_once();
        }
        true
    }

    fn reload_from_disk(&mut self) {
        match AppConfig::load_or_default(&self.config_path) {
            Ok(mut fresh) => {
                self.active_salt = ensure_config_salt(&mut fresh, &self.config_path);
                self.engine = DriftEngine::new(fresh.device_id.clone(), fresh.privacy.clone());
                self.engine.set_paused(fresh.paused);
                if let Ok(snap) = read_clipboard()
                    && let Some(payload) = snap.payload
                {
                    self.engine.record_local_uploaded(payload.fingerprint());
                }
                self.config = fresh;
                self.key_cache.clear();
                self.backoff.reset();
                self.initial_memory_trimmed = false;
                self.rebuild_backend();
                log_event(
                    "clipdriftd",
                    LogLevel::Info,
                    &format!("已热重载配置与系统凭据（模式：{:?}）", self.config.mode),
                );
            }
            Err(err) => {
                log_event(
                    "clipdriftd",
                    LogLevel::Error,
                    &format!("热重载配置失败：{err}"),
                );
            }
        }
    }

    fn rebuild_backend(&mut self) {
        let store = OsCredentialStore::new();
        self.passphrase = store
            .get_secret(CredentialKind::SyncPassphrase)
            .ok()
            .flatten();

        let key_fp = self
            .passphrase
            .as_ref()
            .and_then(|p| self.key_cache.get_or_derive(p, &self.active_salt).ok())
            .map(|k| k.fingerprint().to_owned());
        // Argon2id 密钥派生瞬时借用 64 MiB，完成后立刻通知系统分配器回收空闲堆页
        if key_fp.is_some() {
            release_unused_memory();
        }

        {
            let mut guard = self.shared.write().unwrap_or_else(|p| p.into_inner());
            guard.mode = self.config.mode;
            guard.paused = self.config.paused;
            guard.theme = self.config.theme;
            guard.accent = self.config.accent;
            guard.key_fingerprint = key_fp;
        }

        if self.passphrase.is_none() {
            self.backend = ActiveBackend::Unconfigured {
                reason: "待设置端到端加密口令".to_owned(),
            };
            self.publish_status(
                if self.config.paused {
                    ConnectionHealth::Paused
                } else {
                    ConnectionHealth::NeedsAttention
                },
                if self.config.paused {
                    "同步已暂停"
                } else {
                    "待设置加密口令"
                },
            );
            return;
        }

        match self.config.mode {
            TransportMode::WebDav => {
                if self.config.webdav.endpoint_url.trim().is_empty() {
                    self.backend = ActiveBackend::Unconfigured {
                        reason: "待配置 WebDAV 地址".to_owned(),
                    };
                    self.publish_status(ConnectionHealth::NeedsAttention, "待配置 WebDAV 通道");
                    return;
                }
                let Some(password) = store
                    .get_secret(CredentialKind::WebDavPassword)
                    .ok()
                    .flatten()
                else {
                    self.backend = ActiveBackend::Unconfigured {
                        reason: "待设置 WebDAV 密码".to_owned(),
                    };
                    self.publish_status(ConnectionHealth::NeedsAttention, "待设置 WebDAV 密码");
                    return;
                };

                match build_webdav_transport(&self.config, password) {
                    Ok(transport) => {
                        let poll_interval = Duration::from_secs(
                            self.config.webdav.poll_interval_secs.clamp(2, 300),
                        );
                        self.backend = ActiveBackend::WebDav {
                            transport,
                            poll_interval,
                            next_poll: Instant::now(),
                            last_etag: None,
                        };
                        if self.config.paused {
                            self.publish_status(ConnectionHealth::Paused, "同步已暂停");
                        } else {
                            self.publish_status(ConnectionHealth::Connecting, "WebDAV 就绪探测中...");
                        }
                    }
                    Err(err) => {
                        log_event("clipdriftd", LogLevel::Error, &err);
                        self.backend = ActiveBackend::Unconfigured {
                            reason: err.clone(),
                        };
                        self.publish_status(ConnectionHealth::NeedsAttention, "WebDAV 地址无效");
                    }
                }
            }
            TransportMode::Relay => {
                if self.config.relay.endpoint_url.trim().is_empty() {
                    self.backend = ActiveBackend::Unconfigured {
                        reason: "待配置自建中继地址".to_owned(),
                    };
                    self.publish_status(ConnectionHealth::NeedsAttention, "待配置中继通道");
                    return;
                }
                let Some(token) = store.get_secret(CredentialKind::RelayToken).ok().flatten()
                else {
                    self.backend = ActiveBackend::Unconfigured {
                        reason: "待设置 Relay 访问令牌".to_owned(),
                    };
                    self.publish_status(ConnectionHealth::NeedsAttention, "待设置中继令牌");
                    return;
                };

                match build_relay_transport(&self.config, token) {
                    Ok(transport) => {
                        let (subscriber, push_rx) = transport.spawn_subscriber();
                        self.backend = ActiveBackend::Relay {
                            transport,
                            _subscriber: subscriber,
                            push_rx,
                        };
                        if self.config.paused {
                            self.publish_status(ConnectionHealth::Paused, "同步已暂停");
                        } else {
                            self.publish_status(ConnectionHealth::Connecting, "正在连接自建中继...");
                        }
                    }
                    Err(err) => {
                        log_event("clipdriftd", LogLevel::Error, &err);
                        self.backend = ActiveBackend::Unconfigured {
                            reason: err.clone(),
                        };
                        self.publish_status(ConnectionHealth::NeedsAttention, "Relay 配置无效");
                    }
                }
            }
        }
    }

    fn refresh_status_after_resume(&mut self) {
        match &self.backend {
            ActiveBackend::Unconfigured { reason } => {
                let label = reason.clone();
                self.publish_status(ConnectionHealth::NeedsAttention, &label);
            }
            ActiveBackend::WebDav { .. } => {
                self.publish_status(ConnectionHealth::Connected, "WebDAV 同步就绪");
            }
            ActiveBackend::Relay { .. } => {
                self.publish_status(ConnectionHealth::Connected, "Relay 实时在线");
            }
        }
    }

    fn pump_backend_events(&mut self) {
        if self.config.paused {
            return;
        }

        enum PendingAction {
            None,
            WebDavPoll,
            RelayEvents(Vec<RelayPushEvent>),
        }

        let action = match &mut self.backend {
            ActiveBackend::Unconfigured { .. } => PendingAction::None,
            ActiveBackend::WebDav {
                poll_interval,
                next_poll,
                ..
            } => {
                if self.asleep_or_locked {
                    PendingAction::None
                } else {
                    let now = Instant::now();
                    if now >= *next_poll {
                        *next_poll = now + *poll_interval;
                        if self.backoff.can_attempt(now) {
                            PendingAction::WebDavPoll
                        } else {
                            PendingAction::None
                        }
                    } else {
                        PendingAction::None
                    }
                }
            }
            ActiveBackend::Relay { push_rx, .. } => {
                let mut evs = Vec::new();
                while let Ok(ev) = push_rx.try_recv() {
                    evs.push(ev);
                }
                if evs.is_empty() {
                    PendingAction::None
                } else {
                    PendingAction::RelayEvents(evs)
                }
            }
        };

        match action {
            PendingAction::None => {}
            PendingAction::WebDavPoll => self.poll_active_backend_once(),
            PendingAction::RelayEvents(events) => {
                for ev in events {
                    match ev {
                        RelayPushEvent::Connected { is_reconnect } => {
                            self.backoff.reset();
                            self.publish_status(ConnectionHealth::Connected, "Relay 实时在线");
                            log_event(
                                "clipdriftd",
                                LogLevel::Info,
                                if is_reconnect {
                                    "Relay 长连接已自动重连恢复"
                                } else {
                                    "Relay 长连接已建立"
                                },
                            );
                            self.poll_active_backend_once();
                        }
                        RelayPushEvent::HeadReceived(meta) => {
                            self.apply_remote_meta_with_active_backend(*meta);
                        }
                        RelayPushEvent::AuthFailed(msg) => {
                            self.backoff.trip_circuit(msg.clone());
                            self.publish_status(
                                ConnectionHealth::NeedsAttention,
                                "Relay 认证失败（已熔断）",
                            );
                            log_event("clipdriftd", LogLevel::Error, &msg);
                        }
                        RelayPushEvent::Disconnected {
                            reason,
                            retry_in_secs,
                        } => {
                            self.publish_status(
                                ConnectionHealth::Connecting,
                                &format!("中继重连中 ({retry_in_secs}s)"),
                            );
                            log_event(
                                "clipdriftd",
                                LogLevel::Warn,
                                &format!("Relay 连接断开（{reason}），{retry_in_secs} 秒后重连"),
                            );
                        }
                    }
                }
            }
        }
    }

    fn poll_active_backend_once(&mut self) {
        let poll_res = match &mut self.backend {
            ActiveBackend::Unconfigured { .. } => return,
            ActiveBackend::WebDav {
                transport,
                last_etag,
                ..
            } => {
                let res = transport.poll_head(last_etag.as_deref());
                if let Ok(PollHeadResult::Updated { ref etag, .. }) = res
                    && etag.is_some()
                {
                    *last_etag = etag.clone();
                }
                res
            }
            ActiveBackend::Relay { transport, .. } => transport.poll_head(None),
        };

        match poll_res {
            Ok(PollHeadResult::Unchanged) | Ok(PollHeadResult::Empty) => {
                self.backoff.record_success();
                if !self.initial_memory_trimmed {
                    self.initial_memory_trimmed = true;
                    // 首次 HTTPS 建连会触发系统根证书库解析，立即归还临时空闲堆页
                    release_unused_memory();
                }
                if matches!(self.backend, ActiveBackend::WebDav { .. }) && !self.config.paused {
                    self.publish_status(ConnectionHealth::Connected, "WebDAV 同步就绪");
                }
            }
            Ok(PollHeadResult::Updated { meta, .. }) => {
                self.backoff.record_success();
                if !self.initial_memory_trimmed {
                    self.initial_memory_trimmed = true;
                    release_unused_memory();
                }
                if matches!(self.backend, ActiveBackend::WebDav { .. }) && !self.config.paused {
                    self.publish_status(ConnectionHealth::Connected, "WebDAV 同步就绪");
                }
                self.apply_remote_meta_with_active_backend(*meta);
            }
            Err(err) => self.handle_transport_error("拉取远端剪贴板", err),
        }
    }

    fn handle_local_clipboard_change(&mut self) {
        if !self.backoff.can_attempt(Instant::now()) {
            return;
        }
        let Some(passphrase) = self.passphrase.clone() else {
            return;
        };
        if matches!(self.backend, ActiveBackend::Unconfigured { .. }) {
            return;
        }

        let snap = match read_clipboard() {
            Ok(s) => s,
            Err(err) => {
                log_event(
                    "clipdriftd",
                    LogLevel::Warn,
                    &format!("读取本机剪贴板失败：{err}"),
                );
                return;
            }
        };

        if let Some(marker) = &snap.observation.sensitive_marker {
            log_event(
                "clipdriftd",
                LogLevel::Info,
                &format!("检测到系统敏感标记（{marker}），已跳过上传"),
            );
            return;
        }

        let Some(payload) = snap.payload else {
            return;
        };

        let payload = match self.engine.evaluate_local_change(
            &snap.observation,
            payload,
            Instant::now(),
        ) {
            LocalDecision::Upload(p) => p,
            LocalDecision::Skip(reason) => {
                if !matches!(
                    reason,
                    SkipReason::EchoSuppressed | SkipReason::DuplicateOfLatest
                ) {
                    log_event("clipdriftd", LogLevel::Info, &reason.to_string());
                }
                return;
            }
        };

        let master_key = match self.key_cache.get_or_derive(&passphrase, &self.active_salt) {
            Ok(k) => k,
            Err(err) => {
                log_event("clipdriftd", LogLevel::Error, &err.to_string());
                return;
            }
        };

        let kind = payload.kind();
        let byte_len = payload.byte_len();
        let fp = payload.fingerprint();

        let pkg = match encrypt_payload(
            &master_key,
            &self.active_salt,
            &self.config.device_id,
            &self.config.device_name,
            &payload,
        ) {
            Ok(p) => p,
            Err(err) => {
                log_event("clipdriftd", LogLevel::Error, &format!("本地加密失败：{err}"));
                return;
            }
        };
        drop(payload);

        let event_id = pkg.meta.event_id.clone();
        let upload_res = match &self.backend {
            ActiveBackend::Unconfigured { .. } => return,
            ActiveBackend::WebDav { transport, .. } => transport.upload_package(&pkg),
            ActiveBackend::Relay { transport, .. } => transport.upload_package(&pkg),
        };
        drop(pkg);
        if kind == PayloadKind::Image || byte_len >= 64 * 1024 {
            release_unused_memory();
        }

        match upload_res {
            Ok(()) => {
                self.backoff.record_success();
                self.engine.record_local_uploaded(fp);
                let summary = SyncEventSummary {
                    event_id,
                    direction: SyncDirection::Upload,
                    kind,
                    byte_len,
                    source_device_name: self.config.device_name.clone(),
                    timestamp_ms: now_unix_ms(),
                };
                self.record_sync_event(summary);
            }
            Err(err) => self.handle_transport_error("加密上传剪贴板", err),
        }
    }

    fn apply_remote_meta_with_active_backend(&mut self, meta: EnvelopeMeta) {
        // 先拦截本机自己发出的信封，避免无谓触发 64 MiB Argon2id 密钥派生
        if meta.source_device_id == self.config.device_id {
            return;
        }
        let Some(passphrase) = self.passphrase.clone() else {
            return;
        };
        let Ok(remote_salt) = decode_kdf_salt(&meta.kdf_salt_b64) else {
            log_event("clipdriftd", LogLevel::Warn, "忽略盐值格式无效的远端信封");
            return;
        };
        let master_key = match self.key_cache.get_or_derive(&passphrase, &remote_salt) {
            Ok(k) => k,
            Err(err) => {
                log_event("clipdriftd", LogLevel::Error, &err.to_string());
                return;
            }
        };

        match self
            .engine
            .evaluate_remote_meta(&meta, Some(master_key.fingerprint()))
        {
            RemoteMetaDecision::Accept => {}
            RemoteMetaDecision::IgnoreOwnDevice | RemoteMetaDecision::IgnoreDuplicateEvent => {
                return;
            }
            RemoteMetaDecision::KeyFingerprintMismatch { expected, actual } => {
                self.publish_status(ConnectionHealth::NeedsAttention, "端到端口令不一致");
                log_event(
                    "clipdriftd",
                    LogLevel::Warn,
                    &format!(
                        "端到端加密口令不一致：本机指纹 {expected}，远端指纹 {actual}，请核对两台设备的同步口令"
                    ),
                );
                return;
            }
            RemoteMetaDecision::Skip(reason) => {
                log_event("clipdriftd", LogLevel::Info, &format!("跳过远端条目：{reason}"));
                return;
            }
        }

        let blob_bytes = if let Some(blob_name) = &meta.blob_name {
            let max_allowed = self
                .config
                .privacy
                .limit_for(meta.kind)
                .saturating_add(64 * 1024);
            let dl_res = match &self.backend {
                ActiveBackend::Unconfigured { .. } => return,
                ActiveBackend::WebDav { transport, .. } => {
                    transport.download_blob(blob_name, max_allowed)
                }
                ActiveBackend::Relay { transport, .. } => {
                    transport.download_blob(blob_name, max_allowed)
                }
            };
            match dl_res {
                Ok(b) => Some(b),
                Err(err) => {
                    self.handle_transport_error("下载远端加密图片", err);
                    return;
                }
            }
        } else {
            None
        };

        let decrypted = match decrypt_envelope(&master_key, &meta, blob_bytes.as_deref()) {
            Ok(d) => d,
            Err(err) => {
                log_event(
                    "clipdriftd",
                    LogLevel::Error,
                    &format!("解密或校验远端剪贴板失败：{err}"),
                );
                return;
            }
        };
        drop(blob_bytes);

        let salt_changed = remote_salt != self.active_salt;
        if salt_changed {
            self.active_salt = remote_salt;
            self.config.kdf_salt_b64 = Some(encode_kdf_salt(&remote_salt));
            let _ = self.config.save_atomic(&self.config_path);
            let mut guard = self.shared.write().unwrap_or_else(|p| p.into_inner());
            guard.key_fingerprint = Some(master_key.fingerprint().to_owned());
        }

        let kind = decrypted.payload.kind();
        let byte_len = decrypted.payload.byte_len();
        let source_name = decrypted.source_device_name.clone();
        let event_id = decrypted.event_id.clone();

        // 防回环铁律：必须在写入系统剪贴板前先登记指纹
        self.engine.register_remote_pending_apply(
            event_id.clone(),
            &decrypted.payload,
            Instant::now(),
        );

        let write_res = write_clipboard(&decrypted.payload);
        drop(decrypted);
        if kind == PayloadKind::Image || byte_len >= 64 * 1024 || salt_changed {
            release_unused_memory();
        }

        match write_res {
            Ok(()) => {
                let summary = SyncEventSummary {
                    event_id,
                    direction: SyncDirection::Download,
                    kind,
                    byte_len,
                    source_device_name: source_name,
                    timestamp_ms: now_unix_ms(),
                };
                self.record_sync_event(summary);
            }
            Err(err) => {
                log_event(
                    "clipdriftd",
                    LogLevel::Error,
                    &format!("写入系统剪贴板失败：{err}"),
                );
            }
        }
    }

    fn record_sync_event(&self, summary: SyncEventSummary) {
        let arrow = match summary.direction {
            SyncDirection::Upload => "↑ 已上传",
            SyncDirection::Download => "↓ 来自",
        };
        let kind_str = match summary.kind {
            PayloadKind::Text => "纯文本",
            PayloadKind::Image => "PNG 图片",
        };
        let size_str = format_human_bytes(summary.byte_len);
        let label = match summary.direction {
            SyncDirection::Upload => format!("最近：{arrow} · {kind_str} {size_str}"),
            SyncDirection::Download => {
                format!(
                    "最近：{arrow} {} · {kind_str} {size_str}",
                    summary.source_device_name
                )
            }
        };

        {
            let mut guard = self.shared.write().unwrap_or_else(|p| p.into_inner());
            guard.latest_summary_label = Some(label);
            if guard.recent_events.len() >= MAX_RECENT_EVENTS {
                guard.recent_events.pop_back();
            }
            guard.recent_events.push_front(summary);
        }
        notify_sync_state_changed();
    }

    fn publish_status(&self, health: ConnectionHealth, status_text: &str) {
        let mut changed = false;
        {
            let mut guard = self.shared.write().unwrap_or_else(|p| p.into_inner());
            if guard.health != health || guard.status_text != status_text {
                guard.health = health;
                guard.status_text = status_text.to_owned();
                changed = true;
            }
        }
        if changed {
            notify_sync_state_changed();
        }
    }

    fn handle_transport_error(&mut self, action: &str, err: TransportError) {
        let now = Instant::now();
        match err {
            TransportError::AuthFailed { status, message } => {
                self.backoff
                    .trip_circuit(format!("HTTP {status}：{message}"));
                self.publish_status(
                    ConnectionHealth::NeedsAttention,
                    &format!("认证失败 (HTTP {status}，已熔断)"),
                );
                log_event(
                    "clipdriftd",
                    LogLevel::Error,
                    &format!("{action}认证失败（HTTP {status}），已熔断停止自动请求：{message}"),
                );
            }
            TransportError::RateLimited {
                status,
                retry_after_secs,
                message,
            } => {
                let wait = self
                    .backoff
                    .record_rate_limit(Some(Duration::from_secs(retry_after_secs)), now);
                self.publish_status(
                    ConnectionHealth::RateLimited,
                    &format!("限流退避 ({}s 后恢复)", wait.as_secs()),
                );
                log_event(
                    "clipdriftd",
                    LogLevel::Warn,
                    &format!(
                        "{action}触发限流（HTTP {status}）：{message}，已退避 {} 秒",
                        wait.as_secs()
                    ),
                );
            }
            other => {
                self.publish_status(ConnectionHealth::NeedsAttention, "网络异常，等待重试");
                log_event(
                    "clipdriftd",
                    LogLevel::Warn,
                    &format!("{action}失败：{other}"),
                );
            }
        }
    }
}

fn ensure_config_salt(config: &mut AppConfig, config_path: &Path) -> [u8; KDF_SALT_LEN] {
    if let Some(b64) = &config.kdf_salt_b64
        && let Ok(salt) = decode_kdf_salt(b64)
    {
        return salt;
    }
    let salt = generate_kdf_salt();
    config.kdf_salt_b64 = Some(encode_kdf_salt(&salt));
    let _ = config.save_atomic(config_path);
    salt
}

fn format_human_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

pub fn build_webdav_transport(
    config: &AppConfig,
    password: SecretString,
) -> Result<WebDavTransport, String> {
    if config.mode != TransportMode::WebDav {
        return Err("当前配置模式不是 WebDAV".to_owned());
    }
    WebDavTransport::new(
        config.webdav.endpoint_url.clone(),
        config.webdav.username.clone(),
        password,
        &config.device_id,
    )
    .map_err(|e| e.to_string())
}

pub fn build_relay_transport(
    config: &AppConfig,
    token: SecretString,
) -> Result<RelayTransport, String> {
    if config.mode != TransportMode::Relay {
        return Err("当前配置模式不是 Relay".to_owned());
    }
    RelayTransport::new(
        config.relay.endpoint_url.clone(),
        config.relay.room_id.clone(),
        token,
        config.device_id.clone(),
        config.relay.heartbeat_secs,
    )
    .map_err(|e| e.to_string())
}
