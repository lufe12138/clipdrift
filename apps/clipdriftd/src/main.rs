#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod platform;
mod runtime;

use std::env;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clipdrift_core::{
    AppConfig, CredentialKind, CredentialStore, DaemonResponse, LogLevel, SecretString,
    TransportMode, UiToDaemonCommand, install_panic_log_hook, log_event, logs_dir,
};
use clipdrift_crypto::{MasterKey, decode_kdf_salt, encode_kdf_salt, generate_kdf_salt};
use clipdrift_transport::SyncTransport;

use crate::platform::{
    HostLoopEvent, NativeDaemonHost, OsCredentialStore, TrayAction, close_sibling_ui, launch_ui,
    open_folder, request_quit, send_ipc, show_info, start_ipc_server, sync_pause_hotkey,
    try_acquire_single_instance,
};
use crate::runtime::{
    SharedDaemonState, SyncWorkerHandle, WorkerSignal, build_relay_transport,
    build_webdav_transport,
};

fn main() {
    install_panic_log_hook("clipdriftd");
    if let Err(err) = run_cli() {
        log_event("clipdriftd", LogLevel::Error, &err);
        eprintln!("错误：{err}");
        std::process::exit(1);
    }
}

fn run_cli() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (config_override, rest) = extract_config_flag(&args)?;
    let config_path = match config_override {
        Some(p) => p,
        None => AppConfig::default_path().map_err(|e| e.to_string())?,
    };

    let cmd = rest.first().map(String::as_str).unwrap_or("run");
    let sub_args = if rest.is_empty() { &[][..] } else { &rest[1..] };

    match cmd {
        "help" | "-h" | "--help" => {
            print_usage();
            Ok(())
        }
        "init" => cmd_init(&config_path, sub_args),
        "set-secret" => cmd_set_secret(&config_path, sub_args),
        "status" => cmd_status(&config_path),
        "test" => cmd_test(&config_path),
        "stop" => cmd_stop(),
        "run" | "--daemon" => cmd_run_daemon(&config_path),
        other => Err(format!(
            "未知子命令：{other}（运行 `clipdriftd --help` 查看用法）"
        )),
    }
}

fn extract_config_flag(args: &[String]) -> Result<(Option<PathBuf>, Vec<String>), String> {
    let mut cfg_path = None;
    let mut rest = Vec::with_capacity(args.len());
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--config" {
            let val = args
                .get(i + 1)
                .ok_or_else(|| "--config 缺少路径参数".to_owned())?;
            cfg_path = Some(PathBuf::from(val));
            i += 2;
        } else {
            rest.push(args[i].clone());
            i += 1;
        }
    }
    Ok((cfg_path, rest))
}

fn cmd_run_daemon(config_path: &Path) -> Result<(), String> {
    let Some(_instance_guard) = try_acquire_single_instance()? else {
        // 已有唯一实例在后台运行，直接安静退出避免冲突
        return Ok(());
    };

    let config = AppConfig::load_or_default(config_path).map_err(|e| e.to_string())?;
    log_event(
        "clipdriftd",
        LogLevel::Info,
        &format!(
            "后台守护启动 v{} ({}/{}, mode={:?})",
            env!("CARGO_PKG_VERSION"),
            env::consts::OS,
            env::consts::ARCH,
            config.mode
        ),
    );

    let ipc_server = start_ipc_server()?;
    let shared = Arc::new(RwLock::new(SharedDaemonState::from_initial_config(&config)));

    let initial_vm = shared
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .to_tray_view_model();
    let host = NativeDaemonHost::init(&initial_vm)?;

    if let Err(err) = sync_pause_hotkey(&config.pause_hotkey) {
        log_event("clipdriftd", LogLevel::Warn, &err);
    }

    let mut worker =
        SyncWorkerHandle::spawn(config_path.to_path_buf(), config, Arc::clone(&shared));
    let cfg_path_buf = config_path.to_path_buf();

    let res = host.run(|host_ref, event| match event {
        HostLoopEvent::ClipboardChanged => {
            worker.send(WorkerSignal::LocalClipboardChanged);
        }
        HostLoopEvent::SyncStateUpdated => {
            let vm = shared
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .to_tray_view_model();
            host_ref.refresh_tray(&vm);
        }
        HostLoopEvent::SleepOrLockChanged(asleep) => {
            worker.send(WorkerSignal::SleepOrLockChanged(asleep));
        }
        HostLoopEvent::PauseHotkeyPressed => {
            toggle_pause_and_persist(&cfg_path_buf, &shared, &worker, host_ref);
        }
        HostLoopEvent::IpcCommandReceived => {
            for req in ipc_server.drain_pending() {
                let cmd = req.command.clone();
                let resp = handle_ipc_request(
                    cmd,
                    &cfg_path_buf,
                    &shared,
                    &worker,
                    host_ref,
                );
                req.respond(resp);
            }
        }
        HostLoopEvent::TrayAction(action) => match action {
            TrayAction::OpenSettings => {
                if let Err(err) = launch_ui(&[]) {
                    log_event("clipdriftd", LogLevel::Warn, &err);
                    show_info(
                        "ClipDrift 设置中心",
                        &format!("未能启动 clipdrift-ui：{err}"),
                    );
                }
            }
            TrayAction::OpenDiagnostics => {
                if launch_ui(&["--tab", "diagnostics"]).is_err()
                    && let Ok(dir) = logs_dir()
                {
                    let _ = open_folder(&dir);
                }
            }
            TrayAction::OpenLogsFolder => {
                if let Ok(dir) = logs_dir()
                    && let Err(err) = open_folder(&dir)
                {
                    log_event("clipdriftd", LogLevel::Warn, &err);
                }
            }
            TrayAction::TogglePause => {
                toggle_pause_and_persist(&cfg_path_buf, &shared, &worker, host_ref);
            }
            TrayAction::PullNow => {
                worker.send(WorkerSignal::PullNow);
            }
            TrayAction::Quit => {
                log_event("clipdriftd", LogLevel::Info, "收到托盘退出指令，正在优雅退出...");
                close_sibling_ui();
                request_quit();
            }
        },
    });

    worker.shutdown();
    drop(ipc_server);
    res
}

fn handle_ipc_request(
    cmd: UiToDaemonCommand,
    config_path: &Path,
    shared: &Arc<RwLock<SharedDaemonState>>,
    worker: &SyncWorkerHandle,
    host: &mut NativeDaemonHost,
) -> DaemonResponse {
    match cmd {
        UiToDaemonCommand::Ping => DaemonResponse::Pong {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            pid: std::process::id(),
        },
        UiToDaemonCommand::GetStatus => {
            let snap = shared
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .to_ipc_snapshot();
            DaemonResponse::Status {
                snapshot: Box::new(snap),
            }
        }
        UiToDaemonCommand::ReloadConfig => {
            if let Ok(cfg) = AppConfig::load_or_default(config_path)
                && let Err(err) = sync_pause_hotkey(&cfg.pause_hotkey)
            {
                log_event("clipdriftd", LogLevel::Warn, &err);
                worker.send(WorkerSignal::ReloadConfig);
                return DaemonResponse::Ack {
                    message: format!("配置已生效，但全局快捷键提示：{err}"),
                };
            }
            worker.send(WorkerSignal::ReloadConfig);
            DaemonResponse::Ack {
                message: "守护进程已热重载最新配置".to_owned(),
            }
        }
        UiToDaemonCommand::SetPaused { paused } => {
            set_pause_and_persist(paused, config_path, shared, worker, host);
            DaemonResponse::Ack {
                message: if paused {
                    "已暂停剪贴板同步".to_owned()
                } else {
                    "已恢复剪贴板同步".to_owned()
                },
            }
        }
        UiToDaemonCommand::PullNow => {
            worker.send(WorkerSignal::PullNow);
            DaemonResponse::Ack {
                message: "已触发立即拉取远端剪贴板".to_owned(),
            }
        }
        UiToDaemonCommand::Shutdown => {
            log_event("clipdriftd", LogLevel::Info, "收到 IPC 停止指令，正在优雅退出...");
            request_quit();
            DaemonResponse::Ack {
                message: "后台守护正在退出".to_owned(),
            }
        }
    }
}

fn toggle_pause_and_persist(
    config_path: &Path,
    shared: &Arc<RwLock<SharedDaemonState>>,
    worker: &SyncWorkerHandle,
    host: &mut NativeDaemonHost,
) {
    let next_paused = !shared.read().unwrap_or_else(|p| p.into_inner()).paused;
    set_pause_and_persist(next_paused, config_path, shared, worker, host);
}

fn set_pause_and_persist(
    paused: bool,
    config_path: &Path,
    shared: &Arc<RwLock<SharedDaemonState>>,
    worker: &SyncWorkerHandle,
    host: &mut NativeDaemonHost,
) {
    if let Ok(mut cfg) = AppConfig::load_or_default(config_path) {
        cfg.paused = paused;
        let _ = cfg.save_atomic(config_path);
    }
    {
        let mut guard = shared.write().unwrap_or_else(|p| p.into_inner());
        guard.paused = paused;
    }
    worker.send(WorkerSignal::SetPaused(paused));
    let vm = shared
        .read()
        .unwrap_or_else(|p| p.into_inner())
        .to_tray_view_model();
    host.refresh_tray(&vm);
}

fn cmd_stop() -> Result<(), String> {
    match send_ipc(&UiToDaemonCommand::Shutdown, Duration::from_secs(3)) {
        Ok(DaemonResponse::Ack { message }) => {
            println!("{message}");
            Ok(())
        }
        Ok(other) => {
            println!("守护响应：{other:?}");
            Ok(())
        }
        Err(err) => Err(format!("停止守护失败：{err}")),
    }
}

fn cmd_init(config_path: &Path, args: &[String]) -> Result<(), String> {
    let mut config = AppConfig::load_or_default(config_path).map_err(|e| e.to_string())?;
    let mut mode = None;
    let mut url = None;
    let mut username = None;
    let mut room = None;
    let mut poll_secs = None;
    let mut device_name = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--mode" => mode = Some(next_arg(args, &mut i, "--mode")?),
            "--url" => url = Some(next_arg(args, &mut i, "--url")?),
            "--username" => username = Some(next_arg(args, &mut i, "--username")?),
            "--room" => room = Some(next_arg(args, &mut i, "--room")?),
            "--poll-secs" => {
                let raw = next_arg(args, &mut i, "--poll-secs")?;
                let secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("--poll-secs 必须为正整数：{raw}"))?;
                poll_secs = Some(secs.clamp(2, 300));
            }
            "--name" => device_name = Some(next_arg(args, &mut i, "--name")?),
            unknown => return Err(format!("init 不支持参数：{unknown}")),
        }
        i += 1;
    }

    if let Some(m) = mode {
        config.mode = match m.to_ascii_lowercase().as_str() {
            "webdav" => TransportMode::WebDav,
            "relay" => TransportMode::Relay,
            _ => return Err("--mode 仅支持 webdav 或 relay".to_owned()),
        };
    }

    if let Some(name) = device_name {
        config.device_name = name;
    }

    match config.mode {
        TransportMode::WebDav => {
            if let Some(u) = url {
                config.webdav.endpoint_url = u;
            }
            if let Some(user) = username {
                config.webdav.username = user;
            }
            if let Some(s) = poll_secs {
                config.webdav.poll_interval_secs = s;
            }
            if config.webdav.endpoint_url.trim().is_empty() {
                return Err("WebDAV 模式必须提供 --url <WebDAV 目录地址>".to_owned());
            }
        }
        TransportMode::Relay => {
            if let Some(u) = url {
                config.relay.endpoint_url = u;
            }
            if let Some(r) = room {
                config.relay.room_id = r;
            }
            if config.relay.endpoint_url.trim().is_empty() {
                return Err("Relay 模式必须提供 --url <中继服务地址>".to_owned());
            }
        }
    }

    if config.kdf_salt_b64.is_none() {
        config.kdf_salt_b64 = Some(encode_kdf_salt(&generate_kdf_salt()));
    }

    config
        .save_atomic(config_path)
        .map_err(|e| e.to_string())?;
    let _ = send_ipc(&UiToDaemonCommand::ReloadConfig, Duration::from_secs(2));

    println!("配置已原子保存到：{}", config_path.display());
    println!("设备标识：{}（名称：{}）", config.device_id, config.device_name);
    println!("同步模式：{:?}", config.mode);
    Ok(())
}

fn cmd_set_secret(config_path: &Path, args: &[String]) -> Result<(), String> {
    let kind = match args.first().map(String::as_str) {
        Some("--passphrase") => CredentialKind::SyncPassphrase,
        Some("--webdav-password") => CredentialKind::WebDavPassword,
        Some("--relay-token") => CredentialKind::RelayToken,
        _ => {
            return Err(
                "请指定凭据类型：--passphrase | --webdav-password | --relay-token".to_owned(),
            );
        }
    };

    let prompt = match kind {
        CredentialKind::SyncPassphrase => "请输入端到端加密同步口令（将存入系统凭据库）: ",
        CredentialKind::WebDavPassword => "请输入 WebDAV 应用密码（将存入系统凭据库）: ",
        CredentialKind::RelayToken => "请输入 Relay 访问令牌（将存入系统凭据库）: ",
    };

    print!("{prompt}");
    let _ = io::stdout().flush();

    let mut line = String::new();
    io::stdin()
        .read_line(&mut line)
        .map_err(|e| format!("读取标准输入失败：{e}"))?;
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    if trimmed.is_empty() {
        return Err("输入内容为空，已取消保存".to_owned());
    }

    let secret = SecretString::new(trimmed);
    let store = OsCredentialStore::new();
    store
        .set_secret(kind, &secret)
        .map_err(|e| e.to_string())?;

    println!("已安全存入操作系统凭据库（{}）。", kind.service_name());

    if kind == CredentialKind::SyncPassphrase {
        let mut config = AppConfig::load_or_default(config_path).map_err(|e| e.to_string())?;
        let salt = match &config.kdf_salt_b64 {
            Some(b64) => decode_kdf_salt(b64).unwrap_or_else(|_| generate_kdf_salt()),
            None => generate_kdf_salt(),
        };
        if config.kdf_salt_b64.is_none() {
            config.kdf_salt_b64 = Some(encode_kdf_salt(&salt));
            let _ = config.save_atomic(config_path);
        }
        let key = MasterKey::derive(&secret, &salt).map_err(|e| e.to_string())?;
        println!("本机端到端口令短指纹：{}", key.fingerprint());
    }

    let _ = send_ipc(&UiToDaemonCommand::ReloadConfig, Duration::from_secs(2));
    Ok(())
}

fn cmd_status(config_path: &Path) -> Result<(), String> {
    let config = AppConfig::load_or_default(config_path).map_err(|e| e.to_string())?;

    println!("ClipDrift 守护状态（v{}）", env!("CARGO_PKG_VERSION"));
    if let Ok(DaemonResponse::Status { snapshot }) =
        send_ipc(&UiToDaemonCommand::GetStatus, Duration::from_secs(2))
    {
        let mem_mb = snapshot
            .memory_bytes
            .unwrap_or(snapshot.rss_bytes) as f64
            / (1024.0 * 1024.0);
        println!(
            "  在线状态：运行中 (PID {} · 常驻内存 {:.2} MiB · {})",
            snapshot.pid, mem_mb, snapshot.status_text
        );
        if let Some(fp) = &snapshot.key_fingerprint {
            println!("  口令核对短指纹：{fp}");
        }
        if let Some(latest) = &snapshot.latest_summary_label {
            println!("  {latest}");
        }
        return Ok(());
    }

    println!("  在线状态：后台守护当前未运行");
    println!("  配置文件：{}", config_path.display());
    println!("  设备标识：{}（{}）", config.device_id, config.device_name);
    println!("  同步模式：{:?}", config.mode);
    Ok(())
}

fn cmd_test(config_path: &Path) -> Result<(), String> {
    let config = AppConfig::load_or_default(config_path).map_err(|e| e.to_string())?;
    let store = OsCredentialStore::new();

    let msg = match config.mode {
        TransportMode::WebDav => {
            let pass = store
                .get_secret(CredentialKind::WebDavPassword)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    "尚未设置 WebDAV 密码，请打开设置中心或运行 `clipdriftd set-secret --webdav-password`"
                        .to_owned()
                })?;
            let transport = build_webdav_transport(&config, pass)?;
            transport.test_connection().map_err(|e| e.to_string())?
        }
        TransportMode::Relay => {
            let token = store
                .get_secret(CredentialKind::RelayToken)
                .map_err(|e| e.to_string())?
                .ok_or_else(|| {
                    "尚未设置 Relay 令牌，请打开设置中心或运行 `clipdriftd set-secret --relay-token`"
                        .to_owned()
                })?;
            let transport = build_relay_transport(&config, token)?;
            transport.test_connection().map_err(|e| e.to_string())?
        }
    };

    println!("连接测试通过：{msg}");
    Ok(())
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("参数 {flag} 缺少取值"))
}

fn print_usage() {
    println!(
        "ClipDrift 极轻实时剪贴板同步守护（v{}，纯文本 + PNG 图片，仅同步最新一条）\n\n\
用法：\n\
  clipdriftd                                 启动系统托盘/菜单栏常驻守护\n\
  clipdriftd stop                            优雅停止运行中的后台守护\n\
  clipdriftd status                          查询实时状态与内存占用\n\
  clipdriftd test                            测试当前同步通道连接\n\
  clipdriftd init --mode <webdav|relay> ...  命令行初始化非敏感配置\n\
  clipdriftd set-secret <--passphrase|--webdav-password|--relay-token>\n",
        env!("CARGO_PKG_VERSION")
    );
}
