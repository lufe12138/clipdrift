use std::path::Path;
use std::time::Duration;

use clipdrift_core::{
    AccentColor, ClipboardObservation, ClipboardPayload, ConnectionHealth, CoreError,
    CredentialKind, CredentialStore, DaemonResponse, SecretString, ThemeMode, UiToDaemonCommand,
};

#[derive(Debug, Clone)]
pub struct ClipboardSnapshot {
    pub observation: ClipboardObservation,
    pub payload: Option<ClipboardPayload>,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct MemoryInfo {
    pub private_bytes: Option<u64>,
    pub rss_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    OpenSettings,
    OpenDiagnostics,
    OpenLogsFolder,
    TogglePause,
    PullNow,
    Quit,
}

#[derive(Debug, Clone)]
pub struct TrayViewModel {
    pub status_label: String,
    pub memory_badge: String,
    pub version_label: String,
    pub latest_summary: String,
    pub health: ConnectionHealth,
    pub is_paused: bool,
    pub theme: ThemeMode,
    pub accent: AccentColor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostLoopEvent {
    ClipboardChanged,
    IpcCommandReceived,
    SyncStateUpdated,
    SleepOrLockChanged(bool),
    PauseHotkeyPressed,
    TrayAction(TrayAction),
}

#[cfg(target_os = "macos")]
mod imp {
    use clipdrift_platform_mac::{
        LocalIpcServer as MacIpcServer, MacCredentialStore, MacDaemonEvent, MacProcessGuard,
        MacSystemTray, MacTrayState, SingleInstanceGuard as MacSingleGuard,
        TrayMenuAction as MacTrayAction, close_sibling_ui_windows as mac_close_ui,
        notify_main_loop_sync_state as mac_notify_sync,
        open_folder_in_file_manager as mac_open_dir, query_process_memory_snapshot,
        read_clipboard as mac_read, release_unused_memory_to_os as mac_release_mem,
        request_quit as mac_quit, run_event_loop as mac_run_loop,
        send_ipc_command as mac_send_ipc, show_info_dialog as mac_info_dialog,
        spawn_sibling_executable as mac_spawn_sibling, sync_pause_hotkey as mac_sync_hotkey,
        write_clipboard as mac_write,
    };

    use super::*;

    pub type SingleInstanceGuard = MacSingleGuard;
    pub type LocalIpcServer = MacIpcServer;

    pub fn try_acquire_single_instance() -> Result<Option<SingleInstanceGuard>, String> {
        MacSingleGuard::try_acquire().map_err(|e| e.to_string())
    }

    pub fn start_ipc_server() -> Result<LocalIpcServer, String> {
        MacIpcServer::start_default().map_err(|e| e.to_string())
    }

    pub fn send_ipc(cmd: &UiToDaemonCommand, timeout: Duration) -> Result<DaemonResponse, String> {
        mac_send_ipc(cmd, timeout).map_err(|e| e.to_string())
    }

    pub fn read_clipboard() -> Result<ClipboardSnapshot, String> {
        let snap = mac_read().map_err(|e| e.to_string())?;
        Ok(ClipboardSnapshot {
            observation: snap.observation,
            payload: snap.payload,
        })
    }

    pub fn write_clipboard(payload: &ClipboardPayload) -> Result<(), String> {
        mac_write(payload).map_err(|e| e.to_string())
    }

    pub fn query_memory() -> MemoryInfo {
        query_process_memory_snapshot()
            .map(|m| MemoryInfo {
                private_bytes: m.private_working_set_bytes,
                rss_bytes: m.working_set_bytes,
            })
            .unwrap_or_default()
    }

    pub fn release_unused_memory() {
        mac_release_mem();
    }

    pub fn sync_pause_hotkey(spec: &str) -> Result<(), String> {
        mac_sync_hotkey(spec)
    }

    pub fn notify_sync_state_changed() {
        mac_notify_sync();
    }

    pub fn request_quit() {
        mac_quit();
    }

    pub fn close_sibling_ui() {
        mac_close_ui();
    }

    pub fn launch_ui(args: &[&str]) -> Result<(), String> {
        mac_spawn_sibling("clipdrift-ui", args).map_err(|e| e.to_string())
    }

    pub fn open_folder(dir: &Path) -> Result<(), String> {
        mac_open_dir(dir).map_err(|e| e.to_string())
    }

    pub fn show_info(title: &str, body: &str) {
        mac_info_dialog(title, body);
    }

    pub struct NativeDaemonHost {
        _guard: MacProcessGuard,
        tray: MacSystemTray,
    }

    impl NativeDaemonHost {
        pub fn init(initial: &TrayViewModel) -> Result<Self, String> {
            let guard = MacProcessGuard::init().map_err(|e| e.to_string())?;
            let mac_state = to_mac_tray_state(initial);
            let tooltip = format!("ClipDrift · {}", initial.status_label);
            let tray = MacSystemTray::new(&tooltip, &mac_state).map_err(|e| e.to_string())?;
            Ok(Self {
                _guard: guard,
                tray,
            })
        }

        pub fn refresh_tray(&mut self, vm: &TrayViewModel) {
            let tooltip = format!("ClipDrift · {}", vm.status_label);
            self.tray.update_state(&tooltip, &to_mac_tray_state(vm));
        }

        pub fn run<F>(mut self, mut on_event: F) -> Result<(), String>
        where
            F: FnMut(&mut Self, HostLoopEvent),
        {
            mac_run_loop(|ev| {
                let mapped = match ev {
                    MacDaemonEvent::ClipboardChanged => HostLoopEvent::ClipboardChanged,
                    MacDaemonEvent::IpcCommandReceived => HostLoopEvent::IpcCommandReceived,
                    MacDaemonEvent::SyncStateUpdated => HostLoopEvent::SyncStateUpdated,
                    MacDaemonEvent::ScreenSleepChanged { asleep_or_locked } => {
                        HostLoopEvent::SleepOrLockChanged(asleep_or_locked)
                    }
                    MacDaemonEvent::PauseHotkeyPressed => HostLoopEvent::PauseHotkeyPressed,
                    MacDaemonEvent::TrayAction(act) => HostLoopEvent::TrayAction(match act {
                        MacTrayAction::OpenSettings => TrayAction::OpenSettings,
                        MacTrayAction::OpenDiagnostics => TrayAction::OpenDiagnostics,
                        MacTrayAction::OpenLogsFolder => TrayAction::OpenLogsFolder,
                        MacTrayAction::TogglePause => TrayAction::TogglePause,
                        MacTrayAction::PullNow => TrayAction::PullNow,
                        MacTrayAction::Quit => TrayAction::Quit,
                    }),
                };
                on_event(&mut self, mapped);
            })
            .map_err(|e| e.to_string())
        }
    }

    fn to_mac_tray_state(vm: &TrayViewModel) -> MacTrayState {
        let _ = (vm.health, vm.theme, vm.accent);
        MacTrayState {
            status_label: vm.status_label.clone(),
            memory_badge: vm.memory_badge.clone(),
            version_label: vm.version_label.clone(),
            latest_summary: vm.latest_summary.clone(),
            is_paused: vm.is_paused,
        }
    }

    pub struct OsCredentialStore(MacCredentialStore);

    impl OsCredentialStore {
        pub fn new() -> Self {
            Self(MacCredentialStore)
        }
    }

    impl CredentialStore for OsCredentialStore {
        fn get_secret(&self, kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
            self.0.get_secret(kind)
        }

        fn set_secret(&self, kind: CredentialKind, secret: &SecretString) -> Result<(), CoreError> {
            self.0.set_secret(kind, secret)
        }

        fn delete_secret(&self, kind: CredentialKind) -> Result<(), CoreError> {
            self.0.delete_secret(kind)
        }
    }
}

#[cfg(windows)]
mod imp {
    use clipdrift_platform_win::{
        LocalIpcServer as WinIpcServer, SingleInstanceGuard as WinSingleGuard,
        TrayMenuAction as WinTrayAction, TrayMenuState, TrayStatusTone, WinCredentialStore, WinDaemonEvent, WinMainWindow, WinProcessGuard,
        WinSystemTray, notify_main_loop_sync_state as win_notify_sync,
        open_folder_in_file_manager as win_open_dir, query_process_memory_snapshot,
        read_clipboard as win_read, request_quit as win_quit, run_event_loop as win_run_loop,
        send_ipc_command as win_send_ipc, show_info_dialog as win_info_dialog,
        spawn_sibling_executable as win_spawn_sibling, sync_pause_hotkey as win_sync_hotkey,
        write_clipboard as win_write,
    };

    use super::*;

    pub type SingleInstanceGuard = WinSingleGuard;
    pub type LocalIpcServer = WinIpcServer;

    pub fn try_acquire_single_instance() -> Result<Option<SingleInstanceGuard>, String> {
        WinSingleGuard::try_acquire().map_err(|e| e.to_string())
    }

    pub fn start_ipc_server() -> Result<LocalIpcServer, String> {
        WinIpcServer::start_default().map_err(|e| e.to_string())
    }

    pub fn send_ipc(cmd: &UiToDaemonCommand, timeout: Duration) -> Result<DaemonResponse, String> {
        win_send_ipc(cmd, timeout).map_err(|e| e.to_string())
    }

    pub fn read_clipboard() -> Result<ClipboardSnapshot, String> {
        let snap = win_read().map_err(|e| e.to_string())?;
        Ok(ClipboardSnapshot {
            observation: snap.observation,
            payload: snap.payload,
        })
    }

    pub fn write_clipboard(payload: &ClipboardPayload) -> Result<(), String> {
        win_write(payload).map_err(|e| e.to_string())
    }

    pub fn query_memory() -> MemoryInfo {
        query_process_memory_snapshot()
            .map(|m| MemoryInfo {
                private_bytes: m.private_working_set_bytes,
                rss_bytes: m.working_set_bytes,
            })
            .unwrap_or_default()
    }

    pub fn release_unused_memory() {}

    pub fn sync_pause_hotkey(spec: &str) -> Result<(), String> {
        win_sync_hotkey(spec)
    }

    pub fn notify_sync_state_changed() {
        win_notify_sync();
    }

    pub fn request_quit() {
        win_quit();
    }

    pub fn close_sibling_ui() {}

    pub fn launch_ui(args: &[&str]) -> Result<(), String> {
        win_spawn_sibling("clipdrift-ui", args).map_err(|e| e.to_string())
    }

    pub fn open_folder(dir: &Path) -> Result<(), String> {
        win_open_dir(dir).map_err(|e| e.to_string())
    }

    pub fn show_info(title: &str, body: &str) {
        win_info_dialog(title, body);
    }

    pub struct NativeDaemonHost {
        _guard: WinProcessGuard,
        _window: WinMainWindow,
        tray: WinSystemTray,
        cached_vm: TrayViewModel,
    }

    impl NativeDaemonHost {
        pub fn init(initial: &TrayViewModel) -> Result<Self, String> {
            let guard = WinProcessGuard::init().map_err(|e| e.to_string())?;
            let window = WinMainWindow::create().map_err(|e| e.to_string())?;
            let tip = format!("ClipDrift · {}", initial.status_label);
            let tray = WinSystemTray::new(&tip).map_err(|e| e.to_string())?;
            Ok(Self {
                _guard: guard,
                _window: window,
                tray,
                cached_vm: initial.clone(),
            })
        }

        pub fn refresh_tray(&mut self, vm: &TrayViewModel) {
            self.cached_vm = vm.clone();
            let tip = format!("ClipDrift · {}", vm.status_label);
            self.tray.update_tooltip(&tip);
        }

        pub fn run<F>(mut self, mut on_event: F) -> Result<(), String>
        where
            F: FnMut(&mut Self, HostLoopEvent),
        {
            win_run_loop(|ev| match ev {
                WinDaemonEvent::ClipboardChanged => {
                    on_event(&mut self, HostLoopEvent::ClipboardChanged);
                }
                WinDaemonEvent::ShellRestarted => {
                    let tip = format!("ClipDrift · {}", self.cached_vm.status_label);
                    let _ = self.tray.reinstall(&tip);
                }
                WinDaemonEvent::TrayDoubleClicked => {
                    on_event(&mut self, HostLoopEvent::TrayAction(TrayAction::OpenSettings));
                }
                WinDaemonEvent::TrayContextMenuRequested => {
                    let state = to_win_menu_state(&self.cached_vm);
                    if let Some(act) = self.tray.show_context_menu(&state) {
                        let mapped = match act {
                            WinTrayAction::OpenSettings => TrayAction::OpenSettings,
                            WinTrayAction::OpenDiagnostics => TrayAction::OpenDiagnostics,
                            WinTrayAction::OpenLogsFolder => TrayAction::OpenLogsFolder,
                            WinTrayAction::TogglePause => TrayAction::TogglePause,
                            WinTrayAction::PullNow => TrayAction::PullNow,
                            WinTrayAction::Quit => TrayAction::Quit,
                        };
                        on_event(&mut self, HostLoopEvent::TrayAction(mapped));
                    }
                }
                WinDaemonEvent::IpcCommandReceived => {
                    on_event(&mut self, HostLoopEvent::IpcCommandReceived);
                }
                WinDaemonEvent::SyncStateUpdated => {
                    on_event(&mut self, HostLoopEvent::SyncStateUpdated);
                }
                WinDaemonEvent::SessionLockChanged { locked } => {
                    on_event(&mut self, HostLoopEvent::SleepOrLockChanged(locked));
                }
                WinDaemonEvent::PauseHotkeyPressed => {
                    on_event(&mut self, HostLoopEvent::PauseHotkeyPressed);
                }
            })
            .map_err(|e| e.to_string())
        }
    }

    fn to_win_menu_state(vm: &TrayViewModel) -> TrayMenuState {
        let status_tone = match vm.health {
            ConnectionHealth::Connected => TrayStatusTone::Connected,
            ConnectionHealth::Paused => TrayStatusTone::Paused,
            ConnectionHealth::Connecting
            | ConnectionHealth::RateLimited
            | ConnectionHealth::NeedsAttention => TrayStatusTone::Warning,
        };
        TrayMenuState {
            status_label: vm.status_label.clone(),
            memory_badge: vm.memory_badge.clone(),
            version_label: vm.version_label.clone(),
            latest_summary: vm.latest_summary.clone(),
            status_tone,
            is_paused: vm.is_paused,
            theme: vm.theme,
            accent: vm.accent,
        }
    }

    pub struct OsCredentialStore(WinCredentialStore);

    impl OsCredentialStore {
        pub fn new() -> Self {
            Self(WinCredentialStore)
        }
    }

    impl CredentialStore for OsCredentialStore {
        fn get_secret(&self, kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
            self.0.get_secret(kind)
        }

        fn set_secret(&self, kind: CredentialKind, secret: &SecretString) -> Result<(), CoreError> {
            self.0.set_secret(kind, secret)
        }

        fn delete_secret(&self, kind: CredentialKind) -> Result<(), CoreError> {
            self.0.delete_secret(kind)
        }
    }
}

#[cfg(not(any(target_os = "macos", windows)))]
mod imp {
    use super::*;

    pub struct SingleInstanceGuard;
    pub struct LocalIpcServer;
    pub struct PendingIpcRequest {
        pub command: UiToDaemonCommand,
    }
    impl PendingIpcRequest {
        pub fn respond(self, _resp: DaemonResponse) {}
    }
    impl LocalIpcServer {
        pub fn drain_pending(&self) -> Vec<PendingIpcRequest> {
            Vec::new()
        }
    }

    pub fn try_acquire_single_instance() -> Result<Option<SingleInstanceGuard>, String> {
        Ok(Some(SingleInstanceGuard))
    }
    pub fn start_ipc_server() -> Result<LocalIpcServer, String> {
        Err("当前操作系统暂不支持本地守护 IPC".to_owned())
    }
    pub fn send_ipc(_cmd: &UiToDaemonCommand, _timeout: Duration) -> Result<DaemonResponse, String> {
        Err("当前操作系统暂不支持本地守护 IPC".to_owned())
    }
    pub fn read_clipboard() -> Result<ClipboardSnapshot, String> {
        Err("当前操作系统暂不支持剪贴板读写".to_owned())
    }
    pub fn write_clipboard(_payload: &ClipboardPayload) -> Result<(), String> {
        Err("当前操作系统暂不支持剪贴板读写".to_owned())
    }
    pub fn query_memory() -> MemoryInfo {
        MemoryInfo::default()
    }
    pub fn release_unused_memory() {}
    pub fn sync_pause_hotkey(_spec: &str) -> Result<(), String> {
        Ok(())
    }
    pub fn notify_sync_state_changed() {}
    pub fn request_quit() {}
    pub fn close_sibling_ui() {}
    pub fn launch_ui(_args: &[&str]) -> Result<(), String> {
        Err("当前平台暂不支持启动 UI".to_owned())
    }
    pub fn open_folder(_dir: &Path) -> Result<(), String> {
        Err("当前平台暂不支持打开目录".to_owned())
    }
    pub fn show_info(_title: &str, _body: &str) {}

    pub struct NativeDaemonHost;
    impl NativeDaemonHost {
        pub fn init(_initial: &TrayViewModel) -> Result<Self, String> {
            Err("当前平台暂不支持原生托盘宿主".to_owned())
        }
        pub fn refresh_tray(&mut self, _vm: &TrayViewModel) {}
        pub fn run<F>(self, _on_event: F) -> Result<(), String>
        where
            F: FnMut(&mut Self, HostLoopEvent),
        {
            Err("当前平台暂不支持原生事件循环".to_owned())
        }
    }

    pub struct OsCredentialStore;
    impl OsCredentialStore {
        pub fn new() -> Self {
            Self
        }
    }
    impl CredentialStore for OsCredentialStore {
        fn get_secret(&self, _kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
            Err(CoreError::Credential("不支持凭据库".to_owned()))
        }
        fn set_secret(&self, _kind: CredentialKind, _secret: &SecretString) -> Result<(), CoreError> {
            Err(CoreError::Credential("不支持凭据库".to_owned()))
        }
        fn delete_secret(&self, _kind: CredentialKind) -> Result<(), CoreError> {
            Err(CoreError::Credential("不支持凭据库".to_owned()))
        }
    }
}

pub use imp::{
    NativeDaemonHost, OsCredentialStore, close_sibling_ui, launch_ui, notify_sync_state_changed,
    open_folder, query_memory, read_clipboard, release_unused_memory, request_quit, send_ipc,
    show_info, start_ipc_server, sync_pause_hotkey, try_acquire_single_instance, write_clipboard,
};
