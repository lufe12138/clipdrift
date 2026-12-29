pub mod autostart;
pub mod dib;
pub mod hotkey;
pub mod ipc_pipe;
#[cfg(windows)]
mod native;
pub mod runtime;
pub mod tray;
pub mod tray_menu;

use clipdrift_core::{ClipboardObservation, ClipboardPayload};
use thiserror::Error;

pub use autostart::{is_autostart_enabled, set_autostart_enabled};
pub use hotkey::{PAUSE_HOTKEY_WIN_ID, sync_pause_hotkey, unregister_pause_hotkey};
pub use ipc_pipe::{
    IpcCommandQueue, LocalIpcServer, PendingIpcRequest, default_ipc_endpoint, send_ipc_command,
    send_ipc_command_to,
};
#[cfg(windows)]
pub use native::{WinClipboardWatcher, WinCredentialStore, read_clipboard, write_clipboard};
pub use runtime::{
    ProcessMemorySnapshot, SingleInstanceGuard, WinDaemonEvent, WinMainWindow, WinProcessGuard,
    is_system_dark_mode, notify_main_loop_ipc_command, notify_main_loop_sync_state,
    open_folder_in_file_manager, query_process_memory_snapshot, request_quit, run_event_loop,
    spawn_sibling_executable,
};
pub use tray::{TrayMenuAction, WinSystemTray, show_info_dialog};
pub use tray_menu::{TrayMenuState, TrayStatusTone, show_custom_tray_menu};

/// 一次剪贴板采样快照（包含隐私/前台应用上下文与可选归一化载荷）。
#[derive(Debug, Clone)]
pub struct ClipboardSnapshot {
    pub observation: ClipboardObservation,
    pub payload: Option<ClipboardPayload>,
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("Windows 剪贴板操作失败：{0}")]
    Clipboard(String),
    #[error("Windows 本地 IPC 失败：{0}")]
    Ipc(String),
    #[error("Windows 系统集成操作失败：{0}")]
    System(String),
}
