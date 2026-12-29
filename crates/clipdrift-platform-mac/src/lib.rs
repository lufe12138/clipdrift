pub mod autostart;
pub mod credentials;
pub mod hotkey;
pub mod ipc_sock;
#[cfg(target_os = "macos")]
mod native;
pub mod runtime;
pub mod tray;

use clipdrift_core::{ClipboardObservation, ClipboardPayload};
use thiserror::Error;

pub use autostart::{is_autostart_enabled, set_autostart_enabled};
pub use credentials::MacCredentialStore;
pub use hotkey::{sync_pause_hotkey, unregister_pause_hotkey};
pub use ipc_sock::{
    IpcCommandQueue, LocalIpcServer, PendingIpcRequest, default_ipc_endpoint, send_ipc_command,
    send_ipc_command_to,
};
#[cfg(target_os = "macos")]
pub use native::{
    MacClipboardWatcher, current_change_count, is_screen_locked, read_clipboard, write_clipboard,
};
pub use runtime::{
    MacDaemonEvent, MacProcessGuard, ProcessMemorySnapshot, SingleInstanceGuard,
    close_sibling_ui_windows, install_ui_standard_menu, is_system_dark_mode, move_path_to_trash,
    notify_main_loop_ipc_command, notify_main_loop_sync_state, open_folder_in_file_manager,
    query_process_memory_snapshot, release_unused_memory_to_os, request_quit, run_event_loop,
    spawn_sibling_executable,
};
pub use tray::{MacSystemTray, MacTrayState, TrayMenuAction, show_info_dialog};

/// 一次剪贴板采样快照（包含隐私/前台应用上下文与可选归一化载荷）。
#[derive(Debug, Clone)]
pub struct ClipboardSnapshot {
    pub observation: ClipboardObservation,
    pub payload: Option<ClipboardPayload>,
}

#[derive(Debug, Error)]
pub enum PlatformError {
    #[error("macOS 剪贴板操作失败：{0}")]
    Clipboard(String),
    #[error("macOS 本地 IPC 失败：{0}")]
    Ipc(String),
    #[error("macOS 系统集成操作失败：{0}")]
    System(String),
}

/// 判断 macOS 剪贴板类型列表是否表示 Finder/系统文件引用（阶段一/二专注纯文本+图片，跳过文件引用以免误传文件图标或文件名）。
pub fn is_file_reference_pasteboard<'a>(types: impl IntoIterator<Item = &'a str>) -> bool {
    let mut has_file_url = false;
    let mut has_png = false;

    for t in types {
        if t.eq_ignore_ascii_case("public.file-url")
            || t.eq_ignore_ascii_case("NSFilenamesPboardType")
        {
            has_file_url = true;
        }
        if t.eq_ignore_ascii_case("public.png") {
            has_png = true;
        }
    }

    has_file_url && !has_png
}

#[cfg(test)]
mod tests {
    use super::is_file_reference_pasteboard;

    #[test]
    fn skips_finder_file_copy_with_icon_tiff_and_filename() {
        assert!(is_file_reference_pasteboard([
            "public.file-url",
            "public.utf8-plain-text",
            "public.tiff",
        ]));
        assert!(!is_file_reference_pasteboard([
            "public.utf8-plain-text",
            "public.rtf",
        ]));
        assert!(!is_file_reference_pasteboard([
            "public.file-url",
            "public.png",
        ]));
    }
}
