use std::path::{Path, PathBuf};
use std::time::Duration;

use clipdrift_core::{
    CoreError, CredentialKind, CredentialStore, DaemonResponse, SecretString, UiToDaemonCommand,
};

pub fn resolve_daemon_executable() -> Option<PathBuf> {
    let cur = std::env::current_exe().ok()?;
    let dir = cur.parent()?;
    #[cfg(windows)]
    let candidate = dir.join("clipdriftd.exe");
    #[cfg(not(windows))]
    let candidate = dir.join("clipdriftd");
    candidate.is_file().then_some(candidate)
}

#[cfg(target_os = "macos")]
mod imp {
    use clipdrift_platform_mac::{
        MacCredentialStore, install_ui_standard_menu as mac_install_menu,
        is_autostart_enabled as mac_is_autostart, is_system_dark_mode as mac_is_dark,
        move_path_to_trash as mac_trash, open_folder_in_file_manager as mac_open_dir,
        send_ipc_command as mac_send_ipc, set_autostart_enabled as mac_set_autostart,
        spawn_sibling_executable as mac_spawn,
    };

    use super::*;

    pub fn install_standard_menu() {
        mac_install_menu();
    }

    pub fn is_system_dark() -> bool {
        mac_is_dark().unwrap_or(false)
    }

    pub fn send_ipc(cmd: &UiToDaemonCommand, timeout: Duration) -> Result<DaemonResponse, String> {
        mac_send_ipc(cmd, timeout).map_err(|e| e.to_string())
    }

    pub fn start_daemon_process() -> Result<(), String> {
        mac_spawn("clipdriftd", &[]).map_err(|e| e.to_string())
    }

    pub fn open_folder(dir: &Path) -> Result<(), String> {
        mac_open_dir(dir).map_err(|e| e.to_string())
    }

    pub fn move_path_to_trash(path: &Path) -> Result<(), String> {
        mac_trash(path).map_err(|e| e.to_string())
    }

    pub fn is_autostart() -> bool {
        mac_is_autostart()
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let exe = if enabled {
            resolve_daemon_executable()
                .ok_or_else(|| "未在同目录找到 clipdriftd 守护程序，无法注册开机自启".to_owned())?
        } else {
            resolve_daemon_executable().unwrap_or_else(|| PathBuf::from("clipdriftd"))
        };
        mac_set_autostart(enabled, &exe).map_err(|e| e.to_string())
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
        WinCredentialStore, is_autostart_enabled as win_is_autostart,
        is_system_dark_mode as win_is_dark, open_folder_in_file_manager as win_open_dir,
        send_ipc_command as win_send_ipc, set_autostart_enabled as win_set_autostart,
        spawn_sibling_executable as win_spawn,
    };

    use super::*;

    pub fn install_standard_menu() {}

    pub fn is_system_dark() -> bool {
        win_is_dark().unwrap_or(false)
    }

    pub fn send_ipc(cmd: &UiToDaemonCommand, timeout: Duration) -> Result<DaemonResponse, String> {
        win_send_ipc(cmd, timeout).map_err(|e| e.to_string())
    }

    pub fn start_daemon_process() -> Result<(), String> {
        win_spawn("clipdriftd", &[]).map_err(|e| e.to_string())
    }

    pub fn open_folder(dir: &Path) -> Result<(), String> {
        win_open_dir(dir).map_err(|e| e.to_string())
    }

    pub fn is_autostart() -> bool {
        win_is_autostart()
    }

    pub fn set_autostart(enabled: bool) -> Result<(), String> {
        let exe = if enabled {
            resolve_daemon_executable().ok_or_else(|| {
                "未在同目录找到 clipdriftd.exe 守护程序，无法配置开机自启".to_owned()
            })?
        } else {
            resolve_daemon_executable().unwrap_or_else(|| PathBuf::from("clipdriftd.exe"))
        };
        win_set_autostart(enabled, &exe).map_err(|e| e.to_string())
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

    pub fn install_standard_menu() {}
    pub fn is_system_dark() -> bool {
        false
    }
    pub fn send_ipc(_cmd: &UiToDaemonCommand, _timeout: Duration) -> Result<DaemonResponse, String> {
        Err("当前操作系统暂未实现本地守护 IPC".to_owned())
    }
    pub fn start_daemon_process() -> Result<(), String> {
        Err("当前操作系统暂不支持拉起守护".to_owned())
    }
    pub fn open_folder(_dir: &Path) -> Result<(), String> {
        Err("当前操作系统暂不支持打开文件夹".to_owned())
    }
    pub fn is_autostart() -> bool {
        false
    }
    pub fn set_autostart(_enabled: bool) -> Result<(), String> {
        Ok(())
    }

    pub struct OsCredentialStore;
    impl OsCredentialStore {
        pub fn new() -> Self {
            Self
        }
    }
    impl CredentialStore for OsCredentialStore {
        fn get_secret(&self, _kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
            Ok(None)
        }
        fn set_secret(&self, _kind: CredentialKind, _secret: &SecretString) -> Result<(), CoreError> {
            Ok(())
        }
        fn delete_secret(&self, _kind: CredentialKind) -> Result<(), CoreError> {
            Ok(())
        }
    }
}

#[cfg(target_os = "macos")]
pub use imp::move_path_to_trash;
pub use imp::{
    OsCredentialStore, install_standard_menu, is_autostart, is_system_dark, open_folder, send_ipc,
    set_autostart, start_daemon_process,
};

/// 清理系统凭据库中由 ClipDrift 保存的全部三类敏感凭据（WebDAV 密码、Relay 令牌、端到端同步口令）。
pub fn delete_all_secrets() {
    let store = OsCredentialStore::new();
    for kind in [
        CredentialKind::WebDavPassword,
        CredentialKind::RelayToken,
        CredentialKind::SyncPassphrase,
    ] {
        let _ = store.delete_secret(kind);
    }
}
