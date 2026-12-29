//! 跨平台软件内一键干净卸载与残留清理模块。
//!
//! - **Windows 安装版**：定位同目录 Inno Setup 标准卸载程序 `unins000.exe` 并拉起官方卸载向导；
//! - **macOS `.app` 应用包**：依次优雅停止 `clipdriftd`、移除 `LaunchAgents` 开机自启、清除系统钥匙串中全部 3 项凭据、
//!   按用户选择清理应用数据与滚动日志，并通过原生 `NSFileManager::trashItemAtURL` 将 `ClipDrift.app` 安全移入废纸篓后退出；
//! - **绿色便携版**：优雅停止守护、关闭自启、清除凭据与可选本地数据，并打开程序所在目录便于直接删除。

use std::fs;
use std::path::{Path, PathBuf};
#[cfg(target_os = "windows")]
use std::process::Command;
use std::thread;
use std::time::Duration;

#[cfg(unix)]
use clipdrift_core::DaemonResponse;
use clipdrift_core::{LogLevel, UiToDaemonCommand, app_data_dir, log_event};
use serde_json::{Value, json};
use tao::event_loop::EventLoopProxy;

#[cfg(target_os = "macos")]
use crate::platform::move_path_to_trash;
use crate::platform::{delete_all_secrets, open_folder, send_ipc, set_autostart};
use crate::rpc::UiHostEvent;

/// 若可执行文件位于 macOS 标准 `.app/Contents/MacOS/<bin>` 内，返回外层 `.app` 根目录。
#[cfg(any(target_os = "macos", test))]
pub fn find_macos_app_bundle_root(exe_path: &Path) -> Option<PathBuf> {
    let macos_dir = exe_path.parent()?;
    if macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        return None;
    }
    let bundle_root = contents_dir.parent()?;
    if bundle_root
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
    {
        Some(bundle_root.to_path_buf())
    } else {
        None
    }
}

/// 若 Windows 安装目录下存在 Inno Setup 标准卸载程序 `unins000.exe`，返回其路径。
#[cfg(any(target_os = "windows", test))]
pub fn find_windows_uninstaller(exe_path: &Path) -> Option<PathBuf> {
    let candidate = exe_path.parent()?.join("unins000.exe");
    candidate.is_file().then_some(candidate)
}

/// 返回前端用于呈现对应文案的卸载模式标识：`"macos_app_bundle"` | `"windows_installer"` | `"portable"`。
pub fn detect_uninstall_mode() -> &'static str {
    let Ok(exe) = std::env::current_exe() else {
        return "portable";
    };
    #[cfg(target_os = "macos")]
    {
        if find_macos_app_bundle_root(&exe).is_some() {
            return "macos_app_bundle";
        }
        "portable"
    }
    #[cfg(target_os = "windows")]
    {
        if find_windows_uninstaller(&exe).is_some() {
            return "windows_installer";
        }
        "portable"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = exe;
        "portable"
    }
}

/// 判断指定 Unix PID 是否仍在操作系统进程表中存活（用于等待守护彻底退出，避免 Finder 提示“正在运行”）。
#[cfg(unix)]
fn is_unix_pid_alive(pid: u32) -> bool {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let Ok(pid_i32) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: kill(pid, 0) 不发送任何信号，仅查询目标进程是否仍然存在。
    let rc = unsafe { kill(pid_i32, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM(1) 说明进程存在但无权发信号；ESRCH(3) 说明进程已彻底退出
    std::io::Error::last_os_error().raw_os_error() != Some(3)
}

/// 通过本地 IPC 优雅停止运行中的 `clipdriftd`，并等待其进程从系统进程表彻底消失（释放文件锁、热键、托盘图标与本地套接字）。
pub fn stop_daemon_gracefully() {
    #[cfg(unix)]
    let daemon_pid = match send_ipc(&UiToDaemonCommand::Ping, Duration::from_millis(500)) {
        Ok(DaemonResponse::Pong { pid, .. }) => Some(pid),
        _ => None,
    };

    if send_ipc(&UiToDaemonCommand::Shutdown, Duration::from_secs(2)).is_ok() {
        for _ in 0..30 {
            thread::sleep(Duration::from_millis(100));
            #[cfg(unix)]
            if let Some(pid) = daemon_pid {
                if !is_unix_pid_alive(pid) {
                    return;
                }
                continue;
            }
            if send_ipc(&UiToDaemonCommand::Ping, Duration::from_millis(250)).is_err() {
                // 等待操作系统回收进程句柄与退出清理
                thread::sleep(Duration::from_millis(150));
                return;
            }
        }
    }

    #[cfg(unix)]
    if let Some(pid) = daemon_pid
        && is_unix_pid_alive(pid)
        && let Ok(pid_i32) = i32::try_from(pid)
    {
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // SAFETY: 优雅停止超时后的兜底 SIGTERM，确保升级/卸载时旧守护绝不残留占用 .app
        unsafe {
            let _ = kill(pid_i32, 15);
        }
        for _ in 0..10 {
            thread::sleep(Duration::from_millis(80));
            if !is_unix_pid_alive(pid) {
                break;
            }
        }
    }
}

/// 延迟指定毫秒后通知设置窗口事件循环退出，并带兜底退出保护（防止 macOS 窗口切到后台后 AppKit 事件循环延迟唤醒导致替换 .app 报“正在运行”）。
pub fn schedule_ui_exit(proxy: &EventLoopProxy<UiHostEvent>, delay_ms: u64) {
    let proxy_clone = proxy.clone();
    let _ = thread::Builder::new()
        .name("clipdrift-ui-exit".to_owned())
        .spawn(move || {
            thread::sleep(Duration::from_millis(delay_ms));
            let _ = proxy_clone.send_event(UiHostEvent::ExitApp);
            // 若主线程切至后台未能即时处理 UserEvent，兜底退出进程以彻底释放 .app 占用
            thread::sleep(Duration::from_millis(300));
            std::process::exit(0);
        });
}

/// 安全清理应用数据目录（配置、单实例锁、本地套接字、滚动日志与更新临时缓存）；
/// 若个别 WebView 缓存文件仍被当前进程短暂占用则宽容跳过，绝不阻断卸载流程。
fn remove_app_data_safely(data_dir: &Path) {
    if !data_dir.is_dir() {
        return;
    }
    for entry in [
        "config.json",
        "config.json.tmp",
        "clipdriftd.lock",
        "clipdriftd-v1.sock",
        "logs",
        "updates",
    ] {
        let p = data_dir.join(entry);
        if p.is_dir() {
            let _ = fs::remove_dir_all(&p);
        } else if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }
    if let Ok(read_dir) = fs::read_dir(data_dir) {
        for item in read_dir.flatten() {
            let p = item.path();
            if p.is_dir() {
                let _ = fs::remove_dir_all(&p);
            } else {
                let _ = fs::remove_file(&p);
            }
        }
    }
    let _ = fs::remove_dir_all(data_dir);
}

/// 执行平台适配的一键干净卸载流程。
pub fn perform_uninstall(
    remove_user_data: bool,
    proxy: &EventLoopProxy<UiHostEvent>,
) -> Result<Value, String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前程序路径：{e}"))?;

    log_event(
        "clipdrift-ui",
        LogLevel::Info,
        &format!(
            "开始执行应用内干净卸载（mode={}, remove_user_data={}）",
            detect_uninstall_mode(),
            remove_user_data
        ),
    );

    // 1. Windows 标准安装版：直接拉起 Inno Setup 官方卸载向导并退出管理界面释放文件锁
    #[cfg(target_os = "windows")]
    if let Some(uninstaller) = find_windows_uninstaller(&current_exe) {
        stop_daemon_gracefully();
        Command::new(&uninstaller)
            .spawn()
            .map_err(|e| format!("启动 Windows 卸载向导失败：{e}"))?;
        schedule_ui_exit(proxy, 220);
        return Ok(json!({
            "mode": "windows_installer",
            "message": "已停止后台守护并拉起 Windows 卸载向导，设置窗口即将自动关闭..."
        }));
    }

    // 2. macOS 标准应用包与双端绿色便携版：优雅停后台、清自启、清 3 项系统凭据、按需清本地配置与日志
    stop_daemon_gracefully();
    let _ = set_autostart(false);
    delete_all_secrets();

    if remove_user_data && let Ok(data_dir) = app_data_dir() {
        remove_app_data_safely(&data_dir);
    }

    // 2a. macOS .app 应用包：通过原生 NSFileManager 将 ClipDrift.app 移入废纸篓并退出
    #[cfg(target_os = "macos")]
    if let Some(bundle_root) = find_macos_app_bundle_root(&current_exe) {
        move_path_to_trash(&bundle_root).map_err(|e| {
            format!(
                "已停止后台守护并清除开机自启与钥匙串凭据，但未能自动将 ClipDrift.app 移入废纸篓：{e}。请在「应用程序」中手动将 ClipDrift 拖入废纸篓。"
            )
        })?;
        schedule_ui_exit(proxy, 260);
        return Ok(json!({
            "mode": "macos_app_bundle",
            "message": "已停止后台守护、清除自启与钥匙串凭据，并将 ClipDrift.app 移入废纸篓，窗口即将关闭..."
        }));
    }

    // 2b. 绿色便携版（Windows .zip / macOS 独立二进制）：打开程序所在文件夹便于直接删除
    if let Some(dir) = current_exe.parent() {
        let _ = open_folder(dir);
    }
    schedule_ui_exit(proxy, 350);
    Ok(json!({
        "mode": "portable",
        "message": "已停止后台守护、关闭开机自启并清除系统凭据；已打开程序所在目录，窗口关闭后直接删除文件夹即可。"
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_windows_uninstaller_only_when_present() {
        let dir = std::env::temp_dir().join(format!("clipdrift-win-unins-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let fake_ui = dir.join("clipdrift-ui.exe");
        fs::write(&fake_ui, b"").unwrap();
        assert_eq!(find_windows_uninstaller(&fake_ui), None);

        let fake_unins = dir.join("unins000.exe");
        fs::write(&fake_unins, b"").unwrap();
        assert_eq!(find_windows_uninstaller(&fake_ui), Some(fake_unins));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_macos_app_bundle_root_and_rejects_standalone_paths() {
        assert_eq!(
            find_macos_app_bundle_root(Path::new(
                "/Applications/ClipDrift.app/Contents/MacOS/clipdrift-ui"
            )),
            Some(PathBuf::from("/Applications/ClipDrift.app"))
        );
        assert_eq!(
            find_macos_app_bundle_root(Path::new("/Users/lufe/dev/target/release/clipdrift-ui")),
            None
        );
        assert_eq!(
            find_macos_app_bundle_root(Path::new(
                "/Applications/ClipDrift/Contents/MacOS/clipdrift-ui"
            )),
            None
        );
    }

    #[test]
    fn safely_removes_known_app_data_entries() {
        let dir = std::env::temp_dir().join(format!("clipdrift-unins-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("logs")).unwrap();
        fs::create_dir_all(dir.join("updates")).unwrap();
        fs::write(dir.join("config.json"), b"{}").unwrap();
        fs::write(dir.join("logs/clipdrift.log"), b"log").unwrap();
        fs::write(dir.join("updates/ClipDrift.dmg"), b"bin").unwrap();

        remove_app_data_safely(&dir);
        assert!(!dir.exists());
    }
}
