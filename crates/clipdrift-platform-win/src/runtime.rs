//! Windows 运行时守卫、单实例互斥锁、进程内存采样与零轮询主消息循环（合并剪贴板监听 + 托盘 + 热键 + 锁屏 + IPC）。

use std::path::Path;
use std::process::Command;

use crate::PlatformError;

#[cfg(target_os = "windows")]
use std::cell::RefCell;
#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::sync::atomic::{AtomicIsize, AtomicU32, Ordering};

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HWND, LPARAM, LRESULT, WPARAM,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Console::SetConsoleCtrlHandler;
#[cfg(target_os = "windows")]
use windows::Win32::System::DataExchange::{
    AddClipboardFormatListener, RemoveClipboardFormatListener,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
#[cfg(target_os = "windows")]
use windows::Win32::System::ProcessStatus::{
    GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::RemoteDesktop::{
    NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::Threading::{CreateMutexW, GetCurrentProcess};
#[cfg(target_os = "windows")]
use windows::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetProcessDpiAwarenessContext,
};
#[cfg(target_os = "windows")]
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW, IsWindow, MSG,
    PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, TranslateMessage,
    WINDOW_EX_STYLE, WINDOW_STYLE, WM_APP, WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WM_HOTKEY,
    WM_LBUTTONDBLCLK, WM_RBUTTONUP, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_SESSION_LOCK,
    WTS_SESSION_UNLOCK,
};
#[cfg(target_os = "windows")]
use windows_core::{BOOL, w};

#[cfg(target_os = "windows")]
pub(crate) const WM_CLIPDRIFT_TRAY_CALLBACK: u32 = WM_APP + 1;
#[cfg(target_os = "windows")]
const WM_CLIPDRIFT_TRAY_MENU: u32 = WM_APP + 2;
#[cfg(target_os = "windows")]
const WM_CLIPDRIFT_TRAY_DBLCLICK: u32 = WM_APP + 3;
#[cfg(target_os = "windows")]
const WM_CLIPDRIFT_IPC_COMMAND: u32 = WM_APP + 4;
#[cfg(target_os = "windows")]
const WM_CLIPDRIFT_SYNC_STATE: u32 = WM_APP + 5;
#[cfg(target_os = "windows")]
const WM_CLIPDRIFT_REQUEST_QUIT: u32 = WM_APP + 6;

#[cfg(target_os = "windows")]
static WATCHER_HWND_RAW: AtomicIsize = AtomicIsize::new(0);
#[cfg(target_os = "windows")]
static TASKBAR_CREATED_MSG_ID: AtomicU32 = AtomicU32::new(0);

/// 进程物理内存占用快照。
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessMemorySnapshot {
    /// Windows 任务管理器“专用工作集”内存字节数。
    pub private_working_set_bytes: Option<u64>,
    /// 总常驻工作集。
    pub working_set_bytes: u64,
}

/// 投递给 Windows 守护主循环的原生事件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WinDaemonEvent {
    /// 收到 `WM_CLIPBOARDUPDATE` 零轮询剪贴板变更通知。
    ClipboardChanged,
    /// `explorer.exe` 重启收到 `TaskbarCreated`，需重新挂载托盘图标。
    ShellRestarted,
    /// 右键点击托盘图标请求弹出高分屏 SDF 菜单。
    TrayContextMenuRequested,
    /// 双击托盘图标快捷打开设置中心。
    TrayDoubleClicked,
    /// 本地命名管道收到来自 `clipdrift-ui` 的控制请求。
    IpcCommandReceived,
    /// 后台同步工作线程更新了连接状态或最近同步摘要。
    SyncStateUpdated,
    /// 会话锁屏或解锁状态改变。
    SessionLockChanged { locked: bool },
    /// 按下系统托管的“暂停/恢复”全局快捷键。
    PauseHotkeyPressed,
}

pub struct WinProcessGuard;

impl WinProcessGuard {
    pub fn init() -> Result<Self, PlatformError> {
        #[cfg(target_os = "windows")]
        unsafe {
            let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        }
        Ok(Self)
    }
}

pub struct SingleInstanceGuard {
    #[cfg(target_os = "windows")]
    handle: HANDLE,
}

impl SingleInstanceGuard {
    pub fn try_acquire() -> Result<Option<Self>, PlatformError> {
        #[cfg(target_os = "windows")]
        unsafe {
            let handle = CreateMutexW(None, false, w!("Local\\ClipDriftDaemonSingleInstance"))
                .map_err(|e| PlatformError::System(format!("创建单实例互斥锁失败：{e}")))?;
            if handle.is_invalid() {
                return Err(PlatformError::System("单实例互斥锁句柄无效".to_owned()));
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                let _ = CloseHandle(handle);
                return Ok(None);
            }
            Ok(Some(Self { handle }))
        }

        #[cfg(not(target_os = "windows"))]
        {
            Ok(Some(Self {}))
        }
    }
}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        unsafe {
            if !self.handle.is_invalid() {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

pub fn query_process_memory_snapshot() -> Option<ProcessMemorySnapshot> {
    #[cfg(target_os = "windows")]
    unsafe {
        let proc = GetCurrentProcess();
        let mut ex2 = PROCESS_MEMORY_COUNTERS_EX2 {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
            ..Default::default()
        };
        if GetProcessMemoryInfo(
            proc,
            (&raw mut ex2).cast::<PROCESS_MEMORY_COUNTERS>(),
            ex2.cb,
        )
        .is_ok()
        {
            return Some(ProcessMemorySnapshot {
                private_working_set_bytes: Some(ex2.PrivateWorkingSetSize as u64),
                working_set_bytes: ex2.WorkingSetSize as u64,
            });
        }

        let mut basic = PROCESS_MEMORY_COUNTERS {
            cb: std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        if GetProcessMemoryInfo(proc, &raw mut basic, basic.cb).is_ok() {
            return Some(ProcessMemorySnapshot {
                private_working_set_bytes: None,
                working_set_bytes: basic.WorkingSetSize as u64,
            });
        }
    }
    None
}

pub fn is_system_dark_mode() -> Option<bool> {
    #[cfg(target_os = "windows")]
    {
        Some(unsafe { crate::tray_menu::win_query_dark_mode_helper() })
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

pub fn spawn_sibling_executable(base_name: &str, args: &[&str]) -> Result<(), PlatformError> {
    let current_exe = std::env::current_exe()
        .map_err(|e| PlatformError::System(format!("获取当前程序路径失败：{e}")))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| PlatformError::System("无法解析当前程序目录".to_owned()))?;

    #[cfg(target_os = "windows")]
    let file_name = if base_name.ends_with(".exe") {
        base_name.to_owned()
    } else {
        format!("{base_name}.exe")
    };
    #[cfg(not(target_os = "windows"))]
    let file_name = base_name.trim_end_matches(".exe").to_owned();

    let target = exe_dir.join(&file_name);
    if !target.exists() {
        return Err(PlatformError::System(format!(
            "未在同目录找到配套程序：{}",
            target.display()
        )));
    }

    Command::new(&target)
        .args(args)
        .spawn()
        .map_err(|e| PlatformError::System(format!("启动 {} 失败：{e}", target.display())))?;
    Ok(())
}

pub fn open_folder_in_file_manager(dir: &Path) -> Result<(), PlatformError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| PlatformError::System(format!("创建目录失败：{e}")))?;
    Command::new("explorer.exe")
        .arg(dir)
        .spawn()
        .map_err(|e| PlatformError::System(format!("打开资源管理器失败：{e}")))?;
    Ok(())
}

#[cfg(target_os = "windows")]
pub(crate) fn watcher_hwnd_raw() -> isize {
    WATCHER_HWND_RAW.load(Ordering::SeqCst)
}

pub fn notify_main_loop_ipc_command() {
    #[cfg(target_os = "windows")]
    post_to_watcher(WM_CLIPDRIFT_IPC_COMMAND);
}

pub fn notify_main_loop_sync_state() {
    #[cfg(target_os = "windows")]
    post_to_watcher(WM_CLIPDRIFT_SYNC_STATE);
}

pub fn request_quit() {
    #[cfg(target_os = "windows")]
    post_to_watcher(WM_CLIPDRIFT_REQUEST_QUIT);
}

#[cfg(target_os = "windows")]
fn post_to_watcher(msg: u32) {
    let raw = WATCHER_HWND_RAW.load(Ordering::SeqCst);
    if raw != 0 {
        unsafe {
            let hwnd = HWND(raw as *mut c_void);
            if IsWindow(Some(hwnd)).as_bool() {
                let _ = PostMessageW(Some(hwnd), msg, WPARAM(0), LPARAM(0));
            }
        }
    }
}

/// 初始化隐藏主监听窗口（必须在创建 `WinSystemTray` 之前在主线程调用）。
pub struct WinMainWindow {
    #[cfg(target_os = "windows")]
    hwnd: HWND,
}

impl WinMainWindow {
    pub fn create() -> Result<Self, PlatformError> {
        #[cfg(target_os = "windows")]
        unsafe {
            let hinstance = GetModuleHandleW(None)
                .map_err(|e| PlatformError::System(format!("获取模块句柄失败：{e}")))?;

            let wc = WNDCLASSW {
                lpfnWndProc: Some(daemon_wnd_proc),
                hInstance: hinstance.into(),
                lpszClassName: w!("ClipDriftDaemonHostWindow"),
                ..Default::default()
            };
            let _ = RegisterClassW(&wc);

            let taskbar_msg = RegisterWindowMessageW(w!("TaskbarCreated"));
            TASKBAR_CREATED_MSG_ID.store(taskbar_msg, Ordering::SeqCst);

            let hwnd = CreateWindowExW(
                WINDOW_EX_STYLE(0),
                w!("ClipDriftDaemonHostWindow"),
                w!("ClipDrift Daemon"),
                WINDOW_STYLE(0),
                0,
                0,
                0,
                0,
                None,
                None,
                Some(hinstance.into()),
                None,
            )
            .map_err(|e| PlatformError::System(format!("创建守护隐藏窗口失败：{e}")))?;

            WATCHER_HWND_RAW.store(hwnd.0 as isize, Ordering::SeqCst);
            let _ = AddClipboardFormatListener(hwnd);
            let _ = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), true);

            Ok(Self { hwnd })
        }

        #[cfg(not(target_os = "windows"))]
        {
            Ok(Self {})
        }
    }
}

impl Drop for WinMainWindow {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        unsafe {
            crate::hotkey::unregister_pause_hotkey();
            let _ = WTSUnRegisterSessionNotification(self.hwnd);
            let _ = RemoveClipboardFormatListener(self.hwnd);
            WATCHER_HWND_RAW.store(0, Ordering::SeqCst);
            if IsWindow(Some(self.hwnd)).as_bool() {
                let _ = DestroyWindow(self.hwnd);
            }
            let _ = SetConsoleCtrlHandler(Some(console_ctrl_handler), false);
        }
    }
}

#[cfg(target_os = "windows")]
type WinEventHandler = Box<dyn FnMut(WinDaemonEvent)>;

#[cfg(target_os = "windows")]
thread_local! {
    static WIN_HANDLER: RefCell<Option<WinEventHandler>> = const { RefCell::new(None) };
}

#[cfg(target_os = "windows")]
fn invoke_win_handler(ev: WinDaemonEvent) {
    WIN_HANDLER.with(|cell| {
        let mut opt = cell.borrow_mut().take();
        if let Some(ref mut f) = opt {
            f(ev);
        }
        if cell.borrow().is_none() {
            *cell.borrow_mut() = opt;
        }
    });
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn console_ctrl_handler(_ctrl_type: u32) -> BOOL {
    request_quit();
    BOOL(1)
}

#[cfg(target_os = "windows")]
unsafe extern "system" fn daemon_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let taskbar_created = TASKBAR_CREATED_MSG_ID.load(Ordering::SeqCst);
    if taskbar_created != 0 && msg == taskbar_created {
        invoke_win_handler(WinDaemonEvent::ShellRestarted);
        return LRESULT(0);
    }

    match msg {
        WM_CLIPBOARDUPDATE => {
            invoke_win_handler(WinDaemonEvent::ClipboardChanged);
            LRESULT(0)
        }
        WM_CLIPDRIFT_TRAY_CALLBACK => {
            let mouse_msg = (lparam.0 & 0xFFFF) as u32;
            if mouse_msg == WM_RBUTTONUP {
                unsafe {
                    let _ = PostMessageW(Some(hwnd), WM_CLIPDRIFT_TRAY_MENU, WPARAM(0), LPARAM(0));
                }
            } else if mouse_msg == WM_LBUTTONDBLCLK {
                unsafe {
                    let _ =
                        PostMessageW(Some(hwnd), WM_CLIPDRIFT_TRAY_DBLCLICK, WPARAM(0), LPARAM(0));
                }
            }
            LRESULT(0)
        }
        WM_CLIPDRIFT_TRAY_MENU => {
            invoke_win_handler(WinDaemonEvent::TrayContextMenuRequested);
            LRESULT(0)
        }
        WM_CLIPDRIFT_TRAY_DBLCLICK => {
            invoke_win_handler(WinDaemonEvent::TrayDoubleClicked);
            LRESULT(0)
        }
        WM_CLIPDRIFT_IPC_COMMAND => {
            invoke_win_handler(WinDaemonEvent::IpcCommandReceived);
            LRESULT(0)
        }
        WM_CLIPDRIFT_SYNC_STATE => {
            invoke_win_handler(WinDaemonEvent::SyncStateUpdated);
            LRESULT(0)
        }
        WM_WTSSESSION_CHANGE => {
            let code = wparam.0 as u32;
            if code == WTS_SESSION_LOCK {
                invoke_win_handler(WinDaemonEvent::SessionLockChanged { locked: true });
            } else if code == WTS_SESSION_UNLOCK {
                invoke_win_handler(WinDaemonEvent::SessionLockChanged { locked: false });
            }
            LRESULT(0)
        }
        WM_HOTKEY => {
            if wparam.0 as i32 == crate::hotkey::PAUSE_HOTKEY_WIN_ID {
                invoke_win_handler(WinDaemonEvent::PauseHotkeyPressed);
            }
            LRESULT(0)
        }
        WM_CLIPDRIFT_REQUEST_QUIT | WM_CLOSE => {
            unsafe {
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe {
                PostQuitMessage(0);
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// 运行零轮询 Win32 主消息泵。
pub fn run_event_loop<F>(handler: F) -> Result<(), PlatformError>
where
    F: FnMut(WinDaemonEvent),
{
    #[cfg(target_os = "windows")]
    unsafe {
        let boxed: Box<dyn FnMut(WinDaemonEvent) + '_> = Box::new(handler);
        let static_boxed: WinEventHandler = std::mem::transmute(boxed);
        WIN_HANDLER.with(|cell| {
            *cell.borrow_mut() = Some(static_boxed);
        });

        let mut msg = MSG::default();
        while GetMessageW(&raw mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }

        WIN_HANDLER.with(|cell| {
            *cell.borrow_mut() = None;
        });
        Ok(())
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = handler;
        Err(PlatformError::System(
            "Win32 事件循环仅在 Windows 上可用".to_owned(),
        ))
    }
}
