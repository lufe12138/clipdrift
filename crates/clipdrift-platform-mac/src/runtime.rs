//! macOS 运行时守卫、单实例文件锁、Mach 内存采样（与活动监视器一致）及 AppKit `Accessory` 事件循环。

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::PlatformError;
use crate::tray::TrayMenuAction;

/// 进程物理内存占用快照。
#[derive(Debug, Clone, Copy, Default)]
pub struct ProcessMemorySnapshot {
    /// macOS `phys_footprint`（与“活动监视器”内存列口径一致）。
    pub private_working_set_bytes: Option<u64>,
    /// Mach `resident_size`（RSS）。
    pub working_set_bytes: u64,
}

/// 投递给 macOS 守护主循环的事件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacDaemonEvent {
    /// 主定时器检测到本机 `NSPasteboard.changeCount` 变化。
    ClipboardChanged,
    /// 本地 Unix Socket 收到来自 `clipdrift-ui` 或 CLI 的控制请求。
    IpcCommandReceived,
    /// 后台同步工作线程通知连接状态或最近同步摘要已变更，需刷新菜单栏显示。
    SyncStateUpdated,
    /// 锁屏/休眠或亮屏解锁状态改变。
    ScreenSleepChanged { asleep_or_locked: bool },
    /// 用户按下已注册的系统托管“暂停/恢复”全局快捷键。
    PauseHotkeyPressed,
    /// 菜单栏点击动作。
    TrayAction(TrayMenuAction),
}

/// 初始化 macOS AppKit 运行环境为 `Accessory`（无 Dock 图标、仅顶部菜单栏常驻）。
pub struct MacProcessGuard;

impl MacProcessGuard {
    pub fn init() -> Result<Self, PlatformError> {
        #[cfg(target_os = "macos")]
        {
            use objc2::MainThreadMarker;
            use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy};

            let mtm = MainThreadMarker::new().ok_or_else(|| {
                PlatformError::System("clipdriftd 必须在 macOS 主线程初始化".to_owned())
            })?;
            let app = NSApplication::sharedApplication(mtm);
            app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        }
        Ok(Self)
    }
}

/// 基于内核 `flock` 的跨进程单实例独占锁（异常退出后由内核自动回收，零残留死锁）。
pub struct SingleInstanceGuard {
    #[cfg(unix)]
    _file: std::fs::File,
}

impl SingleInstanceGuard {
    pub fn try_acquire() -> Result<Option<Self>, PlatformError> {
        #[cfg(unix)]
        {
            use std::fs::{self, OpenOptions};
            use std::os::unix::io::AsRawFd;
            use clipdrift_core::app_data_dir;

            let dir = app_data_dir().map_err(|e| PlatformError::System(e.to_string()))?;
            fs::create_dir_all(&dir)
                .map_err(|e| PlatformError::System(format!("创建应用数据目录失败：{e}")))?;
            let lock_path = dir.join("clipdriftd.lock");
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .map_err(|e| PlatformError::System(format!("打开单实例锁文件失败：{e}")))?;

            const LOCK_EX: i32 = 2;
            const LOCK_NB: i32 = 4;
            unsafe extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
            if rc != 0 {
                return Ok(None);
            }
            Ok(Some(Self { _file: file }))
        }

        #[cfg(not(unix))]
        {
            Ok(Some(Self {}))
        }
    }
}

/// 为 `clipdrift-ui` 安装标准 macOS 应用与编辑菜单，保证 WKWebView 输入框支持 `Cmd+C / V / X / A / Z / W / Q`。
pub fn install_ui_standard_menu() {
    #[cfg(target_os = "macos")]
    {
        use objc2::{MainThreadMarker, sel};
        use objc2_app_kit::{NSApplication, NSMenu, NSMenuItem};
        use objc2_foundation::NSString;

        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        let main_menu = NSMenu::new(mtm);

        let app_menu_item = NSMenuItem::new(mtm);
        let app_menu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("ClipDrift"));
        let quit_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                mtm.alloc(),
                &NSString::from_str("退出 ClipDrift 设置中心"),
                Some(sel!(terminate:)),
                &NSString::from_str("q"),
            )
        };
        app_menu.addItem(&quit_item);
        app_menu_item.setSubmenu(Some(&app_menu));
        main_menu.addItem(&app_menu_item);

        let edit_menu_item = NSMenuItem::new(mtm);
        let edit_menu = NSMenu::initWithTitle(mtm.alloc(), &NSString::from_str("编辑"));
        let entries: [(&str, objc2::runtime::Sel, &str); 6] = [
            ("撤销", sel!(undo:), "z"),
            ("剪切", sel!(cut:), "x"),
            ("复制", sel!(copy:), "c"),
            ("粘贴", sel!(paste:), "v"),
            ("全选", sel!(selectAll:), "a"),
            ("关闭窗口", sel!(performClose:), "w"),
        ];
        for (title, action, key) in entries {
            let item = unsafe {
                NSMenuItem::initWithTitle_action_keyEquivalent(
                    mtm.alloc(),
                    &NSString::from_str(title),
                    Some(action),
                    &NSString::from_str(key),
                )
            };
            edit_menu.addItem(&item);
        }
        edit_menu_item.setSubmenu(Some(&edit_menu));
        main_menu.addItem(&edit_menu_item);

        app.setMainMenu(Some(&main_menu));
    }
}

/// 主动通知 macOS `libmalloc` 立即把已释放但尚未交还操作系统的空闲堆内存页归还内核。
///
/// 在完成 `Argon2id`（64 MiB）密钥派生、首次 TLS 证书库初始化或大 PNG 图片同步释放缓冲后调用，
/// 可消除分配器“懒归还”导致的 `phys_footprint` 虚高，零额外依赖。
pub fn release_unused_memory_to_os() {
    #[cfg(target_os = "macos")]
    {
        use std::ffi::c_void;

        unsafe extern "C" {
            fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
        }
        // SAFETY: 按 macOS <malloc/malloc.h> 官方规范，zone=NULL 且 goal=0 表示尽力归还全部区域的空闲内存页。
        unsafe {
            let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
        }
    }
}

/// 查询当前进程的 `phys_footprint` 与 `resident_size`。
pub fn query_process_memory_snapshot() -> Option<ProcessMemorySnapshot> {
    #[cfg(target_os = "macos")]
    {
        const TASK_VM_INFO: u32 = 22;
        const TASK_VM_INFO_COUNT: u32 =
            (std::mem::size_of::<TaskVmInfoRaw>() / std::mem::size_of::<u32>()) as u32;

        #[repr(C)]
        struct TaskVmInfoRaw {
            virtual_size: u64,
            region_count: i32,
            page_size: i32,
            resident_size: u64,
            resident_size_peak: u64,
            device: u64,
            device_peak: u64,
            internal: u64,
            internal_peak: u64,
            external: u64,
            external_peak: u64,
            reusable: u64,
            reusable_peak: u64,
            purgeable_volatile_pmap: u64,
            purgeable_volatile_resident: u64,
            purgeable_volatile_virtual: u64,
            compressed: u64,
            compressed_peak: u64,
            compressed_lifetime: u64,
            phys_footprint: u64,
            _tail: [u64; 16],
        }

        unsafe extern "C" {
            static mach_task_self_: u32;
            fn task_info(
                target_task: u32,
                flavor: u32,
                task_info_out: *mut u32,
                task_info_out_cnt: *mut u32,
            ) -> i32;
        }

        let mut info = unsafe { std::mem::zeroed::<TaskVmInfoRaw>() };
        let mut count = TASK_VM_INFO_COUNT;
        let kr = unsafe {
            task_info(
                mach_task_self_,
                TASK_VM_INFO,
                (&raw mut info).cast::<u32>(),
                &raw mut count,
            )
        };
        if kr == 0 {
            return Some(ProcessMemorySnapshot {
                private_working_set_bytes: Some(info.phys_footprint),
                working_set_bytes: info.resident_size,
            });
        }
    }
    None
}

/// 查询当前 macOS 系统是否处于深色外观模式。
pub fn is_system_dark_mode() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        use objc2_foundation::{NSString, NSUserDefaults};

        let defaults = NSUserDefaults::standardUserDefaults();
        let key = NSString::from_str("AppleInterfaceStyle");
        let is_dark = defaults
            .stringForKey(&key)
            .is_some_and(|s| s.to_string().eq_ignore_ascii_case("Dark"));
        Some(is_dark)
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// 按名称拉起同目录下的兄弟二进制（如 `clipdriftd` <-> `clipdrift-ui`）。
pub fn spawn_sibling_executable(stem_name: &str, args: &[&str]) -> Result<(), PlatformError> {
    let exe = std::env::current_exe()
        .map_err(|e| PlatformError::System(format!("获取当前程序路径失败：{e}")))?;
    let dir = exe
        .parent()
        .ok_or_else(|| PlatformError::System("无法解析当前程序目录".to_owned()))?;
    let target: PathBuf = dir.join(stem_name);
    if !target.is_file() {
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

/// 在 Finder 中打开指定文件夹（如 `logs/` 目录，若尚不存在则先自动创建）。
pub fn open_folder_in_file_manager(dir: &Path) -> Result<(), PlatformError> {
    std::fs::create_dir_all(dir)
        .map_err(|e| PlatformError::System(format!("创建目录失败：{e}")))?;
    Command::new("open")
        .arg(dir)
        .spawn()
        .map_err(|e| PlatformError::System(format!("打开文件夹失败：{e}")))?;
    Ok(())
}

/// 通过 macOS 原生 `NSFileManager::trashItemAtURL` 将指定文件或 `.app` 应用包安全移入废纸篓（免 Finder 自动化权限，可随时从废纸篓恢复）。
pub fn move_path_to_trash(path: &Path) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        use objc2_foundation::{NSFileManager, NSString, NSURL};

        let path_str = NSString::from_str(&path.to_string_lossy());
        let url = NSURL::fileURLWithPath(&path_str);
        let fm = NSFileManager::defaultManager();
        fm.trashItemAtURL_resultingItemURL_error(&url, None)
            .map_err(|err| {
                PlatformError::System(format!(
                    "将 {} 移入废纸篓失败：{}",
                    path.display(),
                    err.localizedDescription()
                ))
            })
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        Err(PlatformError::System(
            "移入废纸篓接口仅在 macOS 上可用".to_owned(),
        ))
    }
}

/// 当守护进程退出时，顺手关闭打开中的兄弟设置窗口 `clipdrift-ui`。
pub fn close_sibling_ui_windows() {
    #[cfg(target_os = "macos")]
    {
        use objc2_app_kit::{NSRunningApplication, NSWorkspace};

        let current = NSRunningApplication::currentApplication();
        let apps = NSWorkspace::sharedWorkspace().runningApplications();
        for i in 0..apps.count() {
            let app = apps.objectAtIndex(i);
            if app == current {
                continue;
            }
            let is_ui = app
                .executableURL()
                .and_then(|u| u.lastPathComponent())
                .is_some_and(|name| name.to_string() == "clipdrift-ui");
            if is_ui {
                let _ = app.terminate();
            }
        }
    }
}

pub fn notify_main_loop_ipc_command() {
    post_mac_event(MacDaemonEvent::IpcCommandReceived);
}

pub fn notify_main_loop_sync_state() {
    post_mac_event(MacDaemonEvent::SyncStateUpdated);
}

pub fn request_quit() {
    #[cfg(target_os = "macos")]
    mac_loop::request_app_stop();
}

pub(crate) fn post_mac_event(event: MacDaemonEvent) {
    #[cfg(target_os = "macos")]
    mac_loop::dispatch_event_to_main(event);
    #[cfg(not(target_os = "macos"))]
    let _ = event;
}

/// 运行基于 `NSApplication` 的主事件循环（整合菜单栏、锁屏/休眠停检、剪贴板 `changeCount` 低频探测与 POSIX 优雅退出）。
pub fn run_event_loop<F>(handler: F) -> Result<(), PlatformError>
where
    F: FnMut(MacDaemonEvent),
{
    #[cfg(target_os = "macos")]
    {
        mac_loop::run(handler)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = handler;
        Err(PlatformError::System(
            "macOS 事件循环仅在 macOS 上可用".to_owned(),
        ))
    }
}

#[cfg(target_os = "macos")]
mod mac_loop {
    use std::cell::{Cell, RefCell};
    use std::sync::atomic::{AtomicBool, Ordering};

    use block2::RcBlock;
    use dispatch2::DispatchQueue;
    use objc2::MainThreadMarker;
    use objc2_app_kit::{
        NSApplication, NSEvent, NSEventModifierFlags, NSEventType, NSWorkspace,
        NSWorkspaceScreensDidSleepNotification, NSWorkspaceScreensDidWakeNotification,
    };
    use objc2_foundation::{NSDistributedNotificationCenter, NSPoint, NSString, NSTimer};

    use super::MacDaemonEvent;
    use crate::{PlatformError, current_change_count, hotkey, is_screen_locked};

    type EventHandler = Box<dyn FnMut(MacDaemonEvent)>;

    thread_local! {
        static MAIN_HANDLER: RefCell<Option<EventHandler>> = const { RefCell::new(None) };
    }

    static SIGNAL_QUIT_REQUESTED: AtomicBool = AtomicBool::new(false);
    static SCREEN_ASLEEP_OR_LOCKED: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_termination_signal(_sig: i32) {
        SIGNAL_QUIT_REQUESTED.store(true, Ordering::SeqCst);
    }

    fn invoke_handler_on_main(event: MacDaemonEvent) {
        objc2::rc::autoreleasepool(|_| {
            MAIN_HANDLER.with(|cell| {
                let mut handler_opt = cell.borrow_mut().take();
                if let Some(ref mut f) = handler_opt {
                    f(event);
                }
                if cell.borrow().is_none() {
                    *cell.borrow_mut() = handler_opt;
                }
            });
        });
    }

    pub(super) fn dispatch_event_to_main(event: MacDaemonEvent) {
        DispatchQueue::main().exec_async(move || {
            invoke_handler_on_main(event);
        });
    }

    pub(super) fn request_app_stop() {
        DispatchQueue::main().exec_async(|| {
            if let Some(mtm) = MainThreadMarker::new() {
                let app = NSApplication::sharedApplication(mtm);
                app.stop(None);
                if let Some(dummy) = NSEvent::otherEventWithType_location_modifierFlags_timestamp_windowNumber_context_subtype_data1_data2(
                    NSEventType::ApplicationDefined,
                    NSPoint::new(0.0, 0.0),
                    NSEventModifierFlags::empty(),
                    0.0,
                    0,
                    None,
                    0,
                    0,
                    0,
                ) {
                    app.postEvent_atStart(&dummy, true);
                }
            }
        });
    }

    pub(super) fn run<F>(handler: F) -> Result<(), PlatformError>
    where
        F: FnMut(MacDaemonEvent),
    {
        let mtm = MainThreadMarker::new().ok_or_else(|| {
            PlatformError::System("run_event_loop 必须在 macOS 主线程调用".to_owned())
        })?;

        unsafe extern "C" {
            fn signal(sig: i32, handler: extern "C" fn(i32)) -> usize;
        }
        const SIGINT: i32 = 2;
        const SIGTERM: i32 = 15;
        SIGNAL_QUIT_REQUESTED.store(false, Ordering::SeqCst);
        SCREEN_ASLEEP_OR_LOCKED.store(is_screen_locked(), Ordering::SeqCst);
        unsafe {
            signal(SIGINT, handle_termination_signal);
            signal(SIGTERM, handle_termination_signal);
        }

        let boxed: Box<dyn FnMut(MacDaemonEvent) + '_> = Box::new(handler);
        let static_boxed: EventHandler = unsafe { std::mem::transmute(boxed) };
        MAIN_HANDLER.with(|cell| {
            *cell.borrow_mut() = Some(static_boxed);
        });

        let app = NSApplication::sharedApplication(mtm);

        // 监听系统锁屏/解锁与息屏/亮屏通知（锁屏期间完全停止剪贴板探测，解锁即刻恢复）
        let dist_nc = NSDistributedNotificationCenter::defaultCenter();
        let lock_name = NSString::from_str("com.apple.screenIsLocked");
        let unlock_name = NSString::from_str("com.apple.screenIsUnlocked");
        let lock_block =
            RcBlock::new(|_note: std::ptr::NonNull<objc2_foundation::NSNotification>| {
                SCREEN_ASLEEP_OR_LOCKED.store(true, Ordering::SeqCst);
                invoke_handler_on_main(MacDaemonEvent::ScreenSleepChanged {
                    asleep_or_locked: true,
                });
            });
        let unlock_block =
            RcBlock::new(|_note: std::ptr::NonNull<objc2_foundation::NSNotification>| {
                SCREEN_ASLEEP_OR_LOCKED.store(false, Ordering::SeqCst);
                invoke_handler_on_main(MacDaemonEvent::ScreenSleepChanged {
                    asleep_or_locked: false,
                });
            });
        let lock_obs = unsafe {
            dist_nc.addObserverForName_object_queue_usingBlock(
                Some(&lock_name),
                None,
                None,
                &lock_block,
            )
        };
        let unlock_obs = unsafe {
            dist_nc.addObserverForName_object_queue_usingBlock(
                Some(&unlock_name),
                None,
                None,
                &unlock_block,
            )
        };

        let ws_nc = NSWorkspace::sharedWorkspace().notificationCenter();
        let sleep_block =
            RcBlock::new(|_note: std::ptr::NonNull<objc2_foundation::NSNotification>| {
                SCREEN_ASLEEP_OR_LOCKED.store(true, Ordering::SeqCst);
                invoke_handler_on_main(MacDaemonEvent::ScreenSleepChanged {
                    asleep_or_locked: true,
                });
            });
        let wake_block =
            RcBlock::new(|_note: std::ptr::NonNull<objc2_foundation::NSNotification>| {
                SCREEN_ASLEEP_OR_LOCKED.store(false, Ordering::SeqCst);
                invoke_handler_on_main(MacDaemonEvent::ScreenSleepChanged {
                    asleep_or_locked: false,
                });
            });
        let sleep_obs = unsafe {
            ws_nc.addObserverForName_object_queue_usingBlock(
                Some(NSWorkspaceScreensDidSleepNotification),
                None,
                None,
                &sleep_block,
            )
        };
        let wake_obs = unsafe {
            ws_nc.addObserverForName_object_queue_usingBlock(
                Some(NSWorkspaceScreensDidWakeNotification),
                None,
                None,
                &wake_block,
            )
        };

        // 0.35s 极轻主循环定时器：仅在未锁屏时读取一次 `NSPasteboard.changeCount` 整数（< 0.01ms），无需额外线程
        let last_count = Cell::new(current_change_count());
        let tick_block = RcBlock::new(move |_timer: std::ptr::NonNull<NSTimer>| {
            if SIGNAL_QUIT_REQUESTED.load(Ordering::SeqCst) {
                request_app_stop();
                return;
            }
            if SCREEN_ASLEEP_OR_LOCKED.load(Ordering::SeqCst) {
                return;
            }
            let cur = current_change_count();
            if cur != last_count.get() {
                last_count.set(cur);
                invoke_handler_on_main(MacDaemonEvent::ClipboardChanged);
            }
        });
        let tick_timer = unsafe {
            NSTimer::scheduledTimerWithTimeInterval_repeats_block(0.35, true, &tick_block)
        };

        app.run();

        hotkey::unregister_pause_hotkey();
        tick_timer.invalidate();
        unsafe {
            use objc2::rc::Retained;
            use objc2::runtime::AnyObject;
            dist_nc.removeObserver(&*Retained::as_ptr(&lock_obs).cast::<AnyObject>());
            dist_nc.removeObserver(&*Retained::as_ptr(&unlock_obs).cast::<AnyObject>());
            ws_nc.removeObserver(&*Retained::as_ptr(&sleep_obs).cast::<AnyObject>());
            ws_nc.removeObserver(&*Retained::as_ptr(&wake_obs).cast::<AnyObject>());
        }
        MAIN_HANDLER.with(|cell| {
            *cell.borrow_mut() = None;
        });

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_unused_memory_to_os_executes_safely() {
        // 模拟一次临时大缓冲分配与释放后触发系统空闲堆页归还，确保 FFI 调用零崩溃
        let mut buf = vec![0x5Au8; 4 * 1024 * 1024];
        std::hint::black_box(&mut buf);
        drop(buf);
        release_unused_memory_to_os();
    }
}
