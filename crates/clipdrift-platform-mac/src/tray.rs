//! macOS 顶部菜单栏原生状态图标（`NSStatusBar` + 黑白模板图标 + `NSMenu`）。
//!
//! 严格接入方案 A 正式模板图标资产 `assets/menubar-template@2x.png`，零 WebView、零 Dock 图标。

use crate::PlatformError;

/// 菜单栏下拉菜单触发的用户动作（与 Windows 托盘菜单语义完全对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayMenuAction {
    OpenSettings,
    OpenDiagnostics,
    OpenLogsFolder,
    TogglePause,
    PullNow,
    Quit,
}

/// 供菜单栏实时刷新展示的状态快照。
#[derive(Debug, Clone)]
pub struct MacTrayState {
    pub status_label: String,
    pub memory_badge: String,
    pub version_label: String,
    pub latest_summary: String,
    pub is_paused: bool,
}

pub struct MacSystemTray {
    #[cfg(target_os = "macos")]
    inner: mac_impl::TrayHandle,
}

impl MacSystemTray {
    pub fn new(tooltip: &str, initial_state: &MacTrayState) -> Result<Self, PlatformError> {
        #[cfg(target_os = "macos")]
        {
            Ok(Self {
                inner: mac_impl::TrayHandle::new(tooltip, initial_state)?,
            })
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (tooltip, initial_state);
            Ok(Self {})
        }
    }

    pub fn update_state(&self, tooltip: &str, state: &MacTrayState) {
        #[cfg(target_os = "macos")]
        self.inner.update_state(tooltip, state);
        #[cfg(not(target_os = "macos"))]
        let _ = (tooltip, state);
    }
}

pub fn show_info_dialog(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    mac_impl::show_alert(title, body, false);
    #[cfg(not(target_os = "macos"))]
    let _ = (title, body);
}

#[cfg(target_os = "macos")]
mod mac_impl {
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::{AnyThread, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{
        NSAlert, NSAlertStyle, NSApplication, NSImage, NSMenu, NSMenuItem, NSStatusBar,
        NSStatusItem, NSVariableStatusItemLength,
    };
    use objc2_foundation::{NSData, NSObject, NSSize, NSString};

    use super::{MacTrayState, TrayMenuAction};
    use crate::PlatformError;
    use crate::runtime::{MacDaemonEvent, post_mac_event, release_unused_memory_to_os};

    const MENUBAR_TEMPLATE_PNG: &[u8] =
        include_bytes!("../../../assets/menubar-template@2x.png");

    define_class!(
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "ClipDriftMenuTarget"]
        struct MenuActionTarget;

        impl MenuActionTarget {
            #[unsafe(method(onOpenSettings:))]
            fn on_open_settings(&self, _sender: Option<&NSObject>) {
                post_mac_event(MacDaemonEvent::TrayAction(TrayMenuAction::OpenSettings));
            }

            #[unsafe(method(onOpenDiagnostics:))]
            fn on_open_diagnostics(&self, _sender: Option<&NSObject>) {
                post_mac_event(MacDaemonEvent::TrayAction(TrayMenuAction::OpenDiagnostics));
            }

            #[unsafe(method(onOpenLogsFolder:))]
            fn on_open_logs_folder(&self, _sender: Option<&NSObject>) {
                post_mac_event(MacDaemonEvent::TrayAction(TrayMenuAction::OpenLogsFolder));
            }

            #[unsafe(method(onTogglePause:))]
            fn on_toggle_pause(&self, _sender: Option<&NSObject>) {
                post_mac_event(MacDaemonEvent::TrayAction(TrayMenuAction::TogglePause));
            }

            #[unsafe(method(onPullNow:))]
            fn on_pull_now(&self, _sender: Option<&NSObject>) {
                post_mac_event(MacDaemonEvent::TrayAction(TrayMenuAction::PullNow));
            }

            #[unsafe(method(onQuit:))]
            fn on_quit(&self, _sender: Option<&NSObject>) {
                post_mac_event(MacDaemonEvent::TrayAction(TrayMenuAction::Quit));
            }
        }
    );

    impl MenuActionTarget {
        fn new(mtm: MainThreadMarker) -> Retained<Self> {
            let this = mtm.alloc::<Self>().set_ivars(());
            unsafe { msg_send![super(this), init] }
        }
    }

    pub(super) struct TrayHandle {
        status_item: Retained<NSStatusItem>,
        _target: Retained<MenuActionTarget>,
        header_item: Retained<NSMenuItem>,
        summary_item: Retained<NSMenuItem>,
        pause_item: Retained<NSMenuItem>,
        pull_item: Retained<NSMenuItem>,
    }

    impl TrayHandle {
        pub(super) fn new(tooltip: &str, state: &MacTrayState) -> Result<Self, PlatformError> {
            let handle = autoreleasepool(|_| -> Result<Self, PlatformError> {
                let mtm = MainThreadMarker::new().ok_or_else(|| {
                    PlatformError::System("创建 macOS 菜单栏图标必须在主线程执行".to_owned())
                })?;
                let bar = NSStatusBar::systemStatusBar();
                let status_item = bar.statusItemWithLength(NSVariableStatusItemLength);

                if let Some(button) = status_item.button(mtm) {
                    let data = NSData::with_bytes(MENUBAR_TEMPLATE_PNG);
                    if let Some(img) = NSImage::initWithData(NSImage::alloc(), &data) {
                        img.setSize(NSSize::new(18.0, 18.0));
                        img.setTemplate(true);
                        button.setImage(Some(&img));
                    } else {
                        button.setTitle(&NSString::from_str("CD"));
                    }
                    button.setToolTip(Some(&NSString::from_str(tooltip)));
                }

                let target = MenuActionTarget::new(mtm);
                let menu = NSMenu::new(mtm);
                menu.setAutoenablesItems(false);

                let header_item = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str("ClipDrift · 就绪"),
                        None,
                        &NSString::from_str(""),
                    )
                };
                header_item.setEnabled(false);
                menu.addItem(&header_item);

                let summary_item = unsafe {
                    NSMenuItem::initWithTitle_action_keyEquivalent(
                        mtm.alloc(),
                        &NSString::from_str("最近：暂无同步记录"),
                        None,
                        &NSString::from_str(""),
                    )
                };
                summary_item.setEnabled(false);
                menu.addItem(&summary_item);
                menu.addItem(&NSMenuItem::separatorItem(mtm));

                let add_action = |title: &str, action: objc2::runtime::Sel| -> Retained<NSMenuItem> {
                    let item = unsafe {
                        NSMenuItem::initWithTitle_action_keyEquivalent(
                            mtm.alloc(),
                            &NSString::from_str(title),
                            Some(action),
                            &NSString::from_str(""),
                        )
                    };
                    unsafe { item.setTarget(Some(&target)) };
                    menu.addItem(&item);
                    item
                };

                let _open_settings = add_action("打开设置中心...", sel!(onOpenSettings:));
                let pause_item = add_action("暂停剪贴板同步", sel!(onTogglePause:));
                let pull_item = add_action("立即拉取远端剪贴板", sel!(onPullNow:));
                menu.addItem(&NSMenuItem::separatorItem(mtm));

                let _diag_item = add_action("诊断与日志...", sel!(onOpenDiagnostics:));
                let _logs_dir_item = add_action("打开日志文件夹", sel!(onOpenLogsFolder:));
                menu.addItem(&NSMenuItem::separatorItem(mtm));

                let _quit_item = add_action("退出 ClipDrift", sel!(onQuit:));

                status_item.setMenu(Some(&menu));

                let handle = Self {
                    status_item,
                    _target: target,
                    header_item,
                    summary_item,
                    pause_item,
                    pull_item,
                };
                handle.update_state(tooltip, state);
                Ok(handle)
            })?;
            release_unused_memory_to_os();
            Ok(handle)
        }

        pub(super) fn update_state(&self, tooltip: &str, state: &MacTrayState) {
            autoreleasepool(|_| {
                if let Some(mtm) = MainThreadMarker::new()
                    && let Some(button) = self.status_item.button(mtm)
                {
                    button.setToolTip(Some(&NSString::from_str(tooltip)));
                    button.setAlphaValue(if state.is_paused { 0.45 } else { 1.0 });
                }

                let title = if state.memory_badge.is_empty() {
                    format!("ClipDrift {} · {}", state.version_label, state.status_label)
                } else {
                    format!(
                        "ClipDrift {} · {} ({})",
                        state.version_label, state.status_label, state.memory_badge
                    )
                };
                self.header_item.setTitle(&NSString::from_str(&title));
                self.summary_item
                    .setTitle(&NSString::from_str(&state.latest_summary));
                self.pause_item.setTitle(&NSString::from_str(if state.is_paused {
                    "恢复剪贴板同步"
                } else {
                    "暂停剪贴板同步"
                }));
                self.pull_item.setEnabled(!state.is_paused);
            });
        }
    }

    impl Drop for TrayHandle {
        fn drop(&mut self) {
            let bar = NSStatusBar::systemStatusBar();
            bar.removeStatusItem(&self.status_item);
        }
    }

    pub(super) fn show_alert(title: &str, body: &str, is_error: bool) {
        let Some(mtm) = MainThreadMarker::new() else {
            return;
        };
        let app = NSApplication::sharedApplication(mtm);
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);

        let alert = NSAlert::new(mtm);
        alert.setAlertStyle(if is_error {
            NSAlertStyle::Critical
        } else {
            NSAlertStyle::Informational
        });
        alert.setMessageText(&NSString::from_str(title));
        alert.setInformativeText(&NSString::from_str(body));
        alert.addButtonWithTitle(&NSString::from_str("确定"));
        alert.runModal();
    }
}
