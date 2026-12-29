//! 原生 Win32 高分屏自定义托盘浮窗菜单（离屏 DIB + 解析式 SDF 圆角抗锯齿渲染，零 WebView，关闭即销毁 0 MB）。

use clipdrift_core::{AccentColor, ThemeMode};

use crate::tray::TrayMenuAction;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayStatusTone {
    Connected,
    Paused,
    Warning,
}

#[derive(Debug, Clone)]
pub struct TrayMenuState {
    pub status_label: String,
    pub memory_badge: String,
    pub version_label: String,
    pub latest_summary: String,
    pub status_tone: TrayStatusTone,
    pub is_paused: bool,
    pub theme: ThemeMode,
    pub accent: AccentColor,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
enum MenuRowKind {
    PrimaryAction {
        action: TrayMenuAction,
        icon: MenuIcon,
        label: &'static str,
    },
    Action {
        action: TrayMenuAction,
        icon: MenuIcon,
        label: &'static str,
        danger: bool,
    },
    Divider,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MenuIcon {
    Settings,
    Pause,
    Play,
    Pull,
    Diagnostics,
    Folder,
    Quit,
}

#[derive(Debug, Clone, Copy)]
struct MenuRowLayout {
    kind: MenuRowKind,
    top: i32,
    height: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rgb(u8, u8, u8);

impl Rgb {
    #[cfg(target_os = "windows")]
    fn to_colorref(self) -> u32 {
        u32::from(self.0) | (u32::from(self.1) << 8) | (u32::from(self.2) << 16)
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy)]
struct MenuPalette {
    is_dark: bool,
    bg: Rgb,
    border: Rgb,
    header_bg: Rgb,
    header_border: Rgb,
    hover_bg: Rgb,
    danger_hover_bg: Rgb,
    divider: Rgb,
    text_primary: Rgb,
    text_secondary: Rgb,
    accent: Rgb,
    accent_soft_bg: Rgb,
    danger: Rgb,
    status_green: Rgb,
    status_amber: Rgb,
    status_slate: Rgb,
    badge_bg: Rgb,
}

fn resolve_palette(is_dark: bool, accent: AccentColor) -> MenuPalette {
    let (accent_rgb, accent_soft_bg) = if is_dark {
        match accent {
            AccentColor::Teal => (Rgb(45, 212, 191), Rgb(17, 50, 56)),
            AccentColor::Blue => (Rgb(56, 189, 248), Rgb(22, 46, 72)),
            AccentColor::Indigo => (Rgb(129, 140, 248), Rgb(36, 36, 72)),
            AccentColor::Amber => (Rgb(251, 191, 36), Rgb(56, 44, 22)),
            AccentColor::Slate => (Rgb(148, 163, 184), Rgb(36, 43, 56)),
        }
    } else {
        match accent {
            AccentColor::Teal => (Rgb(13, 148, 136), Rgb(230, 250, 247)),
            AccentColor::Blue => (Rgb(2, 132, 199), Rgb(232, 244, 255)),
            AccentColor::Indigo => (Rgb(79, 70, 229), Rgb(238, 240, 255)),
            AccentColor::Amber => (Rgb(192, 101, 0), Rgb(254, 243, 230)),
            AccentColor::Slate => (Rgb(71, 85, 105), Rgb(241, 245, 249)),
        }
    };

    if is_dark {
        MenuPalette {
            is_dark: true,
            bg: Rgb(17, 23, 34),
            border: Rgb(42, 52, 68),
            header_bg: Rgb(24, 32, 46),
            header_border: Rgb(39, 50, 68),
            hover_bg: Rgb(33, 43, 60),
            danger_hover_bg: Rgb(54, 24, 32),
            divider: Rgb(36, 45, 61),
            text_primary: Rgb(241, 245, 249),
            text_secondary: Rgb(148, 163, 184),
            accent: accent_rgb,
            accent_soft_bg,
            danger: Rgb(248, 113, 113),
            status_green: Rgb(45, 212, 191),
            status_amber: Rgb(251, 191, 36),
            status_slate: Rgb(148, 163, 184),
            badge_bg: Rgb(35, 45, 64),
        }
    } else {
        MenuPalette {
            is_dark: false,
            bg: Rgb(255, 255, 255),
            border: Rgb(226, 232, 240),
            header_bg: Rgb(246, 249, 252),
            header_border: Rgb(232, 238, 245),
            hover_bg: Rgb(241, 245, 249),
            danger_hover_bg: Rgb(254, 242, 242),
            divider: Rgb(238, 242, 246),
            text_primary: Rgb(15, 23, 42),
            text_secondary: Rgb(100, 116, 139),
            accent: accent_rgb,
            accent_soft_bg,
            danger: Rgb(220, 38, 38),
            status_green: Rgb(13, 148, 136),
            status_amber: Rgb(217, 119, 6),
            status_slate: Rgb(100, 116, 139),
            badge_bg: Rgb(234, 240, 247),
        }
    }
}

const LOGICAL_WIDTH: i32 = 284;
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
const LOGICAL_PAD_X: i32 = 10;
const LOGICAL_PAD_TOP: i32 = 10;
const LOGICAL_PAD_BOTTOM: i32 = 8;
const LOGICAL_HEADER_HEIGHT: i32 = 74;
const LOGICAL_HEADER_GAP: i32 = 8;

fn build_menu_layout(state: &TrayMenuState, dpi: u32) -> (i32, i32, Vec<MenuRowLayout>) {
    let s = |v: i32| scale_px(v, dpi);
    let width = s(LOGICAL_WIDTH);
    let mut y = s(LOGICAL_PAD_TOP) + s(LOGICAL_HEADER_HEIGHT) + s(LOGICAL_HEADER_GAP);

    let (pause_label, pause_icon) = if state.is_paused {
        ("恢复剪贴板同步", MenuIcon::Play)
    } else {
        ("暂停剪贴板同步", MenuIcon::Pause)
    };

    let defs: [(MenuRowKind, i32); 9] = [
        (
            MenuRowKind::PrimaryAction {
                action: TrayMenuAction::OpenSettings,
                icon: MenuIcon::Settings,
                label: "打开设置中心",
            },
            38,
        ),
        (MenuRowKind::Divider, 10),
        (
            MenuRowKind::Action {
                action: TrayMenuAction::TogglePause,
                icon: pause_icon,
                label: pause_label,
                danger: false,
            },
            34,
        ),
        (
            MenuRowKind::Action {
                action: TrayMenuAction::PullNow,
                icon: MenuIcon::Pull,
                label: "立即拉取远端剪贴板",
                danger: false,
            },
            34,
        ),
        (MenuRowKind::Divider, 10),
        (
            MenuRowKind::Action {
                action: TrayMenuAction::OpenDiagnostics,
                icon: MenuIcon::Diagnostics,
                label: "诊断与日志...",
                danger: false,
            },
            34,
        ),
        (
            MenuRowKind::Action {
                action: TrayMenuAction::OpenLogsFolder,
                icon: MenuIcon::Folder,
                label: "打开日志文件夹",
                danger: false,
            },
            34,
        ),
        (MenuRowKind::Divider, 10),
        (
            MenuRowKind::Action {
                action: TrayMenuAction::Quit,
                icon: MenuIcon::Quit,
                label: "退出 ClipDrift",
                danger: true,
            },
            34,
        ),
    ];

    let mut rows = Vec::with_capacity(defs.len());
    for (kind, logical_h) in defs {
        let h = s(logical_h);
        rows.push(MenuRowLayout {
            kind,
            top: y,
            height: h,
        });
        y += h;
    }

    (width, y + s(LOGICAL_PAD_BOTTOM), rows)
}

fn scale_px(logical: i32, dpi: u32) -> i32 {
    let clamped_dpi = dpi.clamp(96, 384) as i32;
    (logical * clamped_dpi + 48) / 96
}

fn is_interactive_row(kind: MenuRowKind) -> bool {
    !matches!(kind, MenuRowKind::Divider)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn action_of_row(kind: MenuRowKind) -> Option<TrayMenuAction> {
    match kind {
        MenuRowKind::PrimaryAction { action, .. } | MenuRowKind::Action { action, .. } => {
            Some(action)
        }
        MenuRowKind::Divider => None,
    }
}

fn hit_test_row(rows: &[MenuRowLayout], x: i32, y: i32, width: i32, pad_x: i32) -> Option<usize> {
    if x < pad_x || x > width - pad_x {
        return None;
    }
    rows.iter().enumerate().find_map(|(idx, row)| {
        if is_interactive_row(row.kind) && y >= row.top && y < row.top + row.height {
            Some(idx)
        } else {
            None
        }
    })
}

#[allow(dead_code)]
fn next_interactive_row(
    rows: &[MenuRowLayout],
    current: Option<usize>,
    step: i32,
) -> Option<usize> {
    let interactive: Vec<usize> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| is_interactive_row(r.kind).then_some(i))
        .collect();
    if interactive.is_empty() {
        return None;
    }
    let Some(cur) = current else {
        return if step >= 0 {
            interactive.first().copied()
        } else {
            interactive.last().copied()
        };
    };
    let pos = interactive.iter().position(|&i| i == cur).unwrap_or(0);
    let len = interactive.len() as i32;
    let next_pos = (pos as i32 + step).rem_euclid(len) as usize;
    interactive.get(next_pos).copied()
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn compute_popup_origin(
    cursor: (i32, i32),
    popup_size: (i32, i32),
    work_rect: [i32; 4],
    margin: i32,
) -> (i32, i32) {
    let (cursor_x, cursor_y) = cursor;
    let (popup_w, popup_h) = popup_size;
    let [work_left, work_top, work_right, work_bottom] = work_rect;
    let mut x = cursor_x - popup_w + margin * 2;
    if x < work_left + margin {
        x = cursor_x;
    }
    let max_x = (work_right - popup_w - margin).max(work_left + margin);
    x = x.clamp(work_left + margin, max_x);

    let mut y = if cursor_y >= work_bottom - margin {
        work_bottom - popup_h - margin
    } else if cursor_y - popup_h - margin >= work_top + margin {
        cursor_y - popup_h - margin
    } else {
        cursor_y + margin
    };
    let max_y = (work_bottom - popup_h - margin).max(work_top + margin);
    y = y.clamp(work_top + margin, max_y);

    (x, y)
}

pub fn show_custom_tray_menu(state: &TrayMenuState) -> Option<TrayMenuAction> {
    #[cfg(target_os = "windows")]
    {
        win_impl::show_custom_tray_menu_win(state)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = (state, build_menu_layout, hit_test_row, resolve_palette);
        None
    }
}

#[cfg(target_os = "windows")]
pub(crate) unsafe fn win_query_dark_mode_helper() -> bool {
    unsafe { win_impl::query_windows_apps_dark_mode() }
}

#[cfg(target_os = "windows")]
mod win_impl {
    use std::ffi::c_void;
    use std::sync::Once;
    use std::sync::atomic::{AtomicBool, Ordering};

    use clipdrift_core::ThemeMode;
    use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
    use windows::Win32::Graphics::Dwm::{
        DWM_WINDOW_CORNER_PREFERENCE, DWMWA_BORDER_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        DWMWA_WINDOW_CORNER_PREFERENCE, DWMWCP_ROUND, DwmSetWindowAttribute,
    };
    use windows::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BeginPaint, BitBlt, CLEARTYPE_QUALITY,
        CLIP_DEFAULT_PRECIS, CreateCompatibleDC, CreateDIBSection, CreateFontW, DEFAULT_CHARSET,
        DEFAULT_PITCH, DIB_RGB_COLORS, DT_END_ELLIPSIS, DT_LEFT, DT_NOPREFIX, DT_RIGHT,
        DT_SINGLELINE, DT_VCENTER, DeleteDC, DeleteObject, DrawTextW, EndPaint, FF_SWISS,
        FW_NORMAL, FW_SEMIBOLD, GdiFlush, GetMonitorInfoW, HFONT, HGDIOBJ, InvalidateRect,
        MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromPoint, OUT_DEFAULT_PRECIS, PAINTSTRUCT,
        SRCCOPY, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_READ, RRF_RT_REG_DWORD, RegCloseKey, RegGetValueW,
        RegOpenKeyExW,
    };
    use windows::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
    use windows::Win32::UI::Input::KeyboardAndMouse::{
        TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_DOWN, VK_ESCAPE, VK_RETURN, VK_SPACE,
        VK_UP,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        CS_DROPSHADOW, CreateWindowExW, DI_NORMAL, DefWindowProcW, DestroyIcon, DestroyWindow,
        DispatchMessageW, DrawIconEx, GWLP_USERDATA, GetCursorPos, GetMessageW, GetWindowLongPtrW,
        HICON, IDC_ARROW, LoadCursorW, MSG, PostMessageW, RegisterClassW, SW_SHOW,
        SetForegroundWindow, SetWindowLongPtrW, ShowWindow, TranslateMessage, WA_INACTIVE,
        WM_ACTIVATE, WM_CLOSE, WM_DESTROY, WM_ERASEBKGND, WM_KEYDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
        WM_NULL, WM_PAINT, WM_RBUTTONUP, WNDCLASSW, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_POPUP,
    };
    use windows_core::{BOOL, w};

    use super::*;
    use crate::tray::{TrayMenuAction, load_tray_icon_sized};

    const WM_MOUSELEAVE: u32 = 0x02A3;

    static MENU_ACTIVE: AtomicBool = AtomicBool::new(false);
    static REGISTER_CLASS_ONCE: Once = Once::new();

    struct PopupRuntime<'a> {
        state: &'a TrayMenuState,
        palette: MenuPalette,
        dpi: u32,
        width: i32,
        height: i32,
        rows: Vec<MenuRowLayout>,
        hovered_row: Option<usize>,
        tracking_leave: bool,
        selected_action: Option<TrayMenuAction>,
        closed: AtomicBool,
        header_icon: Option<HICON>,
    }

    impl Drop for PopupRuntime<'_> {
        fn drop(&mut self) {
            if let Some(hicon) = self.header_icon.take() {
                unsafe {
                    let _ = DestroyIcon(hicon);
                }
            }
        }
    }

    pub(super) fn show_custom_tray_menu_win(state: &TrayMenuState) -> Option<TrayMenuAction> {
        if MENU_ACTIVE
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        struct ActiveGuard;
        impl Drop for ActiveGuard {
            fn drop(&mut self) {
                MENU_ACTIVE.store(false, Ordering::SeqCst);
            }
        }
        let _active_guard = ActiveGuard;

        unsafe {
            let Ok(hinstance) = GetModuleHandleW(None) else {
                return None;
            };

            REGISTER_CLASS_ONCE.call_once(|| {
                let cursor = LoadCursorW(None, IDC_ARROW).unwrap_or_default();
                let wc = WNDCLASSW {
                    style: CS_DROPSHADOW,
                    lpfnWndProc: Some(tray_menu_wnd_proc),
                    hInstance: hinstance.into(),
                    hCursor: cursor,
                    lpszClassName: w!("ClipDriftTrayMenuPopup"),
                    ..Default::default()
                };
                let _ = RegisterClassW(&wc);
            });

            let mut pt = POINT::default();
            let _ = GetCursorPos(&raw mut pt);
            let hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTONEAREST);
            let mut dpi_x = 96u32;
            let mut dpi_y = 96u32;
            let _ = GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &raw mut dpi_x, &raw mut dpi_y);
            let dpi = dpi_x.clamp(96, 384);

            let mut mi = MONITORINFO {
                cbSize: std::mem::size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let work = if GetMonitorInfoW(hmon, &raw mut mi).as_bool() {
                mi.rcWork
            } else {
                RECT {
                    left: 0,
                    top: 0,
                    right: 1920,
                    bottom: 1040,
                }
            };

            let is_dark = match state.theme {
                ThemeMode::Dark => true,
                ThemeMode::Light => false,
                ThemeMode::System => query_windows_apps_dark_mode(),
            };
            let palette = resolve_palette(is_dark, state.accent);
            let (width, height, rows) = build_menu_layout(state, dpi);
            let margin = scale_px(10, dpi);
            let (x, y) = compute_popup_origin(
                (pt.x, pt.y),
                (width, height),
                [work.left, work.top, work.right, work.bottom],
                margin,
            );

            let icon_px = scale_px(28, dpi);
            let header_icon = load_tray_icon_sized(icon_px).ok();

            let runtime_ptr = Box::into_raw(Box::new(PopupRuntime {
                state,
                palette,
                dpi,
                width,
                height,
                rows,
                hovered_row: None,
                tracking_leave: false,
                selected_action: None,
                closed: AtomicBool::new(false),
                header_icon,
            }));

            let Ok(hwnd) = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
                w!("ClipDriftTrayMenuPopup"),
                w!("ClipDrift Menu"),
                WS_POPUP,
                x,
                y,
                width,
                height,
                None,
                None,
                Some(hinstance.into()),
                None,
            ) else {
                drop(Box::from_raw(runtime_ptr));
                return None;
            };

            SetWindowLongPtrW(hwnd, GWLP_USERDATA, runtime_ptr.cast::<c_void>() as isize);

            let corner_pref: DWM_WINDOW_CORNER_PREFERENCE = DWMWCP_ROUND;
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                (&raw const corner_pref).cast::<c_void>(),
                std::mem::size_of::<DWM_WINDOW_CORNER_PREFERENCE>() as u32,
            );
            let dark_flag = BOOL::from(palette.is_dark);
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark_flag).cast::<c_void>(),
                std::mem::size_of::<BOOL>() as u32,
            );
            let border_col = palette.border.to_colorref();
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_BORDER_COLOR,
                (&raw const border_col).cast::<c_void>(),
                std::mem::size_of::<u32>() as u32,
            );

            let _ = ShowWindow(hwnd, SW_SHOW);
            let _ = SetForegroundWindow(hwnd);
            let _ = InvalidateRect(Some(hwnd), None, false);

            let mut msg = MSG::default();
            loop {
                if (*runtime_ptr).closed.load(Ordering::SeqCst) {
                    break;
                }
                let ret = GetMessageW(&raw mut msg, None, 0, 0);
                if ret.0 <= 0 {
                    break;
                }
                let _ = TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }

            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = DestroyWindow(hwnd);
            let runtime = Box::from_raw(runtime_ptr);
            runtime.selected_action
        }
    }

    pub(crate) unsafe fn query_windows_apps_dark_mode() -> bool {
        let mut hkey = HKEY::default();
        let opened = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"),
                None,
                KEY_READ,
                &raw mut hkey,
            )
        };
        if opened.0 != 0 {
            return false;
        }
        let mut val: u32 = 1;
        let mut cb = std::mem::size_of::<u32>() as u32;
        let status = unsafe {
            RegGetValueW(
                hkey,
                None,
                w!("AppsUseLightTheme"),
                RRF_RT_REG_DWORD,
                None,
                Some((&raw mut val).cast::<c_void>()),
                Some(&raw mut cb),
            )
        };
        unsafe {
            let _ = RegCloseKey(hkey);
        }
        status.0 == 0 && val == 0
    }

    fn close_popup(hwnd: HWND, rt: &PopupRuntime<'_>) {
        rt.closed.store(true, Ordering::SeqCst);
        unsafe {
            let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
        }
    }

    unsafe extern "system" fn tray_menu_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut PopupRuntime<'_>;
        if ptr.is_null() {
            return unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
        }
        let rt = unsafe { &mut *ptr };

        match msg {
            WM_ERASEBKGND => LRESULT(1),
            WM_PAINT => {
                unsafe { paint_popup(hwnd, rt) };
                LRESULT(0)
            }
            WM_MOUSEMOVE => {
                let mx = (lparam.0 & 0xFFFF) as i16 as i32;
                let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let pad_x = scale_px(LOGICAL_PAD_X, rt.dpi);
                let next_hover = hit_test_row(&rt.rows, mx, my, rt.width, pad_x);
                if next_hover != rt.hovered_row {
                    rt.hovered_row = next_hover;
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                if !rt.tracking_leave {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe {
                        if TrackMouseEvent(&raw mut tme).is_ok() {
                            rt.tracking_leave = true;
                        }
                    }
                }
                LRESULT(0)
            }
            WM_MOUSELEAVE => {
                rt.tracking_leave = false;
                if rt.hovered_row.take().is_some() {
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                }
                LRESULT(0)
            }
            WM_LBUTTONUP | WM_RBUTTONUP => {
                let mx = (lparam.0 & 0xFFFF) as i16 as i32;
                let my = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
                let pad_x = scale_px(LOGICAL_PAD_X, rt.dpi);
                if let Some(idx) = hit_test_row(&rt.rows, mx, my, rt.width, pad_x)
                    && let Some(action) = action_of_row(rt.rows[idx].kind)
                {
                    rt.selected_action = Some(action);
                    close_popup(hwnd, rt);
                }
                LRESULT(0)
            }
            WM_KEYDOWN => {
                let vk = wparam.0 as u16;
                if vk == VK_ESCAPE.0 {
                    close_popup(hwnd, rt);
                } else if vk == VK_DOWN.0 {
                    rt.hovered_row = next_interactive_row(&rt.rows, rt.hovered_row, 1);
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                } else if vk == VK_UP.0 {
                    rt.hovered_row = next_interactive_row(&rt.rows, rt.hovered_row, -1);
                    unsafe {
                        let _ = InvalidateRect(Some(hwnd), None, false);
                    }
                } else if (vk == VK_RETURN.0 || vk == VK_SPACE.0)
                    && let Some(idx) = rt.hovered_row
                    && let Some(action) = action_of_row(rt.rows[idx].kind)
                {
                    rt.selected_action = Some(action);
                    close_popup(hwnd, rt);
                }
                LRESULT(0)
            }
            WM_ACTIVATE => {
                let active_state = (wparam.0 & 0xFFFF) as u32;
                if active_state == WA_INACTIVE {
                    close_popup(hwnd, rt);
                }
                LRESULT(0)
            }
            WM_CLOSE | WM_DESTROY => {
                close_popup(hwnd, rt);
                LRESULT(0)
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    #[derive(Clone, Copy)]
    struct RectF {
        x: f32,
        y: f32,
        w: f32,
        h: f32,
    }

    struct Canvas<'a> {
        pixels: &'a mut [u8],
        w: i32,
        h: i32,
    }

    impl Canvas<'_> {
        fn clear(&mut self, c: Rgb) {
            for px in self.pixels.as_chunks_mut::<4>().0 {
                px[0] = c.2;
                px[1] = c.1;
                px[2] = c.0;
                px[3] = 255;
            }
        }

        #[inline]
        fn blend_pixel(&mut self, x: i32, y: i32, c: Rgb, alpha: f32) {
            if x < 0 || y < 0 || x >= self.w || y >= self.h || alpha <= 0.001 {
                return;
            }
            let a = alpha.clamp(0.0, 1.0);
            let idx = ((y * self.w + x) * 4) as usize;
            let inv = 1.0 - a;
            self.pixels[idx] = (self.pixels[idx] as f32 * inv + c.2 as f32 * a).round() as u8;
            self.pixels[idx + 1] =
                (self.pixels[idx + 1] as f32 * inv + c.1 as f32 * a).round() as u8;
            self.pixels[idx + 2] =
                (self.pixels[idx + 2] as f32 * inv + c.0 as f32 * a).round() as u8;
            self.pixels[idx + 3] = 255;
        }

        fn fill_round_rect(&mut self, rect: RectF, r: f32, c: Rgb, opacity: f32) {
            let x0 = (rect.x.floor() as i32 - 1).max(0);
            let y0 = (rect.y.floor() as i32 - 1).max(0);
            let x1 = ((rect.x + rect.w).ceil() as i32 + 1).min(self.w - 1);
            let y1 = ((rect.y + rect.h).ceil() as i32 + 1).min(self.h - 1);
            let cx = rect.x + rect.w * 0.5;
            let cy = rect.y + rect.h * 0.5;
            let hx = (rect.w * 0.5 - r).max(0.0);
            let hy = (rect.h * 0.5 - r).max(0.0);

            for py in y0..=y1 {
                for px in x0..=x1 {
                    let dx = (px as f32 + 0.5 - cx).abs() - hx;
                    let dy = (py as f32 + 0.5 - cy).abs() - hy;
                    let dist = (dx.max(0.0).hypot(dy.max(0.0))) + dx.max(dy).min(0.0) - r;
                    let cov = (0.5 - dist).clamp(0.0, 1.0);
                    if cov > 0.0 {
                        self.blend_pixel(px, py, c, cov * opacity);
                    }
                }
            }
        }

        fn stroke_round_rect(&mut self, rect: RectF, r: f32, thickness: f32, c: Rgb) {
            let x0 = (rect.x.floor() as i32 - 2).max(0);
            let y0 = (rect.y.floor() as i32 - 2).max(0);
            let x1 = ((rect.x + rect.w).ceil() as i32 + 2).min(self.w - 1);
            let y1 = ((rect.y + rect.h).ceil() as i32 + 2).min(self.h - 1);
            let cx = rect.x + rect.w * 0.5;
            let cy = rect.y + rect.h * 0.5;
            let hx = (rect.w * 0.5 - r).max(0.0);
            let hy = (rect.h * 0.5 - r).max(0.0);
            let half_t = thickness * 0.5;

            for py in y0..=y1 {
                for px in x0..=x1 {
                    let dx = (px as f32 + 0.5 - cx).abs() - hx;
                    let dy = (py as f32 + 0.5 - cy).abs() - hy;
                    let dist = (dx.max(0.0).hypot(dy.max(0.0))) + dx.max(dy).min(0.0) - r;
                    let cov = (0.5 - (dist.abs() - half_t)).clamp(0.0, 1.0);
                    if cov > 0.0 {
                        self.blend_pixel(px, py, c, cov);
                    }
                }
            }
        }

        fn fill_circle(&mut self, cx: f32, cy: f32, r: f32, c: Rgb, opacity: f32) {
            let x0 = ((cx - r).floor() as i32 - 1).max(0);
            let y0 = ((cy - r).floor() as i32 - 1).max(0);
            let x1 = ((cx + r).ceil() as i32 + 1).min(self.w - 1);
            let y1 = ((cy + r).ceil() as i32 + 1).min(self.h - 1);
            for py in y0..=y1 {
                for px in x0..=x1 {
                    let dist = (px as f32 + 0.5 - cx).hypot(py as f32 + 0.5 - cy) - r;
                    let cov = (0.5 - dist).clamp(0.0, 1.0);
                    if cov > 0.0 {
                        self.blend_pixel(px, py, c, cov * opacity);
                    }
                }
            }
        }

        fn stroke_line(&mut self, start: (f32, f32), end: (f32, f32), thickness: f32, c: Rgb) {
            let (x0, y0) = start;
            let (x1, y1) = end;
            let half_t = thickness * 0.5;
            let min_x = (x0.min(x1) - half_t - 2.0).floor().max(0.0) as i32;
            let max_x = (x0.max(x1) + half_t + 2.0).ceil().min((self.w - 1) as f32) as i32;
            let min_y = (y0.min(y1) - half_t - 2.0).floor().max(0.0) as i32;
            let max_y = (y0.max(y1) + half_t + 2.0).ceil().min((self.h - 1) as f32) as i32;
            let vx = x1 - x0;
            let vy = y1 - y0;
            let len_sq = vx * vx + vy * vy;

            for py in min_y..=max_y {
                for px in min_x..=max_x {
                    let wx = px as f32 + 0.5 - x0;
                    let wy = py as f32 + 0.5 - y0;
                    let t = if len_sq > 1e-4 {
                        ((wx * vx + wy * vy) / len_sq).clamp(0.0, 1.0)
                    } else {
                        0.0
                    };
                    let dist = (wx - t * vx).hypot(wy - t * vy) - half_t;
                    let cov = (0.5 - dist).clamp(0.0, 1.0);
                    if cov > 0.0 {
                        self.blend_pixel(px, py, c, cov);
                    }
                }
            }
        }

        fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, c: Rgb) {
            let x0 = x.max(0);
            let y0 = y.max(0);
            let x1 = (x + w).min(self.w);
            let y1 = (y + h).min(self.h);
            for py in y0..y1 {
                for px in x0..x1 {
                    self.blend_pixel(px, py, c, 1.0);
                }
            }
        }

        fn draw_menu_icon(&mut self, icon: MenuIcon, cx: f32, cy: f32, dpi: u32, color: Rgb) {
            let u = dpi as f32 / 96.0;
            let sw = (1.5 * u).max(1.25);
            match icon {
                MenuIcon::Settings => {
                    let b = 4.4 * u;
                    let g = 1.6 * u;
                    let r = 1.3 * u;
                    self.fill_round_rect(
                        RectF { x: cx - b - g * 0.5, y: cy - b - g * 0.5, w: b, h: b },
                        r,
                        color,
                        1.0,
                    );
                    self.fill_round_rect(
                        RectF { x: cx + g * 0.5, y: cy - b - g * 0.5, w: b, h: b },
                        r,
                        color,
                        0.58,
                    );
                    self.fill_round_rect(
                        RectF { x: cx - b - g * 0.5, y: cy + g * 0.5, w: b, h: b },
                        r,
                        color,
                        0.58,
                    );
                    self.fill_round_rect(
                        RectF { x: cx + g * 0.5, y: cy + g * 0.5, w: b, h: b },
                        r,
                        color,
                        1.0,
                    );
                }
                MenuIcon::Pause => {
                    let bw = 2.5 * u;
                    let bh = 9.8 * u;
                    let gap = 2.2 * u;
                    self.fill_round_rect(
                        RectF { x: cx - gap * 0.5 - bw, y: cy - bh * 0.5, w: bw, h: bh },
                        1.1 * u,
                        color,
                        1.0,
                    );
                    self.fill_round_rect(
                        RectF { x: cx + gap * 0.5, y: cy - bh * 0.5, w: bw, h: bh },
                        1.1 * u,
                        color,
                        1.0,
                    );
                }
                MenuIcon::Play => {
                    let xl = cx - 3.4 * u;
                    let xr = cx + 4.8 * u;
                    let hh = 5.0 * u;
                    self.stroke_line((xl, cy - hh), (xl, cy + hh), sw, color);
                    self.stroke_line((xl, cy - hh), (xr, cy), sw, color);
                    self.stroke_line((xl, cy + hh), (xr, cy), sw, color);
                }
                MenuIcon::Pull => {
                    self.stroke_line((cx, cy - 5.2 * u), (cx, cy + 4.2 * u), sw, color);
                    self.stroke_line((cx - 3.8 * u, cy + 0.6 * u), (cx, cy + 4.4 * u), sw, color);
                    self.stroke_line((cx + 3.8 * u, cy + 0.6 * u), (cx, cy + 4.4 * u), sw, color);
                }
                MenuIcon::Diagnostics => {
                    self.stroke_line((cx - 6.0 * u, cy), (cx - 3.0 * u, cy), sw, color);
                    self.stroke_line((cx - 3.0 * u, cy), (cx - 1.1 * u, cy - 4.6 * u), sw, color);
                    self.stroke_line(
                        (cx - 1.1 * u, cy - 4.6 * u),
                        (cx + 1.3 * u, cy + 4.2 * u),
                        sw,
                        color,
                    );
                    self.stroke_line((cx + 1.3 * u, cy + 4.2 * u), (cx + 3.2 * u, cy), sw, color);
                    self.stroke_line((cx + 3.2 * u, cy), (cx + 6.0 * u, cy), sw, color);
                }
                MenuIcon::Folder => {
                    self.stroke_round_rect(
                        RectF { x: cx - 5.6 * u, y: cy - 3.6 * u, w: 11.2 * u, h: 8.2 * u },
                        1.8 * u,
                        sw,
                        color,
                    );
                    self.stroke_line(
                        (cx - 4.8 * u, cy - 4.8 * u),
                        (cx - 1.0 * u, cy - 4.8 * u),
                        sw,
                        color,
                    );
                }
                MenuIcon::Quit => {
                    self.stroke_line((cx - 4.2 * u, cy - 4.2 * u), (cx + 4.2 * u, cy + 4.2 * u), sw, color);
                    self.stroke_line((cx + 4.2 * u, cy - 4.2 * u), (cx - 4.2 * u, cy + 4.2 * u), sw, color);
                }
            }
        }
    }

    unsafe fn paint_popup(hwnd: HWND, rt: &PopupRuntime<'_>) {
        let s = |v: i32| scale_px(v, rt.dpi);
        let w = rt.width;
        let h = rt.height;
        let p = rt.palette;

        let mut ps = PAINTSTRUCT::default();
        let hdc = unsafe { BeginPaint(hwnd, &raw mut ps) };
        if hdc.is_invalid() {
            return;
        }

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w,
                biHeight: -h,
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let mut bits_ptr: *mut c_void = std::ptr::null_mut();
        let (mem_dc, dib, old_bmp) = unsafe {
            let mem = CreateCompatibleDC(Some(hdc));
            let Ok(bmp) = CreateDIBSection(Some(hdc), &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0)
            else {
                let _ = DeleteDC(mem);
                let _ = EndPaint(hwnd, &raw const ps);
                return;
            };
            if bmp.is_invalid() || bits_ptr.is_null() {
                let _ = DeleteDC(mem);
                let _ = EndPaint(hwnd, &raw const ps);
                return;
            }
            let prev = SelectObject(mem, HGDIOBJ(bmp.0));
            (mem, bmp, prev)
        };

        {
            let pixels =
                unsafe { std::slice::from_raw_parts_mut(bits_ptr.cast::<u8>(), (w * h * 4) as usize) };
            let mut canvas = Canvas { pixels, w, h };
            canvas.clear(p.bg);
            canvas.stroke_round_rect(
                RectF {
                    x: 0.5,
                    y: 0.5,
                    w: (w - 1) as f32,
                    h: (h - 1) as f32,
                },
                s(10) as f32,
                1.0,
                p.border,
            );

            let pad_x = s(LOGICAL_PAD_X);
            let pad_top = s(LOGICAL_PAD_TOP);
            let header_h = s(LOGICAL_HEADER_HEIGHT);
            let header_rect = RectF {
                x: pad_x as f32,
                y: pad_top as f32,
                w: (w - pad_x * 2) as f32,
                h: header_h as f32,
            };
            canvas.fill_round_rect(header_rect, s(10) as f32, p.header_bg, 1.0);
            canvas.stroke_round_rect(header_rect, s(10) as f32, 1.0, p.header_border);

            // 版本号胶囊底板
            canvas.fill_round_rect(
                RectF {
                    x: (w - pad_x - s(56)) as f32,
                    y: (pad_top + s(10)) as f32,
                    w: s(46) as f32,
                    h: s(18) as f32,
                },
                s(9) as f32,
                p.badge_bg,
                1.0,
            );

            // 状态色点
            let dot_col = match rt.state.status_tone {
                TrayStatusTone::Connected => p.status_green,
                TrayStatusTone::Paused => p.status_slate,
                TrayStatusTone::Warning => p.status_amber,
            };
            canvas.fill_circle(
                (pad_x + s(52)) as f32,
                (pad_top + s(38)) as f32,
                s(4).max(3) as f32,
                dot_col,
                1.0,
            );

            // 绘制菜单行底板与矢量图标
            for (idx, row) in rt.rows.iter().enumerate() {
                let hovered = rt.hovered_row == Some(idx);
                let row_rect = RectF {
                    x: pad_x as f32,
                    y: row.top as f32,
                    w: (w - pad_x * 2) as f32,
                    h: row.height as f32,
                };
                match row.kind {
                    MenuRowKind::Divider => {
                        let dy = row.top + row.height / 2;
                        canvas.fill_rect(pad_x + s(8), dy, w - (pad_x + s(8)) * 2, 1, p.divider);
                    }
                    MenuRowKind::PrimaryAction { icon, .. } => {
                        let fill = if hovered { p.hover_bg } else { p.accent_soft_bg };
                        canvas.fill_round_rect(row_rect, s(8) as f32, fill, 1.0);
                        canvas.draw_menu_icon(
                            icon,
                            (pad_x + s(20)) as f32,
                            (row.top + row.height / 2) as f32,
                            rt.dpi,
                            p.accent,
                        );
                    }
                    MenuRowKind::Action { icon, danger, .. } => {
                        if hovered {
                            let fill = if danger { p.danger_hover_bg } else { p.hover_bg };
                            canvas.fill_round_rect(row_rect, s(8) as f32, fill, 1.0);
                        }
                        let ic_col = if danger {
                            p.danger
                        } else if hovered {
                            p.accent
                        } else {
                            p.text_secondary
                        };
                        canvas.draw_menu_icon(
                            icon,
                            (pad_x + s(20)) as f32,
                            (row.top + row.height / 2) as f32,
                            rt.dpi,
                            ic_col,
                        );
                    }
                }
            }
        }

        let pad_x = s(LOGICAL_PAD_X);
        let pad_top = s(LOGICAL_PAD_TOP);
        if let Some(hicon) = rt.header_icon {
            let icon_sz = s(28);
            let ix = pad_x + s(12);
            let iy = pad_top + s(12);
            unsafe {
                let _ = DrawIconEx(mem_dc, ix, iy, hicon, icon_sz, icon_sz, 0, None, DI_NORMAL);
            }
        }

        unsafe {
            let _ = SetBkMode(mem_dc, TRANSPARENT);
            let font_title = create_ui_font(s(14), FW_SEMIBOLD.0 as i32);
            let font_item_bold = create_ui_font(s(13), FW_SEMIBOLD.0 as i32);
            let font_item = create_ui_font(s(13), FW_NORMAL.0 as i32);
            let font_sub = create_ui_font(s(11), FW_NORMAL.0 as i32);
            let old_font = SelectObject(mem_dc, HGDIOBJ(font_title.0));

            let card_right = w - pad_x;
            draw_text_line(
                mem_dc,
                "ClipDrift",
                RECT {
                    left: pad_x + s(48),
                    top: pad_top + s(8),
                    right: card_right - s(62),
                    bottom: pad_top + s(28),
                },
                p.text_primary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );

            let _ = SelectObject(mem_dc, HGDIOBJ(font_sub.0));
            draw_text_line(
                mem_dc,
                &rt.state.version_label,
                RECT {
                    left: card_right - s(56),
                    top: pad_top + s(10),
                    right: card_right - s(10),
                    bottom: pad_top + s(28),
                },
                p.text_secondary,
                DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
            );

            let status_line = if rt.state.memory_badge.is_empty() {
                rt.state.status_label.clone()
            } else {
                format!("{} · {}", rt.state.status_label, rt.state.memory_badge)
            };
            draw_text_line(
                mem_dc,
                &status_line,
                RECT {
                    left: pad_x + s(60),
                    top: pad_top + s(29),
                    right: card_right - s(10),
                    bottom: pad_top + s(47),
                },
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );

            draw_text_line(
                mem_dc,
                &rt.state.latest_summary,
                RECT {
                    left: pad_x + s(12),
                    top: pad_top + s(49),
                    right: card_right - s(10),
                    bottom: pad_top + s(68),
                },
                p.text_secondary,
                DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX | DT_END_ELLIPSIS,
            );

            for row in &rt.rows {
                match row.kind {
                    MenuRowKind::Divider => {}
                    MenuRowKind::PrimaryAction { label, .. } => {
                        let _ = SelectObject(mem_dc, HGDIOBJ(font_item_bold.0));
                        draw_text_line(
                            mem_dc,
                            label,
                            RECT {
                                left: pad_x + s(38),
                                top: row.top,
                                right: card_right - s(14),
                                bottom: row.top + row.height,
                            },
                            p.text_primary,
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                        );
                    }
                    MenuRowKind::Action { label, danger, .. } => {
                        let _ = SelectObject(mem_dc, HGDIOBJ(font_item.0));
                        draw_text_line(
                            mem_dc,
                            label,
                            RECT {
                                left: pad_x + s(38),
                                top: row.top,
                                right: card_right - s(12),
                                bottom: row.top + row.height,
                            },
                            if danger { p.danger } else { p.text_primary },
                            DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                        );
                    }
                }
            }

            let _ = SelectObject(mem_dc, old_font);
            let _ = DeleteObject(HGDIOBJ(font_title.0));
            let _ = DeleteObject(HGDIOBJ(font_item_bold.0));
            let _ = DeleteObject(HGDIOBJ(font_item.0));
            let _ = DeleteObject(HGDIOBJ(font_sub.0));

            let _ = GdiFlush();
            let _ = BitBlt(hdc, 0, 0, w, h, Some(mem_dc), 0, 0, SRCCOPY);
            let _ = SelectObject(mem_dc, old_bmp);
            let _ = DeleteDC(mem_dc);
            let _ = DeleteObject(HGDIOBJ(dib.0));
            let _ = EndPaint(hwnd, &raw const ps);
        }
    }

    unsafe fn create_ui_font(pixel_height: i32, weight: i32) -> HFONT {
        unsafe {
            CreateFontW(
                -pixel_height,
                0,
                0,
                0,
                weight,
                0,
                0,
                0,
                DEFAULT_CHARSET,
                OUT_DEFAULT_PRECIS,
                CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY,
                (DEFAULT_PITCH.0 | FF_SWISS.0) as u32,
                w!("Microsoft YaHei UI"),
            )
        }
    }

    unsafe fn draw_text_line(
        hdc: windows::Win32::Graphics::Gdi::HDC,
        text: &str,
        mut rect: RECT,
        color: Rgb,
        flags: windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT,
    ) {
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        unsafe {
            let _ = SetTextColor(hdc, COLORREF(color.to_colorref()));
            let _ = DrawTextW(hdc, &mut wide, &raw mut rect, flags);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_state() -> TrayMenuState {
        TrayMenuState {
            status_label: "Relay 已连接".to_owned(),
            memory_badge: "3.1 MB".to_owned(),
            version_label: "v0.2.0".to_owned(),
            latest_summary: "最近：← MacBook · 纯文本 128 B".to_owned(),
            status_tone: TrayStatusTone::Connected,
            is_paused: false,
            theme: ThemeMode::Light,
            accent: AccentColor::Teal,
        }
    }

    #[test]
    fn hidpi_menu_layout_and_hit_testing_skip_dividers() {
        let st = sample_state();
        let (w96, h96, rows) = build_menu_layout(&st, 96);
        let (w144, h144, _) = build_menu_layout(&st, 144);
        assert_eq!(w96, LOGICAL_WIDTH);
        assert!(w144 > w96 && h144 > h96);

        let first = rows[0];
        assert_eq!(
            hit_test_row(&rows, 100, first.top + 4, w96, LOGICAL_PAD_X),
            Some(0)
        );
        assert_eq!(action_of_row(rows[0].kind), Some(TrayMenuAction::OpenSettings));
        assert_eq!(
            hit_test_row(&rows, 100, rows[1].top + 2, w96, LOGICAL_PAD_X),
            None
        );
        assert_eq!(next_interactive_row(&rows, Some(0), 1), Some(2));
    }

    #[test]
    fn popup_clamps_inside_work_area() {
        let (x, y) = compute_popup_origin((2555, 1420), (284, 340), [0, 0, 2560, 1392], 10);
        assert_eq!(x, 2560 - 284 - 10);
        assert_eq!(y, 1392 - 340 - 10);
    }
}
