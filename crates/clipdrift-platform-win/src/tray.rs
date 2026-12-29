//! Windows 右下角系统托盘图标控制器（加载方案 A 高清图标，支持 `TaskbarCreated` 自动恢复，零 WebView）。

use crate::PlatformError;
use crate::tray_menu::{TrayMenuState, show_custom_tray_menu};

#[cfg(target_os = "windows")]
use std::ffi::c_void;
#[cfg(target_os = "windows")]
use std::io::Cursor;

#[cfg(target_os = "windows")]
use crate::runtime::{WM_CLIPDRIFT_TRAY_CALLBACK, watcher_hwnd_raw};

#[cfg(target_os = "windows")]
use windows::Win32::Foundation::{GetLastError, HWND};
#[cfg(target_os = "windows")]
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, HGDIOBJ,
};
#[cfg(target_os = "windows")]
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
#[cfg(target_os = "windows")]
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW,
};
#[cfg(target_os = "windows")]
use windows::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, HICON, ICONINFO, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW,
    MB_ICONINFORMATION, MB_OK, MessageBoxW,
};
#[cfg(target_os = "windows")]
use windows_core::{BOOL, HSTRING, PCWSTR};

#[cfg(target_os = "windows")]
const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");

/// 托盘右键菜单触发的用户动作（与 macOS 菜单栏动作完全一致）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayMenuAction {
    OpenSettings,
    OpenDiagnostics,
    OpenLogsFolder,
    TogglePause,
    PullNow,
    Quit,
}

#[cfg(target_os = "windows")]
const TRAY_ICON_UID: u32 = 0xCD01;

pub struct WinSystemTray {
    #[cfg(target_os = "windows")]
    hwnd: HWND,
    #[cfg(target_os = "windows")]
    hicon: HICON,
    #[cfg(target_os = "windows")]
    installed: bool,
}

impl WinSystemTray {
    pub fn new(initial_tip: &str) -> Result<Self, PlatformError> {
        #[cfg(target_os = "windows")]
        {
            let raw = watcher_hwnd_raw();
            if raw == 0 {
                return Err(PlatformError::System(
                    "主消息窗口尚未初始化，无法注册系统托盘".to_owned(),
                ));
            }
            let hwnd = HWND(raw as *mut c_void);
            let hicon = load_tray_icon_sized(32)?;
            let mut tray = Self {
                hwnd,
                hicon,
                installed: false,
            };
            tray.install_with_tip(initial_tip)?;
            Ok(tray)
        }

        #[cfg(not(target_os = "windows"))]
        {
            let _ = initial_tip;
            Ok(Self {})
        }
    }

    pub fn reinstall(&mut self, current_tip: &str) -> Result<(), PlatformError> {
        #[cfg(target_os = "windows")]
        {
            self.installed = false;
            self.install_with_tip(current_tip)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = current_tip;
            Ok(())
        }
    }

    pub fn update_tooltip(&self, tip: &str) {
        #[cfg(target_os = "windows")]
        {
            if !self.installed {
                return;
            }
            let mut nid = build_notify_data(self.hwnd, self.hicon, tip);
            nid.uFlags = NIF_TIP;
            unsafe {
                let _ = Shell_NotifyIconW(NIM_MODIFY, &raw const nid);
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = tip;
        }
    }

    pub fn show_context_menu(&self, state: &TrayMenuState) -> Option<TrayMenuAction> {
        show_custom_tray_menu(state)
    }

    #[cfg(target_os = "windows")]
    fn install_with_tip(&mut self, tip: &str) -> Result<(), PlatformError> {
        let nid = build_notify_data(self.hwnd, self.hicon, tip);
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &raw const nid) };
        if !ok.as_bool() {
            let err_code = unsafe { GetLastError().0 };
            return Err(PlatformError::System(format!(
                "注册 Windows 系统托盘图标失败 (Win32 error={err_code})"
            )));
        }
        self.installed = true;
        Ok(())
    }
}

impl Drop for WinSystemTray {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        unsafe {
            if self.installed {
                let nid = NOTIFYICONDATAW {
                    cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                    hWnd: self.hwnd,
                    uID: TRAY_ICON_UID,
                    ..Default::default()
                };
                let _ = Shell_NotifyIconW(NIM_DELETE, &raw const nid);
                self.installed = false;
            }
            if !self.hicon.is_invalid() {
                let _ = DestroyIcon(self.hicon);
            }
        }
    }
}

pub fn show_info_dialog(title: &str, body: &str) {
    #[cfg(target_os = "windows")]
    unsafe {
        let title_h = HSTRING::from(title);
        let body_h = HSTRING::from(body);
        let _ = MessageBoxW(
            None,
            PCWSTR(body_h.as_ptr()),
            PCWSTR(title_h.as_ptr()),
            MB_OK | MB_ICONINFORMATION,
        );
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (title, body);
    }
}

#[cfg(target_os = "windows")]
fn build_notify_data(hwnd: HWND, hicon: HICON, tip: &str) -> NOTIFYICONDATAW {
    let mut tip_buf = [0u16; 128];
    for (idx, code) in tip.encode_utf16().take(127).enumerate() {
        tip_buf[idx] = code;
    }

    NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: TRAY_ICON_UID,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_CLIPDRIFT_TRAY_CALLBACK,
        hIcon: hicon,
        szTip: tip_buf,
        ..Default::default()
    }
}

/// 优先从可执行文件内嵌资源（ID=1，`assets/icon.ico`）加载原生多尺寸图标，
/// 若未内嵌资源则从编译期内嵌的 `assets/logo.png` 下采样合成 32-bit ARGB 透明 `HICON`。
#[cfg(target_os = "windows")]
pub(crate) fn load_tray_icon_sized(size: i32) -> Result<HICON, PlatformError> {
    let clamped = size.clamp(16, 128);
    load_embedded_res_icon(clamped).or_else(|_| create_hicon_from_embedded_png(clamped as u32))
}

#[cfg(target_os = "windows")]
fn load_embedded_res_icon(size: i32) -> Result<HICON, PlatformError> {
    unsafe {
        let hinstance = GetModuleHandleW(None)
            .map_err(|e| PlatformError::System(format!("获取模块句柄失败：{e}")))?;
        let handle = LoadImageW(
            Some(hinstance.into()),
            PCWSTR(std::ptr::without_provenance::<u16>(1)),
            IMAGE_ICON,
            size,
            size,
            LR_DEFAULTCOLOR,
        )
        .map_err(|e| PlatformError::System(format!("加载内嵌图标资源失败：{e}")))?;
        if handle.is_invalid() {
            return Err(PlatformError::System("内嵌托盘图标句柄无效".to_owned()));
        }
        Ok(HICON(handle.0))
    }
}

#[cfg(target_os = "windows")]
fn create_hicon_from_embedded_png(dst_size: u32) -> Result<HICON, PlatformError> {
    let decoder = png::Decoder::new(Cursor::new(EMBEDDED_LOGO_PNG));
    let mut reader = decoder
        .read_info()
        .map_err(|e| PlatformError::System(format!("解码内嵌 Logo 失败：{e}")))?;
    let buf_len = reader
        .output_buffer_size()
        .ok_or_else(|| PlatformError::System("Logo 缓冲尺寸异常".to_owned()))?;
    let mut buf = vec![0u8; buf_len];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| PlatformError::System(format!("读取 Logo 像素失败：{e}")))?;
    let src_rgba = &buf[..info.buffer_size()];
    let src_w = info.width;
    let src_h = info.height;

    let bmi = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: dst_size as i32,
            biHeight: -(dst_size as i32), // top-down ARGB
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };

    unsafe {
        let mut bits_ptr: *mut c_void = std::ptr::null_mut();
        let color_bmp = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits_ptr, None, 0)
            .map_err(|e| PlatformError::System(format!("创建托盘 DIB 位图失败：{e}")))?;
        if color_bmp.is_invalid() || bits_ptr.is_null() {
            return Err(PlatformError::System("托盘位图指针为空".to_owned()));
        }

        let dst_pixels = std::slice::from_raw_parts_mut(
            bits_ptr.cast::<u8>(),
            (dst_size * dst_size * 4) as usize,
        );

        // 预乘 Alpha 区域平均下采样，输出 BGRA 像素
        for dy in 0..dst_size {
            let y0 = (dy * src_h) / dst_size;
            let y1 = (((dy + 1) * src_h) / dst_size).max(y0 + 1).min(src_h);
            for dx in 0..dst_size {
                let x0 = (dx * src_w) / dst_size;
                let x1 = (((dx + 1) * src_w) / dst_size).max(x0 + 1).min(src_w);
                let (mut sr, mut sg, mut sb, mut sa, mut cnt) = (0u64, 0u64, 0u64, 0u64, 0u64);
                for sy in y0..y1 {
                    for sx in x0..x1 {
                        let idx = ((sy * src_w + sx) * 4) as usize;
                        let a = u64::from(src_rgba[idx + 3]);
                        sr += u64::from(src_rgba[idx]) * a;
                        sg += u64::from(src_rgba[idx + 1]) * a;
                        sb += u64::from(src_rgba[idx + 2]) * a;
                        sa += a;
                        cnt += 1;
                    }
                }
                let out_i = ((dy * dst_size + dx) * 4) as usize;
                if sa > 0 && cnt > 0 {
                    dst_pixels[out_i] = (sb / sa).min(255) as u8;
                    dst_pixels[out_i + 1] = (sg / sa).min(255) as u8;
                    dst_pixels[out_i + 2] = (sr / sa).min(255) as u8;
                    dst_pixels[out_i + 3] = (sa / cnt).min(255) as u8;
                }
            }
        }

        let mask_len = ((dst_size * dst_size).div_ceil(8)) as usize;
        let mask_bytes = vec![0u8; mask_len.max(4)];
        let mask_bmp = CreateBitmap(
            dst_size as i32,
            dst_size as i32,
            1,
            1,
            Some(mask_bytes.as_ptr().cast::<c_void>()),
        );
        if mask_bmp.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(color_bmp.0));
            return Err(PlatformError::System("创建托盘掩码位图失败".to_owned()));
        }

        let icon_info = ICONINFO {
            fIcon: BOOL(1),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let icon_res = CreateIconIndirect(&raw const icon_info);
        let _ = DeleteObject(HGDIOBJ(mask_bmp.0));
        let _ = DeleteObject(HGDIOBJ(color_bmp.0));

        icon_res.map_err(|e| PlatformError::System(format!("合成托盘图标句柄失败：{e}")))
    }
}
