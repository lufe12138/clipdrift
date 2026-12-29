use std::ffi::OsString;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::ptr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use clipdrift_core::{
    ClipboardObservation, ClipboardPayload, CoreError, CredentialKind, CredentialStore,
    SecretString, decode_png_to_rgba8,
};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Security::Credentials::{
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC, CREDENTIALW, CredDeleteW, CredFree, CredReadW,
    CredWriteW,
};
use windows_sys::Win32::System::DataExchange::{
    AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
    IsClipboardFormatAvailable, OpenClipboard, RegisterClipboardFormatW,
    RemoveClipboardFormatListener, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GWLP_USERDATA,
    GetForegroundWindow, GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, HWND_MESSAGE,
    MSG, PostMessageW, PostQuitMessage, RegisterClassW, SetWindowLongPtrW, TranslateMessage,
    WM_CLIPBOARDUPDATE, WM_CLOSE, WM_DESTROY, WNDCLASSW,
};

use crate::dib::{dib_to_rgba8, rgba8_to_cf_dib};
use crate::{ClipboardSnapshot, PlatformError};

const CF_UNICODETEXT: u32 = 13;
const CF_DIB: u32 = 8;
const CF_HDROP: u32 = 15;
const CF_DIBV5: u32 = 17;
const OPEN_CLIPBOARD_RETRY_MS: &[u64] = &[10, 25, 50, 100, 150];
const ERROR_NOT_FOUND: u32 = 1168;

struct RegisteredFormats {
    png: u32,
    exclude_monitor: u32,
    can_include_history: u32,
    viewer_ignore: u32,
}

fn formats() -> &'static RegisteredFormats {
    static FORMATS: OnceLock<RegisteredFormats> = OnceLock::new();
    FORMATS.get_or_init(|| RegisteredFormats {
        png: register_format("PNG"),
        exclude_monitor: register_format("ExcludeClipboardContentFromMonitorProcessing"),
        can_include_history: register_format("CanIncludeInClipboardHistory"),
        viewer_ignore: register_format("Clipboard Viewer Ignore"),
    })
}

fn register_format(name: &str) -> u32 {
    let wide = to_wide_null(name);
    // SAFETY: wide 为有效的以 NUL 结尾的 UTF-16 字符串。
    unsafe { RegisterClipboardFormatW(wide.as_ptr()) }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

struct ClipboardGuard;

impl ClipboardGuard {
    fn open_with_retry() -> Result<Self, PlatformError> {
        for (attempt, &delay_ms) in OPEN_CLIPBOARD_RETRY_MS.iter().enumerate() {
            // SAFETY: 传入空 HWND 打开系统剪贴板。
            if unsafe { OpenClipboard(ptr::null_mut()) } != 0 {
                return Ok(Self);
            }
            if attempt + 1 < OPEN_CLIPBOARD_RETRY_MS.len() {
                thread::sleep(Duration::from_millis(delay_ms));
            }
        }
        Err(PlatformError::Clipboard(
            "Windows 剪贴板当前被其他应用占用，多次退避重试后仍无法打开".to_owned(),
        ))
    }
}

impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: 仅在成功 OpenClipboard 后析构调用 CloseClipboard。
        unsafe {
            CloseClipboard();
        }
    }
}

/// 读取当前 Windows 剪贴板内容（先检查敏感标记，再按 PNG -> CF_DIBV5/CF_DIB -> 纯文本顺序归一化）。
pub fn read_clipboard() -> Result<ClipboardSnapshot, PlatformError> {
    let frontmost_app = current_foreground_process_name();
    let _guard = ClipboardGuard::open_with_retry()?;
    let fmts = formats();

    // 1. 隐私红线：命中任意系统敏感/排除同步标记，无条件跳过且绝不读取正文
    if fmts.exclude_monitor != 0 && is_format_available(fmts.exclude_monitor) {
        return Ok(ClipboardSnapshot {
            observation: ClipboardObservation {
                sensitive_marker: Some("ExcludeClipboardContentFromMonitorProcessing".to_owned()),
                frontmost_app,
            },
            payload: None,
        });
    }
    if fmts.viewer_ignore != 0 && is_format_available(fmts.viewer_ignore) {
        return Ok(ClipboardSnapshot {
            observation: ClipboardObservation {
                sensitive_marker: Some("Clipboard Viewer Ignore".to_owned()),
                frontmost_app,
            },
            payload: None,
        });
    }
    if fmts.can_include_history != 0
        && is_format_available(fmts.can_include_history)
        && let Some(raw) = read_format_bytes(fmts.can_include_history)
        && raw.len() >= 4
        && u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) == 0
    {
        return Ok(ClipboardSnapshot {
            observation: ClipboardObservation {
                sensitive_marker: Some("CanIncludeInClipboardHistory=0".to_owned()),
                frontmost_app,
            },
            payload: None,
        });
    }

    let observation = ClipboardObservation {
        sensitive_marker: None,
        frontmost_app,
    };

    // 阶段一专注纯文本与图片：若资源管理器复制的是文件句柄列表（CF_HDROP），直接跳过不同步
    if is_format_available(CF_HDROP) {
        return Ok(ClipboardSnapshot {
            observation,
            payload: None,
        });
    }

    // 2. 图片优先读取原生 PNG 注册格式，其次 CF_DIBV5 / CF_DIB 并统一转为标准 PNG
    if fmts.png != 0
        && is_format_available(fmts.png)
        && let Some(png_bytes) = read_format_bytes(fmts.png)
        && !png_bytes.is_empty()
    {
        let payload = ClipboardPayload::from_png(png_bytes)
            .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
        return Ok(ClipboardSnapshot {
            observation,
            payload: Some(payload),
        });
    }

    for &dib_fmt in &[CF_DIBV5, CF_DIB] {
        if is_format_available(dib_fmt)
            && let Some(dib_bytes) = read_format_bytes(dib_fmt)
            && !dib_bytes.is_empty()
        {
            let (width, height, rgba) = dib_to_rgba8(&dib_bytes)?;
            let payload = ClipboardPayload::from_rgba8(width, height, &rgba)
                .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
            drop(rgba);
            return Ok(ClipboardSnapshot {
                observation,
                payload: Some(payload),
            });
        }
    }

    // 3. 纯文本（UTF-16LE）
    if is_format_available(CF_UNICODETEXT)
        && let Some(raw_bytes) = read_format_bytes(CF_UNICODETEXT)
    {
        let utf16: Vec<u16> = raw_bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[lo, hi]| u16::from_le_bytes([lo, hi]))
            .take_while(|&u| u != 0)
            .collect();
        let text = String::from_utf16_lossy(&utf16);
        if !text.is_empty() {
            return Ok(ClipboardSnapshot {
                observation,
                payload: Some(ClipboardPayload::text(text)),
            });
        }
    }

    Ok(ClipboardSnapshot {
        observation,
        payload: None,
    })
}

/// 将同步载荷写入 Windows 系统剪贴板（图片同时写 PNG 与 CF_DIB 以兼容全部应用）。
pub fn write_clipboard(payload: &ClipboardPayload) -> Result<(), PlatformError> {
    let _guard = ClipboardGuard::open_with_retry()?;
    // SAFETY: 当前线程持有剪贴板打开锁。
    if unsafe { EmptyClipboard() } == 0 {
        return Err(PlatformError::Clipboard("清空 Windows 剪贴板失败".to_owned()));
    }

    match payload {
        ClipboardPayload::Text(t) => {
            let wide: Vec<u16> = t.text.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_slice: Vec<u8> = wide.iter().flat_map(|u| u.to_le_bytes()).collect();
            set_format_bytes(CF_UNICODETEXT, &byte_slice)?;
        }
        ClipboardPayload::Image(img) => {
            let fmts = formats();
            if fmts.png != 0 {
                set_format_bytes(fmts.png, &img.png_bytes)?;
            }
            let (w, h, rgba) = decode_png_to_rgba8(&img.png_bytes)
                .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
            let dib = rgba8_to_cf_dib(w, h, &rgba)?;
            drop(rgba);
            set_format_bytes(CF_DIB, &dib)?;
        }
    }
    Ok(())
}

fn is_format_available(fmt: u32) -> bool {
    // SAFETY: 线程已打开剪贴板。
    unsafe { IsClipboardFormatAvailable(fmt) != 0 }
}

fn read_format_bytes(fmt: u32) -> Option<Vec<u8>> {
    // SAFETY: 剪贴板已打开，GlobalLock/GlobalUnlock 成对执行。
    unsafe {
        let handle = GetClipboardData(fmt);
        if handle.is_null() {
            return None;
        }
        let size = GlobalSize(handle);
        if size == 0 {
            return None;
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            return None;
        }
        let slice = std::slice::from_raw_parts(ptr.cast::<u8>(), size);
        let bytes = slice.to_vec();
        GlobalUnlock(handle);
        Some(bytes)
    }
}

fn set_format_bytes(fmt: u32, bytes: &[u8]) -> Result<(), PlatformError> {
    // SAFETY: 按 Win32 剪贴板所有权契约分配 GMEM_MOVEABLE 内存并移交给系统。
    unsafe {
        let hmem = GlobalAlloc(GMEM_MOVEABLE, bytes.len());
        if hmem.is_null() {
            return Err(PlatformError::Clipboard("GlobalAlloc 分配剪贴板内存失败".to_owned()));
        }
        let dst = GlobalLock(hmem);
        if dst.is_null() {
            return Err(PlatformError::Clipboard("GlobalLock 锁定剪贴板内存失败".to_owned()));
        }
        ptr::copy_nonoverlapping(bytes.as_ptr(), dst.cast::<u8>(), bytes.len());
        GlobalUnlock(hmem);

        if SetClipboardData(fmt, hmem).is_null() {
            return Err(PlatformError::Clipboard(format!(
                "SetClipboardData 写入格式 {fmt} 失败"
            )));
        }
        Ok(())
    }
}

fn current_foreground_process_name() -> Option<String> {
    // SAFETY: 仅查询当前前台窗口关联的进程路径并及时关闭句柄。
    unsafe {
        let hwnd = GetForegroundWindow();
        if hwnd.is_null() {
            return None;
        }
        let mut pid = 0u32;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return None;
        }
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
        CloseHandle(handle);
        if ok == 0 || len == 0 {
            return None;
        }
        let full = OsString::from_wide(&buf[..len as usize]);
        std::path::Path::new(&full)
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_owned)
    }
}

/// Windows 原生零轮询剪贴板监听器（`AddClipboardFormatListener` 隐藏消息窗口）。
pub struct WinClipboardWatcher {
    hwnd_raw: usize,
    handle: Option<JoinHandle<()>>,
}

impl WinClipboardWatcher {
    pub fn spawn() -> Result<(Self, Receiver<()>), PlatformError> {
        let (event_tx, event_rx) = mpsc::channel();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<usize, String>>();

        let handle = thread::Builder::new()
            .name("clipdrift-win-clipboard".to_owned())
            .spawn(move || {
                run_message_window_loop(event_tx, ready_tx);
            })
            .map_err(|e| PlatformError::Clipboard(format!("启动剪贴板监听线程失败：{e}")))?;

        let hwnd_raw = ready_rx
            .recv()
            .map_err(|_| PlatformError::Clipboard("剪贴板监听窗口初始化意外中断".to_owned()))?
            .map_err(PlatformError::Clipboard)?;

        Ok((
            Self {
                hwnd_raw,
                handle: Some(handle),
            },
            event_rx,
        ))
    }

    pub fn shutdown(&mut self) {
        if self.hwnd_raw != 0 {
            // SAFETY: 向监听线程隐藏窗口投递 WM_CLOSE 触发退出消息循环。
            unsafe {
                PostMessageW(self.hwnd_raw as HWND, WM_CLOSE, 0, 0);
            }
            self.hwnd_raw = 0;
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for WinClipboardWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

struct WindowUserData {
    tx: Sender<()>,
}

fn run_message_window_loop(event_tx: Sender<()>, ready_tx: Sender<Result<usize, String>>) {
    let class_name = to_wide_null("ClipDriftClipboardListenerWindow");

    // SAFETY: 在专用监听线程内注册窗口类、创建 HWND_MESSAGE 隐藏窗口并运行标准 Win32 消息泵。
    unsafe {
        let hinstance = GetModuleHandleW(ptr::null());
        let wc = WNDCLASSW {
            style: 0,
            lpfnWndProc: Some(clipboard_wnd_proc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: ptr::null_mut(),
            hCursor: ptr::null_mut(),
            hbrBackground: ptr::null_mut(),
            lpszMenuName: ptr::null(),
            lpszClassName: class_name.as_ptr(),
        };
        RegisterClassW(&wc);

        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            class_name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        );
        if hwnd.is_null() {
            let _ = ready_tx.send(Err("CreateWindowExW 创建剪贴板消息窗口失败".to_owned()));
            return;
        }

        let user_data = Arc::into_raw(Arc::new(WindowUserData { tx: event_tx }));
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, user_data as isize);

        if AddClipboardFormatListener(hwnd) == 0 {
            let _ = Arc::from_raw(user_data);
            DestroyWindow(hwnd);
            let _ = ready_tx.send(Err("AddClipboardFormatListener 注册监听失败".to_owned()));
            return;
        }

        let _ = ready_tx.send(Ok(hwnd as usize));

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }

        let _ = RemoveClipboardFormatListener(hwnd);
        let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowUserData;
        if !ptr.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            let _ = Arc::from_raw(ptr);
        }
    }
}

unsafe extern "system" fn clipboard_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_CLIPBOARDUPDATE => {
            // SAFETY: user_data 在窗口生命周期内由监听线程持有有效 Arc 引用。
            unsafe {
                let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const WindowUserData;
                if !ptr.is_null() {
                    let _ = (*ptr).tx.send(());
                }
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: 销毁当前隐藏窗口并触发 WM_DESTROY。
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: 结束消息循环。
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Windows Credential Manager 凭据库实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct WinCredentialStore;

impl CredentialStore for WinCredentialStore {
    fn get_secret(&self, kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
        let target = to_wide_null(kind.service_name());
        let mut cred_ptr: *mut CREDENTIALW = ptr::null_mut();

        // SAFETY: CredReadW 成功后必须使用 CredFree 释放内存。
        unsafe {
            if CredReadW(target.as_ptr(), CRED_TYPE_GENERIC, 0, &mut cred_ptr) == 0 {
                let err = GetLastError();
                if err == ERROR_NOT_FOUND {
                    return Ok(None);
                }
                return Err(CoreError::Credential(format!(
                    "读取 Windows 凭据 {} 失败（错误码 {err}）",
                    kind.service_name()
                )));
            }
            let blob_len = (*cred_ptr).CredentialBlobSize as usize;
            let blob_ptr = (*cred_ptr).CredentialBlob;
            let bytes = if blob_len > 0 && !blob_ptr.is_null() {
                std::slice::from_raw_parts(blob_ptr, blob_len).to_vec()
            } else {
                Vec::new()
            };
            CredFree(cred_ptr.cast());

            let secret = String::from_utf8(bytes)
                .map_err(|_| CoreError::Credential("Windows 凭据数据不是有效 UTF-8".to_owned()))?;
            Ok(Some(SecretString::new(secret)))
        }
    }

    fn set_secret(&self, kind: CredentialKind, secret: &SecretString) -> Result<(), CoreError> {
        let mut target = to_wide_null(kind.service_name());
        let mut user = to_wide_null(kind.account_name());
        let mut blob = secret.expose().as_bytes().to_vec();
        let blob_len = u32::try_from(blob.len())
            .map_err(|_| CoreError::Credential("凭据长度超出限制".to_owned()))?;

        let cred = CREDENTIALW {
            Flags: 0,
            Type: CRED_TYPE_GENERIC,
            TargetName: target.as_mut_ptr(),
            Comment: ptr::null_mut(),
            LastWritten: unsafe { std::mem::zeroed() },
            CredentialBlobSize: blob_len,
            CredentialBlob: blob.as_mut_ptr(),
            Persist: CRED_PERSIST_LOCAL_MACHINE,
            AttributeCount: 0,
            Attributes: ptr::null_mut(),
            TargetAlias: ptr::null_mut(),
            UserName: user.as_mut_ptr(),
        };

        // SAFETY: 所有指针均指向当前作用域内的有效缓冲区。
        let ok = unsafe { CredWriteW(&cred, 0) };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return Err(CoreError::Credential(format!(
                "写入 Windows 凭据 {} 失败（错误码 {err}）",
                kind.service_name()
            )));
        }
        Ok(())
    }

    fn delete_secret(&self, kind: CredentialKind) -> Result<(), CoreError> {
        let target = to_wide_null(kind.service_name());
        // SAFETY: 删除目标通用凭据，若不存在视为已清理成功。
        unsafe {
            if CredDeleteW(target.as_ptr(), CRED_TYPE_GENERIC, 0) == 0 {
                let err = GetLastError();
                if err != ERROR_NOT_FOUND {
                    return Err(CoreError::Credential(format!(
                        "删除 Windows 凭据 {} 失败（错误码 {err}）",
                        kind.service_name()
                    )));
                }
            }
        }
        Ok(())
    }
}
