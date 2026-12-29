use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use clipdrift_core::{
    ClipboardObservation, ClipboardPayload, CoreError, CredentialKind, CredentialStore,
    SecretString, detect_macos_sensitive_type,
};
use objc2::rc::autoreleasepool;
use objc2_app_kit::{
    NSBitmapImageFileType, NSBitmapImageRep, NSPasteboard, NSPasteboardTypePNG,
    NSPasteboardTypeString, NSPasteboardTypeTIFF, NSWorkspace,
};
use objc2_foundation::{NSData, NSDictionary, NSString};
use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

use crate::{ClipboardSnapshot, PlatformError, is_file_reference_pasteboard};

const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

/// 读取当前 macOS `NSPasteboard` 内容（先检查敏感标记与文件引用，再按 PNG -> TIFF 转 PNG -> 纯文本顺序归一化）。
pub fn read_clipboard() -> Result<ClipboardSnapshot, PlatformError> {
    autoreleasepool(|_| {
        let pasteboard = NSPasteboard::generalPasteboard();
        let frontmost_app = frontmost_bundle_id();

        let type_names: Vec<String> = pasteboard
            .types()
            .map(|arr| {
                let count = arr.count();
                (0..count)
                    .map(|i| arr.objectAtIndex(i).to_string())
                    .collect()
            })
            .unwrap_or_default();

        // 1. 隐私红线：命中 macOS 敏感/临时标记，直接跳过且绝不读取正文
        if let Some(marker) = detect_macos_sensitive_type(type_names.iter().map(String::as_str)) {
            return Ok(ClipboardSnapshot {
                observation: ClipboardObservation {
                    sensitive_marker: Some(marker.to_owned()),
                    frontmost_app,
                },
                payload: None,
            });
        }

        let observation = ClipboardObservation {
            sensitive_marker: None,
            frontmost_app,
        };

        // 阶段一专注纯文本与图片：Finder 复制文件时同时携带 public.file-url 与文件名/图标，必须跳过
        if is_file_reference_pasteboard(type_names.iter().map(String::as_str)) {
            return Ok(ClipboardSnapshot {
                observation,
                payload: None,
            });
        }

        // 2. 图片：优先直接取 PNG，其次用系统原生 NSBitmapImageRep 将 TIFF 无损转为标准 PNG
        // SAFETY: NSPasteboardTypePNG / TIFF / String 为 AppKit 静态常量。
        let (png_type, tiff_type, string_type) =
            unsafe { (NSPasteboardTypePNG, NSPasteboardTypeTIFF, NSPasteboardTypeString) };

        if let Some(data) = pasteboard.dataForType(png_type) {
            let bytes = data.to_vec();
            if !bytes.is_empty() {
                let payload = ClipboardPayload::from_png(bytes)
                    .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
                return Ok(ClipboardSnapshot {
                    observation,
                    payload: Some(payload),
                });
            }
        }

        if let Some(tiff_data) = pasteboard.dataForType(tiff_type)
            && let Some(rep) = NSBitmapImageRep::imageRepWithData(&tiff_data)
        {
            let empty_props = NSDictionary::new();
            // SAFETY: 传入空属性字典将 TIFF 表示导出为标准 PNG。
            if let Some(png_data) = unsafe {
                rep.representationUsingType_properties(NSBitmapImageFileType::PNG, &empty_props)
            } {
                let bytes = png_data.to_vec();
                if !bytes.is_empty() {
                    let payload = ClipboardPayload::from_png(bytes)
                        .map_err(|e| PlatformError::Clipboard(e.to_string()))?;
                    return Ok(ClipboardSnapshot {
                        observation,
                        payload: Some(payload),
                    });
                }
            }
        }

        // 3. 纯文本
        if let Some(ns_str) = pasteboard.stringForType(string_type) {
            let text = ns_str.to_string();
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
    })
}

/// 将同步载荷写入 macOS `NSPasteboard`（纯文本或标准 PNG）。
pub fn write_clipboard(payload: &ClipboardPayload) -> Result<(), PlatformError> {
    autoreleasepool(|_| {
        let pasteboard = NSPasteboard::generalPasteboard();
        pasteboard.clearContents();

        // SAFETY: AppKit 静态剪贴板类型常量。
        let (png_type, string_type) = unsafe { (NSPasteboardTypePNG, NSPasteboardTypeString) };

        let ok = match payload {
            ClipboardPayload::Text(t) => {
                let ns_str = NSString::from_str(&t.text);
                pasteboard.setString_forType(&ns_str, string_type)
            }
            ClipboardPayload::Image(img) => {
                let ns_data = NSData::with_bytes(&img.png_bytes);
                pasteboard.setData_forType(Some(&ns_data), png_type)
            }
        };

        if !ok {
            return Err(PlatformError::Clipboard(
                "写入 macOS NSPasteboard 失败".to_owned(),
            ));
        }
        Ok(())
    })
}

/// 读取当前 `NSPasteboard.changeCount`（轻量整数查询）。
pub fn current_change_count() -> isize {
    autoreleasepool(|_| NSPasteboard::generalPasteboard().changeCount())
}

fn frontmost_bundle_id() -> Option<String> {
    let ws = NSWorkspace::sharedWorkspace();
    let app = ws.frontmostApplication()?;
    app.bundleIdentifier().map(|id| id.to_string())
}

/// 检测 macOS 当前屏幕是否处于锁屏状态（锁屏期间暂停剪贴板轮询以省电，亮屏即恢复）。
pub fn is_screen_locked() -> bool {
    type CFDictionaryRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> CFDictionaryRef;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFBooleanGetValue(boolean: CFTypeRef) -> bool;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFRelease(cf: CFTypeRef);
    }

    autoreleasepool(|_| unsafe {
        let dict = CGSessionCopyCurrentDictionary();
        if dict.is_null() {
            return false;
        }
        // NSString 与 CFStringRef 为 Apple toll-free bridged
        let key = NSString::from_str("CGSSessionScreenIsLocked");
        let key_ref: CFStringRef = (&*key as *const NSString).cast();
        let val = CFDictionaryGetValue(dict, key_ref);
        let locked = !val.is_null()
            && CFGetTypeID(val) == CFBooleanGetTypeID()
            && CFBooleanGetValue(val);
        CFRelease(dict);
        locked
    })
}

/// macOS 轻量剪贴板监听线程（仅对比 `changeCount` 整数；锁屏自动暂停并在解锁瞬间恢复检测）。
pub struct MacClipboardWatcher {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MacClipboardWatcher {
    pub fn spawn(poll_interval: Duration) -> Result<(Self, Receiver<()>), PlatformError> {
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let interval = poll_interval.clamp(Duration::from_millis(150), Duration::from_secs(2));

        let handle = thread::Builder::new()
            .name("clipdrift-mac-clipboard".to_owned())
            .spawn(move || {
                let mut last_count = current_change_count();
                let mut was_locked = false;

                while !stop_bg.load(Ordering::Relaxed) {
                    if is_screen_locked() {
                        was_locked = true;
                        thread::sleep(Duration::from_secs(2));
                        continue;
                    }

                    let count = current_change_count();
                    if count != last_count {
                        last_count = count;
                        if tx.send(()).is_err() {
                            return;
                        }
                    } else if was_locked {
                        // 刚从锁屏恢复，即使 changeCount 未变也立即恢复正常高频节拍
                        was_locked = false;
                    }

                    thread::sleep(interval);
                }
            })
            .map_err(|e| PlatformError::Clipboard(format!("启动 macOS 剪贴板监听线程失败：{e}")))?;

        Ok((
            Self {
                stop,
                handle: Some(handle),
            },
            rx,
        ))
    }

    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MacClipboardWatcher {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// macOS 登录钥匙串凭据库实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct MacCredentialStore;

impl CredentialStore for MacCredentialStore {
    fn get_secret(&self, kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
        match get_generic_password(kind.service_name(), kind.account_name()) {
            Ok(bytes) => {
                let text = String::from_utf8(bytes).map_err(|_| {
                    CoreError::Credential("macOS 钥匙串条目不是有效 UTF-8".to_owned())
                })?;
                Ok(Some(SecretString::new(text)))
            }
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(None),
            Err(err) => Err(CoreError::Credential(format!(
                "读取 macOS 钥匙串 {} 失败：{err}",
                kind.service_name()
            ))),
        }
    }

    fn set_secret(&self, kind: CredentialKind, secret: &SecretString) -> Result<(), CoreError> {
        set_generic_password(
            kind.service_name(),
            kind.account_name(),
            secret.expose().as_bytes(),
        )
        .map_err(|err| {
            CoreError::Credential(format!(
                "写入 macOS 钥匙串 {} 失败：{err}",
                kind.service_name()
            ))
        })
    }

    fn delete_secret(&self, kind: CredentialKind) -> Result<(), CoreError> {
        match delete_generic_password(kind.service_name(), kind.account_name()) {
            Ok(()) => Ok(()),
            Err(err) if err.code() == ERR_SEC_ITEM_NOT_FOUND => Ok(()),
            Err(err) => Err(CoreError::Credential(format!(
                "删除 macOS 钥匙串 {} 失败：{err}",
                kind.service_name()
            ))),
        }
    }
}
