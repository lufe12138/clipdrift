//! macOS 免辅助功能权限的系统托管全局快捷键（Carbon `RegisterEventHotKey`）。

#[cfg(any(target_os = "macos", test))]
use clipdrift_core::hotkey::{HotkeyBinding, HotkeyKey, parse_hotkey_binding};

#[cfg(any(target_os = "macos", test))]
pub(crate) fn hotkey_key_to_mac_vk(key: HotkeyKey) -> Option<u32> {
    let code = match key {
        HotkeyKey::Letter(b) => match b {
            b'A' => 0x00,
            b'S' => 0x01,
            b'D' => 0x02,
            b'F' => 0x03,
            b'H' => 0x04,
            b'G' => 0x05,
            b'Z' => 0x06,
            b'X' => 0x07,
            b'C' => 0x08,
            b'V' => 0x09,
            b'B' => 0x0B,
            b'Q' => 0x0C,
            b'W' => 0x0D,
            b'E' => 0x0E,
            b'R' => 0x0F,
            b'Y' => 0x10,
            b'T' => 0x11,
            b'O' => 0x1F,
            b'U' => 0x20,
            b'I' => 0x22,
            b'P' => 0x23,
            b'L' => 0x25,
            b'J' => 0x26,
            b'K' => 0x28,
            b'N' => 0x2D,
            b'M' => 0x2E,
            _ => return None,
        },
        HotkeyKey::Digit(d) => match d {
            b'1' => 0x12,
            b'2' => 0x13,
            b'3' => 0x14,
            b'4' => 0x15,
            b'6' => 0x16,
            b'5' => 0x17,
            b'9' => 0x19,
            b'7' => 0x1A,
            b'8' => 0x1C,
            b'0' => 0x1D,
            _ => return None,
        },
        HotkeyKey::F(n) => match n {
            1 => 0x7A,
            2 => 0x78,
            3 => 0x63,
            4 => 0x76,
            5 => 0x60,
            6 => 0x61,
            7 => 0x62,
            8 => 0x64,
            9 => 0x65,
            10 => 0x6D,
            11 => 0x67,
            12 => 0x6F,
            _ => return None,
        },
    };
    Some(code)
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn hotkey_modifiers_to_mac_flags(b: HotkeyBinding) -> u32 {
    const CMD_KEY: u32 = 1 << 8;
    const SHIFT_KEY: u32 = 1 << 9;
    const OPTION_KEY: u32 = 1 << 11;
    const CONTROL_KEY: u32 = 1 << 12;

    let mut flags = 0u32;
    if b.ctrl_or_cmd {
        flags |= CMD_KEY;
    }
    if b.shift {
        flags |= SHIFT_KEY;
    }
    if b.alt {
        flags |= OPTION_KEY;
    }
    if b.win_or_ctrl_extra {
        flags |= CONTROL_KEY;
    }
    flags
}

/// 同步注册“暂停/恢复同步”系统托管热键（传空字符串则注销现有热键）。
pub fn sync_pause_hotkey(spec: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        mac_impl::sync_pause_hotkey(spec)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = spec;
        Ok(())
    }
}

pub fn unregister_pause_hotkey() {
    #[cfg(target_os = "macos")]
    {
        mac_impl::unregister_pause_hotkey();
    }
}

#[cfg(target_os = "macos")]
mod mac_impl {
    use std::cell::RefCell;
    use std::ffi::c_void;

    use super::{hotkey_key_to_mac_vk, hotkey_modifiers_to_mac_flags, parse_hotkey_binding};
    use crate::runtime::{MacDaemonEvent, post_mac_event};

    const EVENT_CLASS_KEYBOARD: u32 = u32::from_be_bytes(*b"keyb");
    const EVENT_HOTKEY_PRESSED: u32 = 5;
    const EVENT_PARAM_DIRECT_OBJECT: u32 = u32::from_be_bytes(*b"----");
    const TYPE_EVENT_HOTKEY_ID: u32 = u32::from_be_bytes(*b"hkid");
    const CLIPDRIFT_HOTKEY_SIG: u32 = u32::from_be_bytes(*b"CDHK");
    const PAUSE_HOTKEY_ID: u32 = 1;
    const EVENT_NOT_HANDLED_ERR: i32 = -9874;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct EventTypeSpec {
        event_class: u32,
        event_kind: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct EventHotKeyID {
        signature: u32,
        id: u32,
    }

    type EventHandlerProc = unsafe extern "C" fn(
        next_handler: *mut c_void,
        event: *mut c_void,
        user_data: *mut c_void,
    ) -> i32;

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn GetApplicationEventTarget() -> *mut c_void;
        fn InstallEventHandler(
            in_target: *mut c_void,
            in_handler: EventHandlerProc,
            in_num_types: usize,
            in_list: *const EventTypeSpec,
            in_user_data: *mut c_void,
            out_ref: *mut *mut c_void,
        ) -> i32;
        fn RemoveEventHandler(in_handler_ref: *mut c_void) -> i32;
        fn GetEventParameter(
            in_event: *mut c_void,
            in_name: u32,
            in_desired_type: u32,
            out_actual_type: *mut u32,
            in_buffer_size: usize,
            out_actual_size: *mut usize,
            out_data: *mut c_void,
        ) -> i32;
        fn RegisterEventHotKey(
            in_hot_key_code: u32,
            in_hot_key_modifiers: u32,
            in_hot_key_id: EventHotKeyID,
            in_target: *mut c_void,
            in_options: u32,
            out_ref: *mut *mut c_void,
        ) -> i32;
        fn UnregisterEventHotKey(in_hot_key: *mut c_void) -> i32;
    }

    struct CarbonHotkeyState {
        handler_ref: *mut c_void,
        hotkey_ref: *mut c_void,
    }

    thread_local! {
        static CARBON_STATE: RefCell<CarbonHotkeyState> = const {
            RefCell::new(CarbonHotkeyState {
                handler_ref: std::ptr::null_mut(),
                hotkey_ref: std::ptr::null_mut(),
            })
        };
    }

    unsafe extern "C" fn carbon_hotkey_handler(
        _next_handler: *mut c_void,
        event: *mut c_void,
        _user_data: *mut c_void,
    ) -> i32 {
        let mut hk_id = EventHotKeyID::default();
        let status = unsafe {
            GetEventParameter(
                event,
                EVENT_PARAM_DIRECT_OBJECT,
                TYPE_EVENT_HOTKEY_ID,
                std::ptr::null_mut(),
                std::mem::size_of::<EventHotKeyID>(),
                std::ptr::null_mut(),
                (&raw mut hk_id).cast::<c_void>(),
            )
        };
        if status == 0 && hk_id.signature == CLIPDRIFT_HOTKEY_SIG && hk_id.id == PAUSE_HOTKEY_ID {
            post_mac_event(MacDaemonEvent::PauseHotkeyPressed);
            return 0;
        }
        EVENT_NOT_HANDLED_ERR
    }

    pub(super) fn unregister_pause_hotkey() {
        CARBON_STATE.with(|cell| {
            let mut state = cell.borrow_mut();
            if !state.hotkey_ref.is_null() {
                unsafe {
                    let _ = UnregisterEventHotKey(state.hotkey_ref);
                }
                state.hotkey_ref = std::ptr::null_mut();
            }
            if !state.handler_ref.is_null() {
                unsafe {
                    let _ = RemoveEventHandler(state.handler_ref);
                }
                state.handler_ref = std::ptr::null_mut();
            }
        });
    }

    pub(super) fn sync_pause_hotkey(spec: &str) -> Result<(), String> {
        unregister_pause_hotkey();
        let Some(binding) = parse_hotkey_binding(spec)? else {
            return Ok(());
        };
        let Some(vk) = hotkey_key_to_mac_vk(binding.key) else {
            return Err(format!("macOS 不支持该快捷键主键：{spec}"));
        };
        let mods = hotkey_modifiers_to_mac_flags(binding);

        let target = unsafe { GetApplicationEventTarget() };
        if target.is_null() {
            return Err("macOS 应用事件目标未就绪".to_owned());
        }

        let spec_evt = EventTypeSpec {
            event_class: EVENT_CLASS_KEYBOARD,
            event_kind: EVENT_HOTKEY_PRESSED,
        };
        let mut handler_ref: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            InstallEventHandler(
                target,
                carbon_hotkey_handler,
                1,
                &raw const spec_evt,
                std::ptr::null_mut(),
                &raw mut handler_ref,
            )
        };
        if status != 0 || handler_ref.is_null() {
            return Err(format!("安装 macOS 快捷键事件处理器失败（OSStatus={status}）"));
        }

        let hk_id = EventHotKeyID {
            signature: CLIPDRIFT_HOTKEY_SIG,
            id: PAUSE_HOTKEY_ID,
        };
        let mut hk_ref: *mut c_void = std::ptr::null_mut();
        let reg_status = unsafe { RegisterEventHotKey(vk, mods, hk_id, target, 0, &raw mut hk_ref) };
        if reg_status != 0 || hk_ref.is_null() {
            unsafe {
                let _ = RemoveEventHandler(handler_ref);
            }
            return Err(format!(
                "注册快捷键 {spec} 失败，可能已被其他应用占用（OSStatus={reg_status}）"
            ));
        }

        CARBON_STATE.with(|cell| {
            let mut state = cell.borrow_mut();
            state.handler_ref = handler_ref;
            state.hotkey_ref = hk_ref;
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_cmd_shift_p_to_mac_carbon_flags() {
        let b = parse_hotkey_binding("CmdOrCtrl+Shift+P").unwrap().unwrap();
        assert_eq!(hotkey_key_to_mac_vk(b.key), Some(0x23));
        assert_eq!(hotkey_modifiers_to_mac_flags(b), (1 << 8) | (1 << 9));
    }
}
