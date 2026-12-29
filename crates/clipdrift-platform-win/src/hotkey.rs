//! Windows 系统托管全局快捷键（`RegisterHotKey` / `UnregisterHotKey`，免键盘钩子）。

use clipdrift_core::hotkey::{HotkeyBinding, HotkeyKey, parse_hotkey_binding};

pub const PAUSE_HOTKEY_WIN_ID: i32 = 0xCD01;

pub(crate) fn hotkey_to_win32_mods_and_vk(b: HotkeyBinding) -> (u32, u32) {
    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_SHIFT: u32 = 0x0004;
    const MOD_WIN: u32 = 0x0008;
    const MOD_NOREPEAT: u32 = 0x4000;

    let mut mods = MOD_NOREPEAT;
    if b.ctrl_or_cmd {
        mods |= MOD_CONTROL;
    }
    if b.alt {
        mods |= MOD_ALT;
    }
    if b.shift {
        mods |= MOD_SHIFT;
    }
    if b.win_or_ctrl_extra {
        mods |= MOD_WIN;
    }

    let vk = match b.key {
        HotkeyKey::Letter(c) => u32::from(c),
        HotkeyKey::Digit(d) => u32::from(d),
        HotkeyKey::F(n) => 0x70 + u32::from(n.saturating_sub(1)), // VK_F1 = 0x70
    };

    (mods, vk)
}

pub fn sync_pause_hotkey(spec: &str) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::Input::KeyboardAndMouse::{
            HOT_KEY_MODIFIERS, RegisterHotKey, UnregisterHotKey,
        };

        let raw_hwnd = crate::runtime::watcher_hwnd_raw();
        if raw_hwnd == 0 {
            return Ok(());
        }
        let hwnd = HWND(raw_hwnd as *mut c_void);
        unsafe {
            let _ = UnregisterHotKey(Some(hwnd), PAUSE_HOTKEY_WIN_ID);
        }

        let Some(binding) = parse_hotkey_binding(spec)? else {
            return Ok(());
        };
        let (mods, vk) = hotkey_to_win32_mods_and_vk(binding);
        unsafe {
            RegisterHotKey(Some(hwnd), PAUSE_HOTKEY_WIN_ID, HOT_KEY_MODIFIERS(mods), vk).map_err(
                |e| format!("注册 Windows 全局快捷键 {spec} 失败，可能已被其他程序占用：{e}"),
            )
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = parse_hotkey_binding(spec)?;
        let _ = hotkey_to_win32_mods_and_vk;
        Ok(())
    }
}

pub fn unregister_pause_hotkey() {
    #[cfg(target_os = "windows")]
    {
        use std::ffi::c_void;
        use windows::Win32::Foundation::HWND;
        use windows::Win32::UI::Input::KeyboardAndMouse::UnregisterHotKey;

        let raw_hwnd = crate::runtime::watcher_hwnd_raw();
        if raw_hwnd != 0 {
            unsafe {
                let _ = UnregisterHotKey(Some(HWND(raw_hwnd as *mut c_void)), PAUSE_HOTKEY_WIN_ID);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_ctrl_shift_p_and_f9_to_win32_vk() {
        let b = parse_hotkey_binding("CmdOrCtrl+Shift+P").unwrap().unwrap();
        let (mods, vk) = hotkey_to_win32_mods_and_vk(b);
        assert_eq!(vk, u32::from(b'P'));
        assert_eq!(mods, 0x4000 | 0x0002 | 0x0004);

        let f9 = parse_hotkey_binding("F9").unwrap().unwrap();
        let (_, vk_f9) = hotkey_to_win32_mods_and_vk(f9);
        assert_eq!(vk_f9, 0x78); // VK_F9
    }
}
