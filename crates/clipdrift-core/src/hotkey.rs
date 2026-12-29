//! 跨平台系统托管全局快捷键规格解析（如 `CmdOrCtrl+Shift+P`、`Alt+Shift+C`、`F9`）。
//!
//! 仅使用操作系统免辅助功能权限的系统托管热键 API（Windows `RegisterHotKey` / macOS Carbon `RegisterEventHotKey`），绝不挂载全局键盘钩子。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HotkeyBinding {
    pub ctrl_or_cmd: bool,
    pub alt: bool,
    pub shift: bool,
    pub win_or_ctrl_extra: bool,
    pub key: HotkeyKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HotkeyKey {
    Letter(u8), // b'A'..=b'Z'
    Digit(u8),  // b'0'..=b'9'
    F(u8),      // 1..=12
}

/// 解析用户设置的快捷键字符串（空字符串返回 `Ok(None)`）。
pub fn parse_hotkey_binding(spec: &str) -> Result<Option<HotkeyBinding>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    let mut ctrl_or_cmd = false;
    let mut alt = false;
    let mut shift = false;
    let mut win_or_ctrl_extra = false;
    let mut main_key: Option<HotkeyKey> = None;

    for raw_token in trimmed.split('+').map(str::trim).filter(|s| !s.is_empty()) {
        let upper = raw_token.to_ascii_uppercase();
        match upper.as_str() {
            "CMDORCTRL" | "COMMANDORCONTROL" | "CMD" | "COMMAND" | "CTRL" | "CONTROL" => {
                ctrl_or_cmd = true;
            }
            "ALT" | "OPTION" | "OPT" => {
                alt = true;
            }
            "SHIFT" => {
                shift = true;
            }
            "SUPER" | "WIN" | "META" => {
                win_or_ctrl_extra = true;
            }
            token => {
                if main_key.is_some() {
                    return Err(format!("快捷键只能包含一个主键：{spec}"));
                }
                main_key = Some(parse_main_key(token)?);
            }
        }
    }

    let Some(key) = main_key else {
        return Err(format!("快捷键缺少主键（如字母 A-Z 或 F1-F12）：{spec}"));
    };

    if !matches!(key, HotkeyKey::F(_)) && !ctrl_or_cmd && !alt && !win_or_ctrl_extra {
        return Err("普通字母或数字快捷键必须至少包含 Ctrl/Cmd 或 Alt 修饰键".to_owned());
    }

    Ok(Some(HotkeyBinding {
        ctrl_or_cmd,
        alt,
        shift,
        win_or_ctrl_extra,
        key,
    }))
}

fn parse_main_key(token: &str) -> Result<HotkeyKey, String> {
    if token.len() == 1 {
        let b = token.as_bytes()[0];
        if b.is_ascii_uppercase() {
            return Ok(HotkeyKey::Letter(b));
        }
        if b.is_ascii_digit() {
            return Ok(HotkeyKey::Digit(b));
        }
    }
    if let Some(num_str) = token.strip_prefix('F')
        && let Ok(n) = num_str.parse::<u8>()
        && (1..=12).contains(&n)
    {
        return Ok(HotkeyKey::F(n));
    }
    Err(format!("不支持的快捷键主键：{token}（支持 A-Z、0-9、F1-F12）"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_hotkeys_and_rejects_bare_letters() {
        assert_eq!(parse_hotkey_binding("  ").unwrap(), None);
        let b = parse_hotkey_binding("CmdOrCtrl+Shift+P").unwrap().unwrap();
        assert!(b.ctrl_or_cmd);
        assert!(b.shift);
        assert!(!b.alt);
        assert_eq!(b.key, HotkeyKey::Letter(b'P'));

        let f9 = parse_hotkey_binding("F9").unwrap().unwrap();
        assert_eq!(f9.key, HotkeyKey::F(9));

        assert!(parse_hotkey_binding("P").is_err());
    }
}
