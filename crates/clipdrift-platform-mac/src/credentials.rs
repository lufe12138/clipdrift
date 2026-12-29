//! macOS 系统登录钥匙串凭据库实现（通过苹果系统签名固定的 `/usr/bin/security` 读写）。
//!
//! 为什么不直接使用进程内 `SecKeychain*` API：
//! - 开源版本采用本地临时签名（Ad-hoc signing），`clipdrift-ui` 与 `clipdriftd` 为两个独立二进制，且每次升级哈希都会变化；
//! - 进程内 API 会把钥匙串 ACL 死绑在单次构建的临时签名哈希上，导致前后台互读及每次更新反复弹系统密码框；
//! - 通过系统自带且签名恒定的 `/usr/bin/security` 并在写入时显式授权 `-T /usr/bin/security`（密码经标准输入 `-i` + `-X <hex>` 传递，绝不暴露于 `ps` 命令行），
//!   可同时实现前后台共享、跨版本免重输密码、支持任意中文/特殊字符与零明文落盘。

use clipdrift_core::{CoreError, CredentialKind, CredentialStore, SecretString};
#[cfg(target_os = "macos")]
use zeroize::Zeroize;

/// macOS 登录钥匙串凭据库实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct MacCredentialStore;

impl CredentialStore for MacCredentialStore {
    fn get_secret(&self, kind: CredentialKind) -> Result<Option<SecretString>, CoreError> {
        #[cfg(target_os = "macos")]
        {
            use std::process::{Command, Stdio};

            let output = Command::new("/usr/bin/security")
                .args([
                    "find-generic-password",
                    "-s",
                    kind.service_name(),
                    "-a",
                    kind.account_name(),
                    "-g",
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| {
                    CoreError::Credential(format!(
                        "调用 macOS 钥匙串读取 {} 失败：{e}",
                        kind.service_name()
                    ))
                })?;

            if !output.status.success() {
                // `security` 退出码 44 表示 errSecItemNotFound（条目尚未保存）
                if output.status.code() == Some(44) {
                    return Ok(None);
                }
                let err_text = String::from_utf8_lossy(&output.stderr);
                if err_text.contains("could not be found") {
                    return Ok(None);
                }
                return Err(CoreError::Credential(format!(
                    "读取 macOS 钥匙串 {} 失败（退出码 {:?}）",
                    kind.service_name(),
                    output.status.code()
                )));
            }

            let mut stderr_text = String::from_utf8_lossy(&output.stderr).into_owned();
            let parsed = parse_security_g_password_output(&stderr_text);
            stderr_text.zeroize();

            match parsed {
                Some(s) if !s.is_empty() => Ok(Some(SecretString::new(s))),
                _ => Ok(None),
            }
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = kind;
            Ok(None)
        }
    }

    fn set_secret(&self, kind: CredentialKind, secret: &SecretString) -> Result<(), CoreError> {
        #[cfg(target_os = "macos")]
        {
            use std::io::Write;
            use std::process::{Command, Stdio};

            // 先删除旧条目，确保从旧版进程内 API 迁移而来时彻底清除绑定旧二进制哈希的 ACL
            let _ = self.delete_secret(kind);

            let mut hex_secret = encode_hex_lower(secret.expose().as_bytes());
            let mut stdin_script = format!(
                "add-generic-password -s \"{}\" -a \"{}\" -T /usr/bin/security -X {}\n",
                kind.service_name(),
                kind.account_name(),
                hex_secret
            );
            hex_secret.zeroize();

            let mut child = Command::new("/usr/bin/security")
                .arg("-i")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| {
                    stdin_script.zeroize();
                    CoreError::Credential(format!(
                        "启动 macOS 钥匙串写入 {} 失败：{e}",
                        kind.service_name()
                    ))
                })?;

            if let Some(mut stdin) = child.stdin.take() {
                let write_res = stdin.write_all(stdin_script.as_bytes());
                stdin_script.zeroize();
                write_res.map_err(|e| {
                    CoreError::Credential(format!(
                        "向 macOS 钥匙串传递 {} 失败：{e}",
                        kind.service_name()
                    ))
                })?;
            } else {
                stdin_script.zeroize();
            }

            let output = child.wait_with_output().map_err(|e| {
                CoreError::Credential(format!(
                    "等待 macOS 钥匙串保存 {} 失败：{e}",
                    kind.service_name()
                ))
            })?;

            if !output.status.success() {
                return Err(CoreError::Credential(format!(
                    "保存 {} 到 macOS 钥匙串失败（退出码 {:?}）",
                    kind.service_name(),
                    output.status.code()
                )));
            }
            Ok(())
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = (kind, secret);
            Ok(())
        }
    }

    fn delete_secret(&self, kind: CredentialKind) -> Result<(), CoreError> {
        #[cfg(target_os = "macos")]
        {
            use std::process::{Command, Stdio};

            let output = Command::new("/usr/bin/security")
                .args([
                    "delete-generic-password",
                    "-s",
                    kind.service_name(),
                    "-a",
                    kind.account_name(),
                ])
                .stdin(Stdio::null())
                .output()
                .map_err(|e| {
                    CoreError::Credential(format!(
                        "调用 macOS 钥匙串删除 {} 失败：{e}",
                        kind.service_name()
                    ))
                })?;

            if output.status.success() || output.status.code() == Some(44) {
                return Ok(());
            }
            let err_text = String::from_utf8_lossy(&output.stderr);
            if err_text.contains("could not be found") {
                return Ok(());
            }
            Err(CoreError::Credential(format!(
                "删除 macOS 钥匙串 {} 失败（退出码 {:?}）",
                kind.service_name(),
                output.status.code()
            )))
        }

        #[cfg(not(target_os = "macos"))]
        {
            let _ = kind;
            Ok(())
        }
    }
}

/// 解析 `security find-generic-password -g` 在 stderr 输出的 `password: ...` 行，
/// 无歧义区分普通 ASCII 引号格式（`password: "abc"`）与非 ASCII/含特殊字符的十六进制格式（`password: 0xE4B8AD...  "..."`）。
#[cfg(any(target_os = "macos", test))]
pub(crate) fn parse_security_g_password_output(stderr: &str) -> Option<String> {
    for line in stderr.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("password:") else {
            continue;
        };
        let rest = rest.trim();
        if let Some(hex_after_prefix) = rest.strip_prefix("0x") {
            let hex_token = hex_after_prefix.split_whitespace().next()?;
            let bytes = decode_hex(hex_token)?;
            return String::from_utf8(bytes).ok();
        }
        if rest.starts_with('"') && rest.ends_with('"') && rest.len() >= 2 {
            return Some(rest[1..rest.len() - 1].to_owned());
        }
    }
    None
}

#[cfg(any(target_os = "macos", test))]
fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[cfg(any(target_os = "macos", test))]
fn decode_hex(hex: &str) -> Option<Vec<u8>> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        let h = hex_nibble(hi)?;
        let l = hex_nibble(lo)?;
        out.push((h << 4) | l);
    }
    Some(out)
}

#[cfg(any(target_os = "macos", test))]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_plain_ascii_and_hex_token_without_corruption() {
        let out = r#"password: "387cba59a2de78bdd225510de7f6eeb0b8da597d2d693350""#;
        assert_eq!(
            parse_security_g_password_output(out).as_deref(),
            Some("387cba59a2de78bdd225510de7f6eeb0b8da597d2d693350")
        );

        let literal_0x = r#"password: "0x1234""#;
        assert_eq!(
            parse_security_g_password_output(literal_0x).as_deref(),
            Some("0x1234")
        );
    }

    #[test]
    fn parses_hex_encoded_utf8_quotes_and_newlines_losslessly() {
        let chinese = r#"password: 0xE4B8ADE69687E58FA3E4BBA4313233  "\344\270\255""#;
        assert_eq!(
            parse_security_g_password_output(chinese).as_deref(),
            Some("中文口令123")
        );

        let multiline = r#"password: 0x6C696E65310A6C696E6532  "line1\012line2""#;
        assert_eq!(
            parse_security_g_password_output(multiline).as_deref(),
            Some("line1\nline2")
        );

        let quotes_bs = r#"password: 0x706173732077697468202271756F7465732220616E64205C6261636B736C617368  "..."#;
        assert_eq!(
            parse_security_g_password_output(quotes_bs).as_deref(),
            Some(r#"pass with "quotes" and \backslash"#)
        );
    }
}
