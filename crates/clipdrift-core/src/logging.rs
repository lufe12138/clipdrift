//! 轻量级跨平台定长滚动诊断日志、强制全面脱敏与崩溃钩子模块（零第三方日志库依赖）。
//!
//! 架构红线（AGENTS.md 第 9 条）：
//! - 统一存放于本地应用数据目录 `logs/` 下；
//! - 单文件硬上限 `2 MiB`（`MAX_LOG_FILE_BYTES`），最多保留 `2` 份（`clipdrift.log` 与 `clipdrift.log.1`），总占用硬封顶 `4 MiB`；
//! - 仅记录关键状态变更、警告、错误与 `panic` 崩溃钩子，平时闲置零刷盘、零后台日志线程；
//! - 强制脱敏全部密码、Token、同步口令、URL 内嵌账号/邮箱、操作系统个人账号目录路径及剪贴板正文。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::logs_dir;

/// 单份滚动日志文件硬上限：2 MiB。
pub const MAX_LOG_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// 最多保留文件份数：2 份（`clipdrift.log` + `clipdrift.log.1`），总占用硬封顶 4 MiB。
pub const MAX_LOG_FILES: usize = 2;
pub const LOG_ACTIVE_FILENAME: &str = "clipdrift.log";
pub const LOG_BACKUP_FILENAME: &str = "clipdrift.log.1";

/// 日志级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Fatal,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
            Self::Fatal => "FATAL",
        }
    }
}

static LOG_WRITE_LOCK: Mutex<()> = Mutex::new(());

/// 对任意日志或诊断文本执行强制全面脱敏：
/// 1. 压缩多行与控制字符为单行；
/// 2. 掩码 URL userinfo（`https://user:pass@host` -> `https://[REDACTED]@host`）；
/// 3. 掩码 `Authorization: Basic/Bearer ...` 与常见敏感键值（`password` / `token` / `passphrase` / `secret`）；
/// 4. 掩码操作系统个人目录路径（`/Users/<name>` -> `~`，`/home/<name>` -> `~`，`C:\Users\<name>` -> `%USERPROFILE%`）；
/// 5. 掩码个人邮箱地址（`alice@example.com` -> `[REDACTED_ACCOUNT]`）。
pub fn redact_sensitive_text(raw: &str) -> String {
    let single_line: String = raw
        .chars()
        .map(|ch| match ch {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let trimmed = single_line.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let s1 = redact_url_userinfo(trimmed);
    let s2 = redact_auth_headers(&s1);
    let s3 = redact_secret_kv(&s2);
    let s4 = redact_personal_os_paths(&s3);
    redact_email_addresses(&s4)
}

/// 仅对展示用的文件目录路径或端点地址执行个人账号与凭据脱敏（保留路径结构供界面提示）。
pub fn redact_display_path_or_url(raw: &str) -> String {
    redact_sensitive_text(raw)
}

fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let prefix_end = scheme_pos + 3;
        out.push_str(&rest[..prefix_end]);
        let after_scheme = &rest[prefix_end..];
        let token_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ')' | ']' | '>'))
            .unwrap_or(after_scheme.len());
        let url_body = &after_scheme[..token_end];
        let authority_end = url_body.find(['/', '?', '#']).unwrap_or(url_body.len());
        let authority = &url_body[..authority_end];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&url_body[at_pos + 1..]);
        } else {
            out.push_str(url_body);
        }
        rest = &after_scheme[token_end..];
    }
    out.push_str(rest);
    out
}

fn redact_auth_headers(input: &str) -> String {
    let mut out = input.to_owned();
    for (prefix, kind) in [
        ("Authorization: Basic ", "Basic"),
        ("Authorization: Bearer ", "Bearer"),
        ("authorization: basic ", "Basic"),
        ("authorization: bearer ", "Bearer"),
    ] {
        while let Some(pos) = out.find(prefix) {
            let val_start = pos + prefix.len();
            let val_len = out[val_start..]
                .find(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | ')'))
                .unwrap_or(out.len() - val_start);
            if &out[val_start..val_start + val_len] == "[REDACTED]" {
                break;
            }
            let replacement = format!("Authorization: {kind} [REDACTED]");
            out.replace_range(pos..val_start + val_len, &replacement);
        }
    }
    out
}

fn redact_secret_kv(input: &str) -> String {
    const JSON_KEYS: &[&str] = &[
        "\"password\"",
        "\"passphrase\"",
        "\"token\"",
        "\"secret\"",
        "\"inline_ciphertext_b64\"",
    ];
    const QUERY_KEYS: &[&str] = &[
        "password=",
        "passwd=",
        "passphrase=",
        "token=",
        "access_token=",
        "secret=",
    ];

    let lower = input.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let bytes = input.as_bytes();

    while cursor < input.len() {
        let json_hit = JSON_KEYS
            .iter()
            .filter_map(|pat| lower[cursor..].find(pat).map(|off| (cursor + off, *pat, true)));
        let query_hit = QUERY_KEYS
            .iter()
            .filter_map(|pat| lower[cursor..].find(pat).map(|off| (cursor + off, *pat, false)));

        let Some((match_pos, pat, is_json)) = json_hit.chain(query_hit).min_by_key(|(p, _, _)| *p)
        else {
            out.push_str(&input[cursor..]);
            break;
        };

        out.push_str(&input[cursor..match_pos]);
        if is_json {
            let after_key = match_pos + pat.len();
            let tail = &input[after_key..];
            if let Some(colon_off) = tail.find(':') {
                let val_region = &tail[colon_off + 1..];
                let ws_len = val_region.len() - val_region.trim_start().len();
                let val_start_abs = after_key + colon_off + 1 + ws_len;
                if bytes.get(val_start_abs) == Some(&b'"') {
                    let inner_start = val_start_abs + 1;
                    let end_quote = input[inner_start..]
                        .find('"')
                        .map(|o| inner_start + o + 1)
                        .unwrap_or(input.len());
                    out.push_str(&input[match_pos..after_key]);
                    out.push_str(":\"[REDACTED]\"");
                    cursor = end_quote;
                    continue;
                }
            }
            out.push_str(&input[match_pos..after_key]);
            cursor = after_key;
        } else {
            let key_end = match_pos + pat.len();
            out.push_str(&input[match_pos..key_end]);
            out.push_str("[REDACTED]");
            let val_len = input[key_end..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '&' | ';' | ',' | '"' | '\'' | ')')
                })
                .unwrap_or(input.len() - key_end);
            cursor = key_end + val_len;
        }
    }

    out
}

fn redact_personal_os_paths(input: &str) -> String {
    let step_unix = replace_user_dir_prefix(input, "/Users/", "~");
    let step_linux = replace_user_dir_prefix(&step_unix, "/home/", "~");
    replace_windows_user_dir(&step_linux)
}

fn replace_user_dir_prefix(input: &str, prefix: &str, mask: &str) -> String {
    let lower = input.to_ascii_lowercase();
    let prefix_lower = prefix.to_ascii_lowercase();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;

    while let Some(rel) = lower[cursor..].find(&prefix_lower) {
        let pos = cursor + rel;
        out.push_str(&input[cursor..pos]);
        let user_start = pos + prefix.len();
        let rest = &input[user_start..];
        let user_len = rest
            .find(|c: char| {
                matches!(c, '/' | '\\' | '"' | '\'' | ')' | ']' | ':' | ';') || c.is_whitespace()
            })
            .unwrap_or(rest.len());
        let username = &rest[..user_len];
        if username.is_empty() || username.eq_ignore_ascii_case("Shared") {
            out.push_str(&input[pos..user_start + user_len]);
        } else {
            out.push_str(mask);
        }
        cursor = user_start + user_len;
    }
    out.push_str(&input[cursor..]);
    out
}

fn replace_windows_user_dir(input: &str) -> String {
    let chars: Vec<(usize, char)> = input.char_indices().collect();
    let mut out = String::with_capacity(input.len());
    let mut byte_cursor = 0usize;
    let mut i = 0usize;

    while i + 8 < chars.len() {
        let (b0, c0) = chars[i];
        let (_, c1) = chars[i + 1];
        let (_, c2) = chars[i + 2];
        if c0.is_ascii_alphabetic() && c1 == ':' && (c2 == '\\' || c2 == '/') {
            let tail = &input[b0 + 3..];
            let (matched_len, sep) = if tail.len() >= 6
                && tail[..6].eq_ignore_ascii_case("users\\")
            {
                (6usize, '\\')
            } else if tail.len() >= 6 && tail[..6].eq_ignore_ascii_case("users/") {
                (6usize, '/')
            } else {
                (0usize, '\\')
            };

            if matched_len > 0 {
                let user_start = b0 + 3 + matched_len;
                let rest = &input[user_start..];
                let user_len = rest
                    .find(|c: char| {
                        matches!(c, '/' | '\\' | '"' | '\'' | ')' | ']' | ';') || c.is_whitespace()
                    })
                    .unwrap_or(rest.len());
                let username = &rest[..user_len];
                if !username.is_empty()
                    && !username.eq_ignore_ascii_case("Public")
                    && !username.eq_ignore_ascii_case("Default")
                {
                    out.push_str(&input[byte_cursor..b0]);
                    out.push_str("%USERPROFILE%");
                    byte_cursor = user_start + user_len;
                    while i < chars.len() && chars[i].0 < byte_cursor {
                        i += 1;
                    }
                    let _ = sep;
                    continue;
                }
            }
        }
        i += 1;
    }

    out.push_str(&input[byte_cursor..]);
    out
}

fn redact_email_addresses(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut i = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'@' && i > cursor {
            // 向左寻找邮箱 local-part
            let mut left = i;
            while left > cursor && is_email_local_byte(bytes[left - 1]) {
                left -= 1;
            }
            // 若左侧紧邻 `[REDACTED]` 则属于已处理的 userinfo，跳过
            let preceded_by_redacted = input[..i].ends_with("[REDACTED]");
            // 向右寻找 domain.tld
            let mut right = i + 1;
            while right < bytes.len() && is_email_domain_byte(bytes[right]) {
                right += 1;
            }
            let domain = &input[i + 1..right];
            let local = &input[left..i];
            if !preceded_by_redacted
                && !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.eq_ignore_ascii_case("localhost")
            {
                out.push_str(&input[cursor..left]);
                out.push_str("[REDACTED_ACCOUNT]");
                cursor = right;
                i = right;
                continue;
            }
        }
        i += 1;
    }
    out.push_str(&input[cursor..]);
    out
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

/// 零外部依赖生成 UTC `YYYY-MM-DD HH:MM:SS` 时间戳。
pub fn utc_datetime_ymdhms() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_utc(secs)
}

fn format_unix_secs_utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3600;
    let minute = (sod % 3600) / 60;
    let second = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}")
}

/// 向默认应用数据目录 `logs/clipdrift.log` 追加一条自动脱敏、定长滚动的诊断日志。
pub fn log_event(component: &str, level: LogLevel, message: &str) {
    if let Ok(dir) = logs_dir() {
        let ts = utc_datetime_ymdhms();
        append_log_line(&dir, component, level, &ts, message);
    }
}

/// 向指定日志目录写入一条滚动脱敏日志（单文件 `2 MiB`，最多保留 `clipdrift.log` 与 `clipdrift.log.1`）。
pub fn append_log_line(
    dir: &Path,
    component: &str,
    level: LogLevel,
    timestamp: &str,
    message: &str,
) {
    append_log_line_with_limit(
        dir,
        component,
        level,
        timestamp,
        message,
        MAX_LOG_FILE_BYTES,
    );
}

fn append_log_line_with_limit(
    dir: &Path,
    component: &str,
    level: LogLevel,
    timestamp: &str,
    message: &str,
    max_bytes: u64,
) {
    let cleaned = redact_sensitive_text(message);
    if cleaned.is_empty() {
        return;
    }

    let _guard = LOG_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if fs::create_dir_all(dir).is_err() {
        return;
    }

    let safe_comp: String = component
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let comp_label = if safe_comp.is_empty() {
        "clipdrift"
    } else {
        safe_comp.as_str()
    };

    let active_path = dir.join(LOG_ACTIVE_FILENAME);
    let backup_path = dir.join(LOG_BACKUP_FILENAME);

    let formatted = format!("[{timestamp}] [{}] [{comp_label}] {cleaned}\n", level.as_str());
    let incoming_len = formatted.len() as u64;

    if let Ok(meta) = fs::metadata(&active_path)
        && meta.len().saturating_add(incoming_len) > max_bytes
    {
        let _ = fs::remove_file(&backup_path);
        let _ = fs::rename(&active_path, &backup_path);
    }

    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&active_path)
    {
        let _ = file.write_all(formatted.as_bytes());
    }
}

/// 安装进程崩溃钩子：程序意外闪退前自动将报错代码位置与脱敏摘要落盘到 `logs/clipdrift.log`。
pub fn install_panic_log_hook(component: &'static str) {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_owned());
        let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
            (*s).to_owned()
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "non-string panic payload".to_owned()
        };
        log_event(
            component,
            LogLevel::Fatal,
            &format!("进程异常闪退 (PANIC @ {location}): {payload}"),
        );
        prev(info);
    }));
}

/// 读取最近 `max_lines` 条脱敏日志（由新到旧排列，方便在「诊断与日志」面板直接阅读最新动态）。
pub fn read_recent_logs(dir: &Path, max_lines: usize) -> Vec<String> {
    if max_lines == 0 || !dir.is_dir() {
        return Vec::new();
    }
    let mut lines = Vec::new();
    for filename in [LOG_BACKUP_FILENAME, LOG_ACTIVE_FILENAME] {
        let path = dir.join(filename);
        if let Ok(raw) = fs::read_to_string(&path) {
            for line in raw.lines() {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    lines.push(redact_sensitive_text(trimmed));
                }
            }
        }
    }
    lines.reverse();
    lines.truncate(max_lines);
    lines
}

/// 计算 `logs/` 目录下受管滚动日志文件的当前总占用字节数。
pub fn compute_logs_size_bytes(dir: &Path) -> u64 {
    [LOG_ACTIVE_FILENAME, LOG_BACKUP_FILENAME]
        .iter()
        .filter_map(|name| fs::metadata(dir.join(name)).ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

/// 清空滚动日志文件，返回释放的字节数。
pub fn clear_log_files(dir: &Path) -> Result<u64, String> {
    if !dir.is_dir() {
        return Ok(0);
    }
    let _guard = LOG_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut freed = 0u64;
    for name in [LOG_ACTIVE_FILENAME, LOG_BACKUP_FILENAME] {
        let path = dir.join(name);
        if let Ok(meta) = fs::metadata(&path)
            && meta.is_file()
            && fs::remove_file(&path).is_ok()
        {
            freed = freed.saturating_add(meta.len());
        }
    }
    Ok(freed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_passwords_tokens_emails_and_personal_user_paths() {
        let raw = "Error opening /Users/lufe/Library/Application Support/ClipDrift/config.json and C:\\Users\\AliceSmith\\AppData\\Roaming\\ClipDrift for https://lufe:myPass123!@dav.jianguoyun.com/dav/lufe@foxmail.com/ClipDrift/ Authorization: Bearer tok_998877 \"passphrase\": \"ultra-secret\" token=xyz987\nsecond line";
        let out = redact_sensitive_text(raw);

        assert!(!out.contains("/Users/lufe"), "macOS 用户名未脱敏: {out}");
        assert!(!out.contains("AliceSmith"), "Windows 用户名未脱敏: {out}");
        assert!(!out.contains("myPass123!"), "URL 密码未脱敏: {out}");
        assert!(!out.contains("lufe@foxmail.com"), "URL 内嵌个人邮箱未脱敏: {out}");
        assert!(!out.contains("tok_998877"), "Bearer Token 未脱敏: {out}");
        assert!(!out.contains("ultra-secret"), "口令 JSON 未脱敏: {out}");
        assert!(!out.contains("xyz987"), "query token 未脱敏: {out}");
        assert!(!out.contains('\n'), "多行应压平为单行: {out}");

        assert!(out.contains("~/Library/Application Support/ClipDrift/config.json"));
        assert!(out.contains("%USERPROFILE%\\AppData\\Roaming\\ClipDrift"));
        assert!(out.contains("https://[REDACTED]@dav.jianguoyun.com/dav/[REDACTED_ACCOUNT]/ClipDrift/"));
        assert!(out.contains("Authorization: Bearer [REDACTED]"));
        assert!(out.contains("\"passphrase\":\"[REDACTED]\""));
        assert!(out.contains("token=[REDACTED]"));
    }

    #[test]
    fn enforces_two_file_rolling_cap_and_reads_newest_first() {
        let dir = std::env::temp_dir().join(format!(
            "clipdrift-log-test-{}",
            crate::id::generate_event_id()
        ));
        let _ = fs::remove_dir_all(&dir);

        // 用 160 字节小上限测试写满自动轮转覆写旧文件，总占用不超 2 * cap
        for idx in 1..=6 {
            append_log_line_with_limit(
                &dir,
                "clipdriftd",
                LogLevel::Info,
                &format!("2026-12-29 08:50:0{idx}"),
                &format!("状态变更记录 #{idx} —— 填充长度用于触发定长自动滚动覆写验证"),
                160,
            );
        }

        assert!(dir.join(LOG_ACTIVE_FILENAME).is_file());
        assert!(dir.join(LOG_BACKUP_FILENAME).is_file());
        let total = compute_logs_size_bytes(&dir);
        assert!(total <= 320, "总日志体积超出 2 份上限: {total}");

        let recent = read_recent_logs(&dir, 10);
        assert!(!recent.is_empty());
        assert!(recent[0].contains("#6"), "最新一条应排在首位: {:?}", recent);

        let freed = clear_log_files(&dir).expect("clear");
        assert_eq!(freed, total);
        assert_eq!(compute_logs_size_bytes(&dir), 0);

        let _ = fs::remove_dir_all(&dir);
    }
}
