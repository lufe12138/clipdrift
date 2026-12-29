//! macOS 用户级登录静默自启配置（`~/Library/LaunchAgents/io.clipdrift.daemon.plist`）。
//!
//! 仅注册常驻守护进程 `clipdriftd`，免管理员权限，开机后静默驻留顶部菜单栏，不弹出设置窗口。

#[cfg(target_os = "macos")]
use std::fs;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

use crate::PlatformError;

#[cfg(any(target_os = "macos", test))]
const LAUNCH_AGENT_LABEL: &str = "io.clipdrift.daemon";
#[cfg(target_os = "macos")]
const LAUNCH_AGENT_FILENAME: &str = "io.clipdrift.daemon.plist";

#[cfg(target_os = "macos")]
fn launch_agent_plist_path() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")?;
    Some(
        PathBuf::from(home)
            .join("Library")
            .join("LaunchAgents")
            .join(LAUNCH_AGENT_FILENAME),
    )
}

#[cfg(any(target_os = "macos", test))]
fn xml_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn render_launch_agent_plist(daemon_exe: &Path) -> String {
    let exe_escaped = xml_escape(&daemon_exe.to_string_lossy());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{LAUNCH_AGENT_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{exe_escaped}</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>ProcessType</key>
    <string>Interactive</string>
</dict>
</plist>
"#
    )
}

pub fn is_autostart_enabled() -> bool {
    #[cfg(target_os = "macos")]
    {
        launch_agent_plist_path().is_some_and(|p| p.is_file())
    }
    #[cfg(not(target_os = "macos"))]
    {
        false
    }
}

pub fn set_autostart_enabled(enabled: bool, daemon_exe: &Path) -> Result<(), PlatformError> {
    #[cfg(target_os = "macos")]
    {
        let plist_path = launch_agent_plist_path()
            .ok_or_else(|| PlatformError::System("无法定位 macOS 用户目录 (HOME)".to_owned()))?;

        if enabled {
            if let Some(parent) = plist_path.parent() {
                fs::create_dir_all(parent).map_err(|e| {
                    PlatformError::System(format!("创建 LaunchAgents 目录失败：{e}"))
                })?;
            }
            let content = render_launch_agent_plist(daemon_exe);
            let tmp_path = plist_path.with_extension("plist.tmp");
            fs::write(&tmp_path, content.as_bytes()).map_err(|e| {
                PlatformError::System(format!("写入 LaunchAgent 配置失败：{e}"))
            })?;
            fs::rename(&tmp_path, &plist_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                PlatformError::System(format!("原子保存 LaunchAgent 配置失败：{e}"))
            })?;
        } else if plist_path.exists() {
            fs::remove_file(&plist_path).map_err(|e| {
                PlatformError::System(format!("移除 LaunchAgent 自启配置失败：{e}"))
            })?;
        }
        Ok(())
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (enabled, daemon_exe);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_launch_agent_plist_with_escaped_path() {
        let plist = render_launch_agent_plist(Path::new("/Applications/ClipDrift & Co/clipdriftd"));
        assert!(plist.contains("<string>io.clipdrift.daemon</string>"));
        assert!(plist.contains("/Applications/ClipDrift &amp; Co/clipdriftd"));
        assert!(plist.contains("<true/>"));
    }
}
