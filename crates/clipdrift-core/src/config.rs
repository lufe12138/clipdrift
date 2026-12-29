use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::id::generate_device_id;
use crate::privacy::PrivacyPolicy;

pub const CONFIG_SCHEMA_VERSION: u32 = 3;
pub const DEFAULT_WEBDAV_POLL_INTERVAL_SECS: u64 = 5;
pub const DEFAULT_RELAY_ROOM: &str = "main";
pub const DEFAULT_RELAY_HEARTBEAT_SECS: u64 = 30;

/// 同步通道模式（单活清晰，二选一）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    #[default]
    WebDav,
    Relay,
}

/// 界面与托盘浮窗外观主题模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    System,
    Light,
    Dark,
}

/// 品牌强调色（默认 Teal 对应方案 A「流光叠卡」主色调）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccentColor {
    #[default]
    Teal,
    Blue,
    Indigo,
    Amber,
    Slate,
}

/// WebDAV 通道非敏感配置（密码严禁写入配置文件，必须存于系统凭据库）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebDavConfig {
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
}

fn default_poll_interval_secs() -> u64 {
    DEFAULT_WEBDAV_POLL_INTERVAL_SECS
}

impl Default for WebDavConfig {
    fn default() -> Self {
        Self {
            endpoint_url: String::new(),
            username: String::new(),
            poll_interval_secs: DEFAULT_WEBDAV_POLL_INTERVAL_SECS,
        }
    }
}

/// 自建中继通道非敏感配置（Token 严禁写入配置文件，必须存于系统凭据库）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayConfig {
    #[serde(default)]
    pub endpoint_url: String,
    #[serde(default = "default_relay_room")]
    pub room_id: String,
    #[serde(default = "default_relay_heartbeat_secs")]
    pub heartbeat_secs: u64,
}

fn default_relay_room() -> String {
    DEFAULT_RELAY_ROOM.to_owned()
}

fn default_relay_heartbeat_secs() -> u64 {
    DEFAULT_RELAY_HEARTBEAT_SECS
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            endpoint_url: String::new(),
            room_id: default_relay_room(),
            heartbeat_secs: DEFAULT_RELAY_HEARTBEAT_SECS,
        }
    }
}

/// 按需远程更新配置（严格仅由 `clipdrift-ui` 使用；常驻守护 `clipdriftd` 绝不联网检查更新）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateConfig {
    /// 打开设置中心时最多每 24 小时静默检查一次更新（默认开启）。
    #[serde(default = "default_auto_check_updates")]
    pub auto_check: bool,
    /// 可选自定义更新清单 HTTPS 镜像地址（留空使用官方 GitHub Releases `latest.json`）。
    #[serde(default)]
    pub custom_manifest_url: String,
    /// 最近一次自动/手动检查更新的 Unix 秒级时间戳（用于 24 小时节流）。
    #[serde(default)]
    pub last_check_unix_secs: u64,
}

fn default_auto_check_updates() -> bool {
    true
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            auto_check: true,
            custom_manifest_url: String::new(),
            last_check_unix_secs: 0,
        }
    }
}

/// ClipDrift 持久化配置（仅含非敏感配置；所有新增字段强制带 `#[serde(default)]` 向后兼容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_schema_version")]
    pub version: u32,
    #[serde(default = "generate_device_id")]
    pub device_id: String,
    #[serde(default = "default_device_name")]
    pub device_name: String,
    #[serde(default)]
    pub mode: TransportMode,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub accent: AccentColor,
    /// 可选的系统托管“暂停/恢复同步”全局快捷键（例如 `CmdOrCtrl+Shift+P`，空字符串表示不启用）。
    #[serde(default)]
    pub pause_hotkey: String,
    #[serde(default)]
    pub webdav: WebDavConfig,
    #[serde(default)]
    pub relay: RelayConfig,
    #[serde(default)]
    pub privacy: PrivacyPolicy,
    /// 本机最近一次使用的 Argon2id 盐值（非敏感公开元数据，仅用于首次启动快速生成一致信封）。
    #[serde(default)]
    pub kdf_salt_b64: Option<String>,
    /// 按需远程更新偏好设置（阶段三新增，兼容老配置文件自动补默认值）。
    #[serde(default)]
    pub updates: UpdateConfig,
}

fn default_schema_version() -> u32 {
    CONFIG_SCHEMA_VERSION
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            if cfg!(target_os = "macos") {
                "Mac".to_owned()
            } else if cfg!(windows) {
                "Windows".to_owned()
            } else {
                "ClipDrift-Device".to_owned()
            }
        })
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_SCHEMA_VERSION,
            device_id: generate_device_id(),
            device_name: default_device_name(),
            mode: TransportMode::WebDav,
            paused: false,
            theme: ThemeMode::System,
            accent: AccentColor::Teal,
            pause_hotkey: String::new(),
            webdav: WebDavConfig::default(),
            relay: RelayConfig::default(),
            privacy: PrivacyPolicy::default(),
            kdf_salt_b64: None,
            updates: UpdateConfig::default(),
        }
    }
}

impl AppConfig {
    /// 返回当前平台默认配置文件路径。
    pub fn default_path() -> Result<PathBuf, CoreError> {
        Ok(app_data_dir()?.join("config.json"))
    }

    /// 判断当前通道端点是否已填写配置。
    pub fn is_channel_configured(&self) -> bool {
        match self.mode {
            TransportMode::WebDav => !self.webdav.endpoint_url.trim().is_empty(),
            TransportMode::Relay => !self.relay.endpoint_url.trim().is_empty(),
        }
    }

    /// 从磁盘读取配置；若文件不存在则返回默认配置。
    pub fn load_or_default(path: &Path) -> Result<Self, CoreError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| CoreError::ConfigIo(format!("读取配置 {} 失败：{e}", path.display())))?;
        serde_json::from_str(&raw)
            .map_err(|e| CoreError::ConfigParse(format!("解析配置 {} 失败：{e}", path.display())))
    }

    /// 原子保存配置（先写同目录临时文件并刷盘，再重命名覆盖，防止断电损坏）。
    pub fn save_atomic(&self, path: &Path) -> Result<(), CoreError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                CoreError::ConfigIo(format!("创建配置目录 {} 失败：{e}", parent.display()))
            })?;
        }

        let content = serde_json::to_string_pretty(self)
            .map_err(|e| CoreError::ConfigParse(format!("序列化配置失败：{e}")))?;

        let tmp_name = format!(
            ".{}.tmp.{}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("config.json"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);

        {
            let mut file = fs::File::create(&tmp_path).map_err(|e| {
                CoreError::ConfigIo(format!("创建临时配置文件 {} 失败：{e}", tmp_path.display()))
            })?;
            file.write_all(content.as_bytes()).map_err(|e| {
                CoreError::ConfigIo(format!("写入临时配置文件失败：{e}"))
            })?;
            file.write_all(b"\n").map_err(|e| {
                CoreError::ConfigIo(format!("写入配置文件换行失败：{e}"))
            })?;
            file.sync_all()
                .map_err(|e| CoreError::ConfigIo(format!("刷新配置文件到磁盘失败：{e}")))?;
        }

        if let Err(first_err) = fs::rename(&tmp_path, path) {
            if path.exists() {
                let _ = fs::remove_file(path);
                fs::rename(&tmp_path, path).map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    CoreError::ConfigIo(format!("原子替换配置 {} 失败：{e}", path.display()))
                })?;
            } else {
                let _ = fs::remove_file(&tmp_path);
                return Err(CoreError::ConfigIo(format!(
                    "原子替换配置 {} 失败：{first_err}",
                    path.display()
                )));
            }
        }

        Ok(())
    }
}

/// 返回当前平台的本地应用数据根目录（Windows `%APPDATA%\ClipDrift`、macOS `~/Library/Application Support/ClipDrift`）。
pub fn app_data_dir() -> Result<PathBuf, CoreError> {
    #[cfg(windows)]
    {
        if let Ok(appdata) = std::env::var("APPDATA")
            && !appdata.trim().is_empty()
        {
            return Ok(PathBuf::from(appdata).join("ClipDrift"));
        }
        Err(CoreError::ConfigIo(
            "无法定位 %APPDATA% 配置目录".to_owned(),
        ))
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Ok(PathBuf::from(home)
                .join("Library")
                .join("Application Support")
                .join("ClipDrift"));
        }
        Err(CoreError::ConfigIo(
            "无法定位 $HOME 配置目录".to_owned(),
        ))
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(PathBuf::from(xdg).join("clipdrift"));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Ok(PathBuf::from(home).join(".config").join("clipdrift"));
        }
        Err(CoreError::ConfigIo(
            "无法定位配置目录（缺少 XDG_CONFIG_HOME / HOME）".to_owned(),
        ))
    }
}

/// 返回定长滚动诊断日志目录（`<app_data_dir>/logs`）。
pub fn logs_dir() -> Result<PathBuf, CoreError> {
    Ok(app_data_dir()?.join("logs"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deserializes_v1_legacy_config_with_v2_theme_and_hotkey_defaults() {
        let legacy = r#"{"version":1,"device_id":"dev-legacy","mode":"relay"}"#;
        let cfg: AppConfig = serde_json::from_str(legacy).expect("parse legacy config");
        assert_eq!(cfg.device_id, "dev-legacy");
        assert_eq!(cfg.mode, TransportMode::Relay);
        assert_eq!(cfg.theme, ThemeMode::System);
        assert_eq!(cfg.accent, AccentColor::Teal);
        assert_eq!(cfg.pause_hotkey, "");
        assert_eq!(cfg.webdav.poll_interval_secs, DEFAULT_WEBDAV_POLL_INTERVAL_SECS);
        assert_eq!(cfg.relay.room_id, DEFAULT_RELAY_ROOM);
        assert!(!cfg.paused);
        assert!(cfg.updates.auto_check);
        assert_eq!(cfg.updates.custom_manifest_url, "");
        assert_eq!(cfg.updates.last_check_unix_secs, 0);
    }

    #[test]
    fn deserializes_v2_legacy_config_with_v3_update_defaults() {
        let v2 = r#"{
            "version": 2,
            "device_id": "dev-v2",
            "device_name": "Old-PC",
            "mode": "webdav",
            "theme": "dark",
            "accent": "blue",
            "pause_hotkey": "CmdOrCtrl+Shift+P"
        }"#;
        let cfg: AppConfig = serde_json::from_str(v2).expect("parse v2 config");
        assert_eq!(cfg.device_id, "dev-v2");
        assert_eq!(cfg.device_name, "Old-PC");
        assert_eq!(cfg.theme, ThemeMode::Dark);
        assert_eq!(cfg.accent, AccentColor::Blue);
        assert!(cfg.updates.auto_check);
        assert_eq!(cfg.updates.custom_manifest_url, "");
        assert_eq!(cfg.updates.last_check_unix_secs, 0);
    }

    #[test]
    fn atomic_save_and_reload_roundtrip() {
        let dir = std::env::temp_dir().join(format!(
            "clipdrift-cfg-test-{}",
            crate::id::generate_event_id()
        ));
        let path = dir.join("config.json");

        let mut cfg = AppConfig {
            device_name: "Test-MacBook".to_owned(),
            mode: TransportMode::Relay,
            theme: ThemeMode::Dark,
            accent: AccentColor::Blue,
            pause_hotkey: "CmdOrCtrl+Shift+P".to_owned(),
            ..Default::default()
        };
        cfg.relay.endpoint_url = "https://relay.example.com".to_owned();
        cfg.save_atomic(&path).expect("save atomic");

        let reloaded = AppConfig::load_or_default(&path).expect("reload");
        assert_eq!(reloaded, cfg);

        let _ = fs::remove_dir_all(&dir);
    }
}
