pub mod config;
pub mod credentials;
pub mod engine;
pub mod hotkey;
pub mod id;
pub mod image_norm;
pub mod ipc;
pub mod logging;
pub mod model;
pub mod privacy;
pub mod secret;

use thiserror::Error;

pub use config::{
    AccentColor, AppConfig, CONFIG_SCHEMA_VERSION, DEFAULT_RELAY_HEARTBEAT_SECS,
    DEFAULT_RELAY_ROOM, DEFAULT_WEBDAV_POLL_INTERVAL_SECS, RelayConfig, ThemeMode, TransportMode,
    UpdateConfig, WebDavConfig, app_data_dir, logs_dir,
};
pub use credentials::{
    CREDENTIAL_SERVICE_PASSPHRASE, CREDENTIAL_SERVICE_RELAY, CREDENTIAL_SERVICE_WEBDAV,
    CredentialKind, CredentialStore,
};
pub use engine::{DriftEngine, LocalDecision, RemoteMetaDecision};
pub use hotkey::{HotkeyBinding, parse_hotkey_binding};
pub use id::{fill_random_bytes, generate_device_id, generate_event_id, now_unix_ms};
pub use image_norm::{
    MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS, PngInspection, compute_pixel_sha256,
    decode_png_to_rgba8, encode_rgba8_to_png, hex_encode, inspect_png, normalized_text_sha256_hex,
    sha256_hex,
};
pub use ipc::{
    ConnectionHealth, DaemonResponse, DaemonStatusSnapshot, MAX_IPC_LINE_BYTES,
    UNIX_IPC_SOCKET_FILENAME, UiToDaemonCommand, WINDOWS_IPC_PIPE_NAME, decode_ipc_line,
    encode_ipc_line,
};
pub use logging::{
    LOG_ACTIVE_FILENAME, LOG_BACKUP_FILENAME, LogLevel, MAX_LOG_FILE_BYTES, MAX_LOG_FILES,
    append_log_line, clear_log_files, compute_logs_size_bytes, install_panic_log_hook, log_event,
    read_recent_logs, redact_display_path_or_url, redact_sensitive_text, utc_datetime_ymdhms,
};
pub use model::{
    ClipboardPayload, ContentFingerprint, EnvelopeMeta, INLINE_CIPHERTEXT_MAX_BYTES, ImagePayload,
    InnerHeader, PROTOCOL_VERSION, PayloadKind, SyncDirection, SyncEventSummary, TextPayload,
};
pub use privacy::{
    ClipboardObservation, DEFAULT_MAX_IMAGE_BYTES, DEFAULT_MAX_TEXT_BYTES,
    MACOS_SENSITIVE_PASTEBOARD_TYPES, PrivacyPolicy, SkipReason, WINDOWS_SENSITIVE_FORMATS,
    detect_macos_sensitive_type,
};
pub use secret::SecretString;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("图片数据无效：{0}")]
    InvalidImage(String),
    #[error("同步协议信封无效：{0}")]
    InvalidProtocol(String),
    #[error("配置文件读写失败：{0}")]
    ConfigIo(String),
    #[error("配置文件解析失败：{0}")]
    ConfigParse(String),
    #[error("系统凭据库操作失败：{0}")]
    Credential(String),
}
