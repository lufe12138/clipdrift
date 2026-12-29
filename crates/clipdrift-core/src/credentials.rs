use crate::CoreError;
use crate::secret::SecretString;

/// 凭据库服务标识（严格对齐 docs/ARCHITECTURE.md）。
pub const CREDENTIAL_SERVICE_WEBDAV: &str = "ClipDrift:WebDAV";
pub const CREDENTIAL_SERVICE_RELAY: &str = "ClipDrift:Relay";
pub const CREDENTIAL_SERVICE_PASSPHRASE: &str = "ClipDrift:SyncPassphrase";

/// 三类受操作系统凭据库保护的敏感凭据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredentialKind {
    WebDavPassword,
    RelayToken,
    SyncPassphrase,
}

impl CredentialKind {
    pub fn service_name(self) -> &'static str {
        match self {
            Self::WebDavPassword => CREDENTIAL_SERVICE_WEBDAV,
            Self::RelayToken => CREDENTIAL_SERVICE_RELAY,
            Self::SyncPassphrase => CREDENTIAL_SERVICE_PASSPHRASE,
        }
    }

    pub fn account_name(self) -> &'static str {
        match self {
            Self::WebDavPassword => "webdav-password",
            Self::RelayToken => "relay-token",
            Self::SyncPassphrase => "sync-passphrase",
        }
    }
}

/// 跨平台系统凭据库抽象（Windows Credential Manager / macOS Keychain）。
pub trait CredentialStore: Send + Sync {
    fn get_secret(&self, kind: CredentialKind) -> Result<Option<SecretString>, CoreError>;
    fn set_secret(&self, kind: CredentialKind, secret: &SecretString) -> Result<(), CoreError>;
    fn delete_secret(&self, kind: CredentialKind) -> Result<(), CoreError>;
}
