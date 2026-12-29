use serde::{Deserialize, Serialize};

use crate::CoreError;
use crate::image_norm::{
    compute_pixel_sha256, encode_rgba8_to_png, inspect_png, normalized_text_sha256_hex, sha256_hex,
};

/// 协议版本号常量（严格对齐 docs/PROTOCOL.md）。
pub const PROTOCOL_VERSION: &str = "clipdrift-v1";
/// 密文内联阈值（64 KiB）：小于等于该值的密文直接内联在 `EnvelopeMeta`，免去二次请求。
pub const INLINE_CIPHERTEXT_MAX_BYTES: usize = 65_536;

/// 剪贴板载荷类型（阶段一严格聚焦纯文本与 PNG 图片）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PayloadKind {
    Text,
    Image,
}

impl PayloadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
        }
    }

    pub fn default_mime(self) -> &'static str {
        match self {
            Self::Text => "text/plain; charset=utf-8",
            Self::Image => "image/png",
        }
    }
}

/// 纯文本载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextPayload {
    pub text: String,
    pub content_sha256: String,
    pub normalized_sha256: String,
}

impl TextPayload {
    pub fn new(text: String) -> Self {
        let content_sha256 = sha256_hex(text.as_bytes());
        let normalized_sha256 = normalized_text_sha256_hex(&text);
        Self {
            text,
            content_sha256,
            normalized_sha256,
        }
    }

    pub fn byte_len(&self) -> usize {
        self.text.len()
    }
}

/// 统一规范化为 PNG 的图片载荷。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImagePayload {
    pub png_bytes: Vec<u8>,
    pub content_sha256: String,
    pub pixel_sha256: String,
    pub width: u32,
    pub height: u32,
}

impl ImagePayload {
    /// 从标准 PNG 字节构造，自动验证并提取宽高与像素指纹。
    pub fn from_png_bytes(png_bytes: Vec<u8>) -> Result<Self, CoreError> {
        let info = inspect_png(&png_bytes)?;
        Ok(Self {
            png_bytes,
            content_sha256: info.content_sha256,
            pixel_sha256: info.pixel_sha256,
            width: info.width,
            height: info.height,
        })
    }

    /// 从 RGBA8 像素直接统一编码为标准 PNG 并生成像素指纹。
    pub fn from_rgba8(width: u32, height: u32, rgba: &[u8]) -> Result<Self, CoreError> {
        let pixel_sha256 = compute_pixel_sha256(width, height, rgba)?;
        let png_bytes = encode_rgba8_to_png(width, height, rgba)?;
        let content_sha256 = sha256_hex(&png_bytes);
        Ok(Self {
            png_bytes,
            content_sha256,
            pixel_sha256,
            width,
            height,
        })
    }

    pub fn byte_len(&self) -> usize {
        self.png_bytes.len()
    }
}

/// 剪贴板有效载荷（仅支持纯文本与统一 PNG 图片）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClipboardPayload {
    Text(TextPayload),
    Image(ImagePayload),
}

impl ClipboardPayload {
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text(TextPayload::new(text.into()))
    }

    pub fn from_png(png_bytes: Vec<u8>) -> Result<Self, CoreError> {
        Ok(Self::Image(ImagePayload::from_png_bytes(png_bytes)?))
    }

    pub fn from_rgba8(width: u32, height: u32, rgba: &[u8]) -> Result<Self, CoreError> {
        Ok(Self::Image(ImagePayload::from_rgba8(width, height, rgba)?))
    }

    pub fn kind(&self) -> PayloadKind {
        match self {
            Self::Text(_) => PayloadKind::Text,
            Self::Image(_) => PayloadKind::Image,
        }
    }

    pub fn byte_len(&self) -> usize {
        match self {
            Self::Text(t) => t.byte_len(),
            Self::Image(i) => i.byte_len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.byte_len() == 0
    }

    pub fn content_sha256(&self) -> &str {
        match self {
            Self::Text(t) => &t.content_sha256,
            Self::Image(i) => &i.content_sha256,
        }
    }

    /// 返回用于防回环的双重指纹（文本含换行归一化指纹，图片含像素级指纹）。
    pub fn fingerprint(&self) -> ContentFingerprint {
        match self {
            Self::Text(t) => ContentFingerprint {
                kind: PayloadKind::Text,
                content_sha256: t.content_sha256.clone(),
                secondary_sha256: t.normalized_sha256.clone(),
            },
            Self::Image(i) => ContentFingerprint {
                kind: PayloadKind::Image,
                content_sha256: i.content_sha256.clone(),
                secondary_sha256: i.pixel_sha256.clone(),
            },
        }
    }

    pub fn raw_bytes(&self) -> &[u8] {
        match self {
            Self::Text(t) => t.text.as_bytes(),
            Self::Image(i) => &i.png_bytes,
        }
    }
}

/// 轻量内容指纹（不包含任何剪贴板正文，仅用于防回环与去重）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContentFingerprint {
    pub kind: PayloadKind,
    pub content_sha256: String,
    pub secondary_sha256: String,
}

impl ContentFingerprint {
    pub fn matches(&self, other: &Self) -> bool {
        self.kind == other.kind
            && (self.content_sha256 == other.content_sha256
                || self.secondary_sha256 == other.secondary_sha256)
    }
}

/// 加密明文内部头部（随明文载荷一起加密，不暴露设备名等隐私）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InnerHeader {
    pub kind: PayloadKind,
    pub mime: String,
    pub content_sha256: String,
    pub pixel_sha256: Option<String>,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub source_device_name: String,
}

/// 统一密文信封元数据（WebDAV 与 Relay 共用，严格对齐 docs/PROTOCOL.md）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvelopeMeta {
    pub protocol: String,
    pub event_id: String,
    pub source_device_id: String,
    pub kind: PayloadKind,
    pub created_at_ms: u64,
    pub kdf_salt_b64: String,
    pub key_fingerprint: String,
    pub nonce_b64: String,
    pub ciphertext_sha256: String,
    pub ciphertext_bytes: usize,
    pub inline_ciphertext_b64: Option<String>,
    pub blob_name: Option<String>,
}

impl EnvelopeMeta {
    /// 构造 XChaCha20-Poly1305 关联认证数据（AAD），防止篡改任意明文路由头。
    pub fn aad_bytes(&self) -> Vec<u8> {
        format!(
            "{}|{}|{}|{}|{}",
            self.protocol,
            self.event_id,
            self.source_device_id,
            self.kind.as_str(),
            self.created_at_ms
        )
        .into_bytes()
    }

    pub fn is_inline(&self) -> bool {
        self.inline_ciphertext_b64.is_some()
    }

    /// 校验信封元数据基础合法性，防止非法路径穿越或协议不匹配。
    pub fn validate_basic(&self) -> Result<(), CoreError> {
        if self.protocol != PROTOCOL_VERSION {
            return Err(CoreError::InvalidProtocol(format!(
                "不支持的协议版本：{}",
                self.protocol
            )));
        }
        if self.event_id.is_empty()
            || !self
                .event_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(CoreError::InvalidProtocol("无效的 event_id".to_owned()));
        }
        if self.source_device_id.is_empty() {
            return Err(CoreError::InvalidProtocol(
                "缺少 source_device_id".to_owned(),
            ));
        }
        if self.inline_ciphertext_b64.is_none() && self.blob_name.is_none() {
            return Err(CoreError::InvalidProtocol(
                "密文信封既无内联密文也无 blob_name".to_owned(),
            ));
        }
        if let Some(blob) = &self.blob_name {
            let expected = format!("blobs/{}.enc", self.event_id);
            if blob != &expected {
                return Err(CoreError::InvalidProtocol(format!(
                    "非法的 blob_name 路径：{blob}"
                )));
            }
        }
        Ok(())
    }
}

/// 同步方向（用于脱敏状态日志）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SyncDirection {
    Upload,
    Download,
}

/// 脱敏同步事件摘要（绝不存储剪贴板正文内容）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEventSummary {
    pub event_id: String,
    pub direction: SyncDirection,
    pub kind: PayloadKind,
    pub byte_len: usize,
    pub source_device_name: String,
    pub timestamp_ms: u64,
}
