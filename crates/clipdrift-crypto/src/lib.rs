use std::fmt;
use std::sync::Mutex;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use clipdrift_core::{
    ClipboardPayload, EnvelopeMeta, INLINE_CIPHERTEXT_MAX_BYTES, InnerHeader, PROTOCOL_VERSION,
    PayloadKind, SecretString, fill_random_bytes, generate_event_id, now_unix_ms, sha256_hex,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Argon2id 固定协议参数（严格对齐 docs/PROTOCOL.md）。
pub const ARGON2_M_COST_KIB: u32 = 65_536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 1;
pub const MASTER_KEY_LEN: usize = 32;
pub const KDF_SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;

const FRAME_MAGIC: &[u8; 4] = b"CDPL";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("密钥派生参数或过程失败：{0}")]
    KdfFailed(String),
    #[error("同步口令为空，请先设置端到端加密口令")]
    EmptyPassphrase,
    #[error("端到端加密口令不一致（本机指纹 {expected}，远端指纹 {actual}）")]
    PassphraseMismatch { expected: String, actual: String },
    #[error("信封元数据或编码格式无效：{0}")]
    InvalidEnvelope(String),
    #[error("密文完整性校验失败（哈希不匹配）")]
    CiphertextIntegrityFailed,
    #[error("密文解密或 AAD 鉴权失败，可能口令不匹配或数据被篡改")]
    AuthenticationFailed,
    #[error("明文内部载荷损坏：{0}")]
    InvalidPlaintextFrame(String),
}

/// 256-bit 派生主密钥，释放时自动内存清零，`Debug` 脱敏。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey {
    bytes: [u8; MASTER_KEY_LEN],
    #[zeroize(skip)]
    fingerprint: String,
}

impl MasterKey {
    /// 按协议基准参数（Argon2id v0x13, 64 MiB, t=3, p=1）从口令与 16 字节盐派生主密钥。
    pub fn derive(passphrase: &SecretString, salt: &[u8; KDF_SALT_LEN]) -> Result<Self, CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        let params = Params::new(
            ARGON2_M_COST_KIB,
            ARGON2_T_COST,
            ARGON2_P_COST,
            Some(MASTER_KEY_LEN),
        )
        .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
        let mut bytes = [0u8; MASTER_KEY_LEN];
        {
            let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            argon2
                .hash_password_into(passphrase.expose().as_bytes(), salt, &mut bytes)
                .map_err(|e| CryptoError::KdfFailed(e.to_string()))?;
        }
        // Argon2id 派生过程瞬时分配 64 MiB 工作内存，结束瞬间主动归还空闲堆页给操作系统，避免常驻内存虚高
        release_kdf_scratch_memory();

        let fingerprint = compute_key_fingerprint(&bytes);
        Ok(Self { bytes, fingerprint })
    }

    /// 返回 8 位十六进制核对短指纹（例如 `A7F3-9C12`），可安全展示于界面与路由头。
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    fn as_bytes(&self) -> &[u8; MASTER_KEY_LEN] {
        &self.bytes
    }
}

#[cfg(target_os = "macos")]
fn release_kdf_scratch_memory() {
    use std::ffi::c_void;

    unsafe extern "C" {
        fn malloc_zone_pressure_relief(zone: *mut c_void, goal: usize) -> usize;
    }
    // SAFETY: macOS <malloc/malloc.h> 规定 zone=NULL, goal=0 表示尽力释放全部区域的可回收空闲页。
    unsafe {
        let _ = malloc_zone_pressure_relief(std::ptr::null_mut(), 0);
    }
}

#[cfg(not(target_os = "macos"))]
fn release_kdf_scratch_memory() {}

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MasterKey")
            .field("bytes", &"[REDACTED]")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// 生成新的 16 字节 CSPRNG KDF 盐值。
pub fn generate_kdf_salt() -> [u8; KDF_SALT_LEN] {
    let mut salt = [0u8; KDF_SALT_LEN];
    fill_random_bytes(&mut salt);
    salt
}

/// 编码 16 字节 KDF 盐为 Base64。
pub fn encode_kdf_salt(salt: &[u8; KDF_SALT_LEN]) -> String {
    BASE64.encode(salt)
}

/// 解析 Base64 编码的 16 字节 KDF 盐。
pub fn decode_kdf_salt(salt_b64: &str) -> Result<[u8; KDF_SALT_LEN], CryptoError> {
    let raw = BASE64
        .decode(salt_b64.trim())
        .map_err(|e| CryptoError::InvalidEnvelope(format!("kdf_salt_b64 解码失败：{e}")))?;
    if raw.len() != KDF_SALT_LEN {
        return Err(CryptoError::InvalidEnvelope(format!(
            "kdf_salt 长度应为 {KDF_SALT_LEN} 字节，实际 {} 字节",
            raw.len()
        )));
    }
    let mut salt = [0u8; KDF_SALT_LEN];
    salt.copy_from_slice(&raw);
    Ok(salt)
}

/// 按规范计算 8 位核对短指纹：`HEX(SHA256("clipdrift-v1-fp" || master_key)[0..4])`，格式为 `XXXX-XXXX`。
pub fn compute_key_fingerprint(master_key: &[u8; MASTER_KEY_LEN]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"clipdrift-v1-fp");
    hasher.update(master_key);
    let digest = hasher.finalize();
    format!(
        "{:02X}{:02X}-{:02X}{:02X}",
        digest[0], digest[1], digest[2], digest[3]
    )
}

/// 进程内派生密钥缓存：避免每条剪贴板重复执行 64 MiB Argon2id。
#[derive(Default)]
pub struct KeyCache {
    cached: Mutex<Option<CachedKeyEntry>>,
}

struct CachedKeyEntry {
    passphrase_digest: [u8; 32],
    salt: [u8; KDF_SALT_LEN],
    key: MasterKey,
}

impl KeyCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// 获取或按需派生 `(passphrase, salt)` 对应的 `MasterKey`。
    pub fn get_or_derive(
        &self,
        passphrase: &SecretString,
        salt: &[u8; KDF_SALT_LEN],
    ) -> Result<MasterKey, CryptoError> {
        if passphrase.is_empty() {
            return Err(CryptoError::EmptyPassphrase);
        }
        let digest: [u8; 32] = Sha256::digest(passphrase.expose().as_bytes()).into();

        if let Some(entry) = self
            .cached
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            && entry.passphrase_digest == digest
            && &entry.salt == salt
        {
            return Ok(entry.key.clone());
        }

        let key = MasterKey::derive(passphrase, salt)?;
        let mut guard = self.cached.lock().unwrap_or_else(|p| p.into_inner());
        *guard = Some(CachedKeyEntry {
            passphrase_digest: digest,
            salt: *salt,
            key: key.clone(),
        });
        Ok(key)
    }

    /// 清除缓存密钥（切换口令或退出时调用）。
    pub fn clear(&self) {
        let mut guard = self.cached.lock().unwrap_or_else(|p| p.into_inner());
        *guard = None;
    }
}

/// 加密打包产物：包含始终极轻的 `EnvelopeMeta`，以及大载荷时的独立密文 blob。
#[derive(Debug, Clone)]
pub struct EncryptedPackage {
    pub meta: EnvelopeMeta,
    pub blob_ciphertext: Option<Vec<u8>>,
}

/// 解密并验签后的完整剪贴板事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecryptedEvent {
    pub event_id: String,
    pub source_device_id: String,
    pub source_device_name: String,
    pub created_at_ms: u64,
    pub payload: ClipboardPayload,
}

/// 将本机剪贴板载荷加密封装为 `clipdrift-v1` 信封（小载荷自动内联，大载荷输出 blob）。
pub fn encrypt_payload(
    master_key: &MasterKey,
    kdf_salt: &[u8; KDF_SALT_LEN],
    source_device_id: &str,
    source_device_name: &str,
    payload: &ClipboardPayload,
) -> Result<EncryptedPackage, CryptoError> {
    let event_id = generate_event_id();
    let created_at_ms = now_unix_ms();
    encrypt_payload_with_ids(
        master_key,
        kdf_salt,
        event_id,
        created_at_ms,
        source_device_id,
        source_device_name,
        payload,
    )
}

fn encrypt_payload_with_ids(
    master_key: &MasterKey,
    kdf_salt: &[u8; KDF_SALT_LEN],
    event_id: String,
    created_at_ms: u64,
    source_device_id: &str,
    source_device_name: &str,
    payload: &ClipboardPayload,
) -> Result<EncryptedPackage, CryptoError> {
    let mut plaintext = encode_plaintext_frame(source_device_name, payload)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random_bytes(&mut nonce_bytes);

    let mut meta = EnvelopeMeta {
        protocol: PROTOCOL_VERSION.to_owned(),
        event_id: event_id.clone(),
        source_device_id: source_device_id.to_owned(),
        kind: payload.kind(),
        created_at_ms,
        kdf_salt_b64: encode_kdf_salt(kdf_salt),
        key_fingerprint: master_key.fingerprint().to_owned(),
        nonce_b64: BASE64.encode(nonce_bytes),
        ciphertext_sha256: String::new(),
        ciphertext_bytes: 0,
        inline_ciphertext_b64: None,
        blob_name: None,
    };

    let aad = meta.aad_bytes();
    let cipher = XChaCha20Poly1305::new(master_key.as_bytes().into());
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    // 加密完毕立即清零明文帧缓冲，避免图片/文本明文滞留堆内存
    plaintext.zeroize();
    drop(plaintext);

    meta.ciphertext_bytes = ciphertext.len();
    meta.ciphertext_sha256 = sha256_hex(&ciphertext);

    let blob_ciphertext = if ciphertext.len() <= INLINE_CIPHERTEXT_MAX_BYTES {
        meta.inline_ciphertext_b64 = Some(BASE64.encode(&ciphertext));
        meta.blob_name = None;
        None
    } else {
        meta.inline_ciphertext_b64 = None;
        meta.blob_name = Some(format!("blobs/{event_id}.enc"));
        Some(ciphertext)
    };

    Ok(EncryptedPackage {
        meta,
        blob_ciphertext,
    })
}

/// 解密并完整校验 `EnvelopeMeta`（内联密文或外部 blob 密文）。
pub fn decrypt_envelope(
    master_key: &MasterKey,
    meta: &EnvelopeMeta,
    blob_ciphertext: Option<&[u8]>,
) -> Result<DecryptedEvent, CryptoError> {
    meta.validate_basic()
        .map_err(|e| CryptoError::InvalidEnvelope(e.to_string()))?;

    if meta.key_fingerprint != master_key.fingerprint() {
        return Err(CryptoError::PassphraseMismatch {
            expected: master_key.fingerprint().to_owned(),
            actual: meta.key_fingerprint.clone(),
        });
    }

    let inline_decoded: Vec<u8>;
    let ciphertext: &[u8] = if let Some(b64) = &meta.inline_ciphertext_b64 {
        inline_decoded = BASE64.decode(b64.trim()).map_err(|e| {
            CryptoError::InvalidEnvelope(format!("inline_ciphertext_b64 解码失败：{e}"))
        })?;
        &inline_decoded
    } else if let Some(blob) = blob_ciphertext {
        blob
    } else {
        return Err(CryptoError::InvalidEnvelope(
            "缺少外部密文 blob 数据".to_owned(),
        ));
    };

    if ciphertext.len() != meta.ciphertext_bytes
        || sha256_hex(ciphertext) != meta.ciphertext_sha256
    {
        return Err(CryptoError::CiphertextIntegrityFailed);
    }

    let nonce_raw = BASE64
        .decode(meta.nonce_b64.trim())
        .map_err(|e| CryptoError::InvalidEnvelope(format!("nonce_b64 解码失败：{e}")))?;
    if nonce_raw.len() != NONCE_LEN {
        return Err(CryptoError::InvalidEnvelope(format!(
            "nonce 长度应为 {NONCE_LEN} 字节，实际 {} 字节",
            nonce_raw.len()
        )));
    }
    let mut nonce_arr = [0u8; NONCE_LEN];
    nonce_arr.copy_from_slice(&nonce_raw);

    let aad = meta.aad_bytes();
    let cipher = XChaCha20Poly1305::new(master_key.as_bytes().into());
    let nonce = XNonce::from(nonce_arr);
    let mut plaintext = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let decoded = decode_plaintext_frame(&plaintext, meta.kind);
    plaintext.zeroize();
    let (source_device_name, payload) = decoded?;

    Ok(DecryptedEvent {
        event_id: meta.event_id.clone(),
        source_device_id: meta.source_device_id.clone(),
        source_device_name,
        created_at_ms: meta.created_at_ms,
        payload,
    })
}

fn encode_plaintext_frame(
    source_device_name: &str,
    payload: &ClipboardPayload,
) -> Result<Vec<u8>, CryptoError> {
    let header = match payload {
        ClipboardPayload::Text(t) => InnerHeader {
            kind: PayloadKind::Text,
            mime: PayloadKind::Text.default_mime().to_owned(),
            content_sha256: t.content_sha256.clone(),
            pixel_sha256: None,
            width: None,
            height: None,
            source_device_name: source_device_name.to_owned(),
        },
        ClipboardPayload::Image(img) => InnerHeader {
            kind: PayloadKind::Image,
            mime: PayloadKind::Image.default_mime().to_owned(),
            content_sha256: img.content_sha256.clone(),
            pixel_sha256: Some(img.pixel_sha256.clone()),
            width: Some(img.width),
            height: Some(img.height),
            source_device_name: source_device_name.to_owned(),
        },
    };

    let header_bytes = serde_json::to_vec(&header)
        .map_err(|e| CryptoError::InvalidPlaintextFrame(format!("序列化内层头失败：{e}")))?;
    let header_len = u32::try_from(header_bytes.len())
        .map_err(|_| CryptoError::InvalidPlaintextFrame("内层头超长".to_owned()))?;

    let raw = payload.raw_bytes();
    let mut buf = Vec::with_capacity(4 + 4 + header_bytes.len() + raw.len());
    buf.extend_from_slice(FRAME_MAGIC);
    buf.extend_from_slice(&header_len.to_le_bytes());
    buf.extend_from_slice(&header_bytes);
    buf.extend_from_slice(raw);
    Ok(buf)
}

fn decode_plaintext_frame(
    frame: &[u8],
    expected_kind: PayloadKind,
) -> Result<(String, ClipboardPayload), CryptoError> {
    if frame.len() < 8 {
        return Err(CryptoError::InvalidPlaintextFrame("明文帧过短".to_owned()));
    }
    if &frame[..4] != FRAME_MAGIC {
        return Err(CryptoError::InvalidPlaintextFrame(
            "明文帧魔数不是 CDPL".to_owned(),
        ));
    }
    let header_len = u32::from_le_bytes([frame[4], frame[5], frame[6], frame[7]]) as usize;
    let body_offset = 8usize
        .checked_add(header_len)
        .ok_or_else(|| CryptoError::InvalidPlaintextFrame("内层头长度溢出".to_owned()))?;
    if body_offset > frame.len() {
        return Err(CryptoError::InvalidPlaintextFrame(
            "内层头长度超过明文帧边界".to_owned(),
        ));
    }

    let header: InnerHeader = serde_json::from_slice(&frame[8..body_offset])
        .map_err(|e| CryptoError::InvalidPlaintextFrame(format!("内层头 JSON 解析失败：{e}")))?;

    if header.kind != expected_kind {
        return Err(CryptoError::InvalidPlaintextFrame(format!(
            "内层载荷类型（{:?}）与外层路由类型（{:?}）不一致",
            header.kind, expected_kind
        )));
    }

    let payload_bytes = &frame[body_offset..];
    if sha256_hex(payload_bytes) != header.content_sha256 {
        return Err(CryptoError::InvalidPlaintextFrame(
            "明文载荷 SHA-256 校验失败".to_owned(),
        ));
    }

    let payload = match header.kind {
        PayloadKind::Text => {
            let text = String::from_utf8(payload_bytes.to_vec())
                .map_err(|e| CryptoError::InvalidPlaintextFrame(format!("文本非合法 UTF-8：{e}")))?;
            ClipboardPayload::text(text)
        }
        PayloadKind::Image => {
            let img = ClipboardPayload::from_png(payload_bytes.to_vec())
                .map_err(|e| CryptoError::InvalidPlaintextFrame(format!("PNG 解析失败：{e}")))?;
            if let ClipboardPayload::Image(ref parsed) = img {
                if let Some(expected_px) = &header.pixel_sha256
                    && &parsed.pixel_sha256 != expected_px
                {
                    return Err(CryptoError::InvalidPlaintextFrame(
                        "图片像素指纹与内层头声明不一致".to_owned(),
                    ));
                }
                if let Some(w) = header.width
                    && parsed.width != w
                {
                    return Err(CryptoError::InvalidPlaintextFrame(
                        "图片宽度与内层头声明不一致".to_owned(),
                    ));
                }
                if let Some(h) = header.height
                    && parsed.height != h
                {
                    return Err(CryptoError::InvalidPlaintextFrame(
                        "图片高度与内层头声明不一致".to_owned(),
                    ));
                }
            }
            img
        }
    };

    Ok((header.source_device_name, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_inline_encrypt_decrypt_roundtrip_and_aad_tamper_rejected() {
        let salt = [7u8; KDF_SALT_LEN];
        let pass = SecretString::new("my-strong-sync-passphrase");
        let cache = KeyCache::new();
        let key = cache.get_or_derive(&pass, &salt).expect("derive key");
        // 第二次应直接命中缓存且结果完全一致
        let key2 = cache.get_or_derive(&pass, &salt).expect("cached key");
        assert_eq!(key.fingerprint(), key2.fingerprint());
        assert_eq!(key.fingerprint().len(), 9); // XXXX-XXXX
        assert!(format!("{key:?}").contains("[REDACTED]"));

        let payload = ClipboardPayload::text("Hello ClipDrift 你好跨端剪贴板");
        let pkg = encrypt_payload(&key, &salt, "dev-mac", "Lufe-MacBook", &payload)
            .expect("encrypt text");
        assert!(pkg.meta.is_inline());
        assert!(pkg.blob_ciphertext.is_none());

        let decrypted = decrypt_envelope(&key, &pkg.meta, None).expect("decrypt text");
        assert_eq!(decrypted.source_device_id, "dev-mac");
        assert_eq!(decrypted.source_device_name, "Lufe-MacBook");
        assert_eq!(decrypted.payload, payload);

        // 篡改 AAD 覆盖的 created_at_ms 必须被 Poly1305 拒收
        let mut tampered_meta = pkg.meta.clone();
        tampered_meta.created_at_ms += 1;
        assert!(matches!(
            decrypt_envelope(&key, &tampered_meta, None),
            Err(CryptoError::AuthenticationFailed)
        ));

        // 篡改密文字节必须被完整性校验或 AEAD 拒收
        let mut tampered_ct = pkg.meta.clone();
        let mut ct_bytes = BASE64
            .decode(tampered_ct.inline_ciphertext_b64.as_ref().unwrap())
            .unwrap();
        ct_bytes[0] ^= 0xff;
        tampered_ct.inline_ciphertext_b64 = Some(BASE64.encode(&ct_bytes));
        assert!(matches!(
            decrypt_envelope(&key, &tampered_ct, None),
            Err(CryptoError::CiphertextIntegrityFailed)
        ));

        // 错误口令必须直接识别为 PassphraseMismatch
        let wrong_key =
            MasterKey::derive(&SecretString::new("wrong-passphrase"), &salt).expect("wrong key");
        assert!(matches!(
            decrypt_envelope(&wrong_key, &pkg.meta, None),
            Err(CryptoError::PassphraseMismatch { .. })
        ));
    }

    #[test]
    fn large_image_uses_external_blob_and_roundtrips() {
        let salt = generate_kdf_salt();
        let key = MasterKey::derive(&SecretString::new("img-pass-123"), &salt).expect("derive");

        // 构造一张压缩后 > 64 KiB 的伪随机高熵 RGBA 图片，确保触发 blob 路径
        let width = 180u32;
        let height = 180u32;
        let mut rgba = vec![0u8; (width * height * 4) as usize];
        fill_random_bytes(&mut rgba);
        let payload = ClipboardPayload::from_rgba8(width, height, &rgba).expect("png payload");
        assert!(payload.byte_len() > INLINE_CIPHERTEXT_MAX_BYTES);

        let pkg = encrypt_payload(&key, &salt, "dev-win", "Lufe-PC", &payload).expect("encrypt");
        assert!(!pkg.meta.is_inline());
        assert!(pkg.meta.blob_name.as_deref().unwrap().starts_with("blobs/"));
        let blob = pkg.blob_ciphertext.as_deref().expect("blob bytes");

        let dec = decrypt_envelope(&key, &pkg.meta, Some(blob)).expect("decrypt blob");
        assert_eq!(dec.payload, payload);
        assert_eq!(dec.source_device_name, "Lufe-PC");
    }
}
