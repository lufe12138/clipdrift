use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::model::{ClipboardPayload, ContentFingerprint, EnvelopeMeta, PayloadKind};
use crate::privacy::{ClipboardObservation, PrivacyPolicy, SkipReason};

const RECENT_APPLIED_CAPACITY: usize = 8;
const RECENT_APPLIED_WINDOW: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
struct AppliedRecord {
    fingerprint: ContentFingerprint,
    applied_at: Instant,
}

/// 本机剪贴板变更经状态机裁决后的动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalDecision {
    Upload(ClipboardPayload),
    Skip(SkipReason),
}

/// 远端信封元数据经状态机裁决后的动作。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteMetaDecision {
    Accept,
    IgnoreOwnDevice,
    IgnoreDuplicateEvent,
    KeyFingerprintMismatch { expected: String, actual: String },
    Skip(SkipReason),
}

/// 核心防回环与同步状态机（不缓存任何剪贴板历史正文，仅记录轻量摘要指纹）。
#[derive(Debug)]
pub struct DriftEngine {
    self_device_id: String,
    policy: PrivacyPolicy,
    paused: bool,
    recent_applied: VecDeque<AppliedRecord>,
    last_uploaded: Option<ContentFingerprint>,
    last_remote_event_id: Option<String>,
}

impl DriftEngine {
    pub fn new(self_device_id: impl Into<String>, policy: PrivacyPolicy) -> Self {
        Self {
            self_device_id: self_device_id.into(),
            policy,
            paused: false,
            recent_applied: VecDeque::with_capacity(RECENT_APPLIED_CAPACITY),
            last_uploaded: None,
            last_remote_event_id: None,
        }
    }

    pub fn self_device_id(&self) -> &str {
        &self.self_device_id
    }

    pub fn policy(&self) -> &PrivacyPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: PrivacyPolicy) {
        self.policy = policy;
    }

    pub fn is_paused(&self) -> bool {
        self.paused
    }

    pub fn set_paused(&mut self, paused: bool) {
        self.paused = paused;
    }

    pub fn last_remote_event_id(&self) -> Option<&str> {
        self.last_remote_event_id.as_deref()
    }

    /// 评估一次本机剪贴板变更是否应当上传。
    pub fn evaluate_local_change(
        &mut self,
        observation: &ClipboardObservation,
        payload: ClipboardPayload,
        now: Instant,
    ) -> LocalDecision {
        if self.paused {
            return LocalDecision::Skip(SkipReason::Paused);
        }

        if let Err(reason) = self.policy.check_local(observation, &payload) {
            return LocalDecision::Skip(reason);
        }

        self.prune_recent(now);
        let fp = payload.fingerprint();

        // 防线一 + 二：匹配最近 10 秒内本机写入的远端内容指纹（含图片像素指纹与文本换行归一化指纹）
        if self.recent_applied.iter().any(|r| r.fingerprint.matches(&fp)) {
            return LocalDecision::Skip(SkipReason::EchoSuppressed);
        }

        // 去重：避免同一份内容反复触发重复上传
        if self
            .last_uploaded
            .as_ref()
            .is_some_and(|prev| prev.matches(&fp))
        {
            return LocalDecision::Skip(SkipReason::DuplicateOfLatest);
        }

        LocalDecision::Upload(payload)
    }

    /// 在本机内容成功上传后登记，防止重复上传。
    pub fn record_local_uploaded(&mut self, fingerprint: ContentFingerprint) {
        self.last_uploaded = Some(fingerprint);
    }

    /// 在下载大文件或解密前，对远端 `EnvelopeMeta` 进行快速裁决。
    pub fn evaluate_remote_meta(
        &self,
        meta: &EnvelopeMeta,
        expected_key_fingerprint: Option<&str>,
    ) -> RemoteMetaDecision {
        if self.paused {
            return RemoteMetaDecision::Skip(SkipReason::Paused);
        }
        if meta.source_device_id == self.self_device_id {
            return RemoteMetaDecision::IgnoreOwnDevice;
        }
        if self.last_remote_event_id.as_deref() == Some(meta.event_id.as_str()) {
            return RemoteMetaDecision::IgnoreDuplicateEvent;
        }
        if let Some(expected) = expected_key_fingerprint
            && meta.key_fingerprint != expected
        {
            return RemoteMetaDecision::KeyFingerprintMismatch {
                expected: expected.to_owned(),
                actual: meta.key_fingerprint.clone(),
            };
        }
        if let Err(reason) = self
            .policy
            .check_remote_ciphertext_size(meta.kind, meta.ciphertext_bytes)
        {
            return RemoteMetaDecision::Skip(reason);
        }
        RemoteMetaDecision::Accept
    }

    /// 写入远端内容到系统剪贴板**之前**调用：预先登记期望指纹，彻底阻断紧随其后的系统回环事件。
    pub fn register_remote_pending_apply(
        &mut self,
        event_id: impl Into<String>,
        payload: &ClipboardPayload,
        now: Instant,
    ) {
        self.prune_recent(now);
        let fp = payload.fingerprint();
        if self.recent_applied.len() == RECENT_APPLIED_CAPACITY {
            self.recent_applied.pop_front();
        }
        self.recent_applied.push_back(AppliedRecord {
            fingerprint: fp.clone(),
            applied_at: now,
        });
        // 同步更新最新已知指纹与事件号，避免窗口期后再次误判为新复制
        self.last_uploaded = Some(fp);
        self.last_remote_event_id = Some(event_id.into());
    }

    /// 仅用于外部判断当前载荷是否匹配最近应用的指纹（例如调试/状态报告）。
    pub fn is_recent_echo(&self, kind: PayloadKind, sha256: &str, now: Instant) -> bool {
        self.recent_applied.iter().any(|r| {
            now.saturating_duration_since(r.applied_at) <= RECENT_APPLIED_WINDOW
                && r.fingerprint.kind == kind
                && (r.fingerprint.content_sha256 == sha256
                    || r.fingerprint.secondary_sha256 == sha256)
        })
    }

    fn prune_recent(&mut self, now: Instant) {
        while let Some(front) = self.recent_applied.front() {
            if now.saturating_duration_since(front.applied_at) > RECENT_APPLIED_WINDOW {
                self.recent_applied.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{EnvelopeMeta, PROTOCOL_VERSION};

    fn sample_meta(event_id: &str, device_id: &str, fp: &str) -> EnvelopeMeta {
        EnvelopeMeta {
            protocol: PROTOCOL_VERSION.to_owned(),
            event_id: event_id.to_owned(),
            source_device_id: device_id.to_owned(),
            kind: PayloadKind::Text,
            created_at_ms: 1_766_913_600_000,
            kdf_salt_b64: "AAAAAAAAAAAAAAAAAAAAAA==".to_owned(),
            key_fingerprint: fp.to_owned(),
            nonce_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
            ciphertext_sha256: "abc".to_owned(),
            ciphertext_bytes: 100,
            inline_ciphertext_b64: Some("AAAA".to_owned()),
            blob_name: None,
        }
    }

    #[test]
    fn anti_echo_blocks_text_even_with_crlf_conversion() {
        let mut engine = DriftEngine::new("dev-mac", PrivacyPolicy::default());
        let t0 = Instant::now();

        let remote_payload = ClipboardPayload::text("line1\r\nline2");
        engine.register_remote_pending_apply("01EVT1", &remote_payload, t0);

        // macOS 写入后再读取时换行被转为 \n，必须依然命中防回环
        let echoed = ClipboardPayload::text("line1\nline2");
        let decision = engine.evaluate_local_change(
            &ClipboardObservation::default(),
            echoed,
            t0 + Duration::from_millis(200),
        );
        assert_eq!(decision, LocalDecision::Skip(SkipReason::EchoSuppressed));
    }

    #[test]
    fn anti_echo_blocks_reencoded_png_by_pixel_hash() {
        let mut engine = DriftEngine::new("dev-win", PrivacyPolicy::default());
        let t0 = Instant::now();

        let rgba = vec![255, 10, 20, 255, 30, 40, 50, 255];
        let remote_img = ClipboardPayload::from_rgba8(2, 1, &rgba).expect("remote img");
        engine.register_remote_pending_apply("01EVT2", &remote_img, t0);

        // 模拟第三方工具以不同 PNG 压缩级别重新编码同一张图
        let mut reencoded_png = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut reencoded_png, 2, 1);
            enc.set_color(png::ColorType::Rgba);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_compression(png::Compression::High);
            let mut writer = enc.write_header().expect("header");
            writer.write_image_data(&rgba).expect("data");
        }
        let local_img = ClipboardPayload::from_png(reencoded_png).expect("local img");
        let decision = engine.evaluate_local_change(
            &ClipboardObservation::default(),
            local_img,
            t0 + Duration::from_secs(1),
        );
        assert_eq!(decision, LocalDecision::Skip(SkipReason::EchoSuppressed));
    }

    #[test]
    fn remote_meta_filters_own_device_duplicate_and_wrong_key() {
        let mut engine = DriftEngine::new("dev-self", PrivacyPolicy::default());
        let now = Instant::now();

        assert_eq!(
            engine.evaluate_remote_meta(&sample_meta("E1", "dev-self", "AAAA-BBBB"), Some("AAAA-BBBB")),
            RemoteMetaDecision::IgnoreOwnDevice
        );

        assert_eq!(
            engine.evaluate_remote_meta(&sample_meta("E1", "dev-other", "CCCC-DDDD"), Some("AAAA-BBBB")),
            RemoteMetaDecision::KeyFingerprintMismatch {
                expected: "AAAA-BBBB".to_owned(),
                actual: "CCCC-DDDD".to_owned(),
            }
        );

        assert_eq!(
            engine.evaluate_remote_meta(&sample_meta("E1", "dev-other", "AAAA-BBBB"), Some("AAAA-BBBB")),
            RemoteMetaDecision::Accept
        );

        engine.register_remote_pending_apply("E1", &ClipboardPayload::text("hi"), now);
        assert_eq!(
            engine.evaluate_remote_meta(&sample_meta("E1", "dev-other", "AAAA-BBBB"), Some("AAAA-BBBB")),
            RemoteMetaDecision::IgnoreDuplicateEvent
        );
    }
}
