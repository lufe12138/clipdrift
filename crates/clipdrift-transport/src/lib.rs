pub mod http_client;
pub mod relay;
pub mod webdav;

use std::time::{Duration, Instant};

use clipdrift_core::EnvelopeMeta;
use clipdrift_crypto::EncryptedPackage;
use thiserror::Error;

pub use relay::{RelayPushEvent, RelaySubscriber, RelayTransport, RelayWsMessage};
pub use webdav::WebDavTransport;

/// WebDAV 429/503 指数退避阶梯（严格对齐 AGENTS.md：30s -> 60s -> 180s -> 600s）。
pub const RATE_LIMIT_BACKOFF_SECS: &[u64] = &[30, 60, 180, 600];

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("认证失败（HTTP {status}）：{message}")]
    AuthFailed { status: u16, message: String },
    #[error("服务端限流或暂时不可用（HTTP {status}，建议等待 {retry_after_secs} 秒）：{message}")]
    RateLimited {
        status: u16,
        retry_after_secs: u64,
        message: String,
    },
    #[error("远端资源不存在（HTTP 404）：{0}")]
    NotFound(String),
    #[error("网络请求失败：{0}")]
    Network(String),
    #[error("远端响应异常（HTTP {status}）：{message}")]
    HttpStatus { status: u16, message: String },
    #[error("远端数据或地址格式无效：{0}")]
    Protocol(String),
}

impl TransportError {
    pub fn is_auth_failure(&self) -> bool {
        matches!(self, Self::AuthFailed { .. })
    }
}

/// 拉取远端最新信封头的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PollHeadResult {
    /// ETag 未变化（304 Not Modified），零正文下载。
    Unchanged,
    /// 远端尚无同步条目（404 / 204）。
    Empty,
    /// 发现新版本信封元数据。
    Updated {
        meta: Box<EnvelopeMeta>,
        etag: Option<String>,
    },
}

/// 统一跨端同步传输抽象（WebDAV 与 Relay 均实现此接口，供主同步循环复用）。
pub trait SyncTransport: Send + Sync {
    /// 上传已加密的剪贴板包（大载荷先传 blob，再提交 head）。
    fn upload_package(&self, pkg: &EncryptedPackage) -> Result<(), TransportError>;

    /// 条件探测/拉取最新一条密文信封元数据。
    fn poll_head(&self, last_etag: Option<&str>) -> Result<PollHeadResult, TransportError>;

    /// 按需下载大载荷加密 blob，并严格限制最大允许读取字节数防止内存膨胀。
    fn download_blob(&self, blob_name: &str, max_bytes: usize) -> Result<Vec<u8>, TransportError>;

    /// 测试连通性与凭据有效性，返回可读的中文成功摘要。
    fn test_connection(&self) -> Result<String, TransportError>;
}

/// 限流退避与 401/403 熔断状态跟踪器。
#[derive(Debug, Default)]
pub struct BackoffTracker {
    consecutive_rate_limits: usize,
    blocked_until: Option<Instant>,
    circuit_open: bool,
    circuit_reason: Option<String>,
}

impl BackoffTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// 检查当前是否处于熔断或退避等待期。
    pub fn can_attempt(&self, now: Instant) -> bool {
        if self.circuit_open {
            return false;
        }
        match self.blocked_until {
            Some(until) => now >= until,
            None => true,
        }
    }

    pub fn is_circuit_open(&self) -> bool {
        self.circuit_open
    }

    pub fn circuit_reason(&self) -> Option<&str> {
        self.circuit_reason.as_deref()
    }

    pub fn remaining_backoff(&self, now: Instant) -> Option<Duration> {
        self.blocked_until
            .and_then(|until| until.checked_duration_since(now))
    }

    /// 请求成功后重置限流计数。
    pub fn record_success(&mut self) {
        self.consecutive_rate_limits = 0;
        self.blocked_until = None;
    }

    /// 遇到 `429 / 503` 时计算下一次允许请求的时间点并返回等待时长。
    pub fn record_rate_limit(
        &mut self,
        server_retry_after: Option<Duration>,
        now: Instant,
    ) -> Duration {
        let idx = self
            .consecutive_rate_limits
            .min(RATE_LIMIT_BACKOFF_SECS.len() - 1);
        let stepped = Duration::from_secs(RATE_LIMIT_BACKOFF_SECS[idx]);
        self.consecutive_rate_limits = self.consecutive_rate_limits.saturating_add(1);

        let wait = match server_retry_after {
            Some(hint) => hint.max(stepped).min(Duration::from_secs(3600)),
            None => stepped,
        };
        self.blocked_until = Some(now + wait);
        wait
    }

    /// 遇到 `401 / 403` 时立即触发熔断，停止后续自动轮询/重连，等待用户更新凭据或手动恢复。
    pub fn trip_circuit(&mut self, reason: impl Into<String>) {
        self.circuit_open = true;
        self.circuit_reason = Some(reason.into());
        self.blocked_until = None;
    }

    /// 用户更新凭据或手动重试后复位熔断与退避状态。
    pub fn reset(&mut self) {
        self.consecutive_rate_limits = 0;
        self.blocked_until = None;
        self.circuit_open = false;
        self.circuit_reason = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_follows_exponential_ladder_and_circuit_breaker() {
        let mut tracker = BackoffTracker::new();
        let t0 = Instant::now();
        assert!(tracker.can_attempt(t0));

        assert_eq!(tracker.record_rate_limit(None, t0), Duration::from_secs(30));
        assert!(!tracker.can_attempt(t0 + Duration::from_secs(10)));
        assert!(tracker.can_attempt(t0 + Duration::from_secs(30)));

        assert_eq!(tracker.record_rate_limit(None, t0), Duration::from_secs(60));
        assert_eq!(
            tracker.record_rate_limit(Some(Duration::from_secs(240)), t0),
            Duration::from_secs(240)
        );
        assert_eq!(
            tracker.record_rate_limit(None, t0),
            Duration::from_secs(600)
        );

        tracker.record_success();
        assert_eq!(tracker.record_rate_limit(None, t0), Duration::from_secs(30));

        tracker.trip_circuit("HTTP 401 密码无效");
        assert!(tracker.is_circuit_open());
        assert!(!tracker.can_attempt(t0 + Duration::from_secs(9999)));

        tracker.reset();
        assert!(!tracker.is_circuit_open());
        assert!(tracker.can_attempt(t0));
    }
}
