use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};
use ureq::{Agent, Proxy};

/// 构建严格符合 AGENTS.md 安全红线的 HTTP/WebDAV 客户端：
/// - 复用操作系统根证书库（NativeTls + PlatformVerifier）
/// - 自动识别系统/环境变量代理（Proxy::try_from_env）
/// - 允许 WebDAV 非标准方法（PROPFIND / MKCOL / MOVE）
/// - 禁止自动重定向（max_redirects(0)），防止跨主机泄露 Basic Auth 或 Bearer Token
/// - 关闭自动状态码转错，交由调用方精准区分 304 / 401 / 403 / 429 / 503
pub fn build_sync_http_agent(global_timeout: Duration) -> Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::NativeTls)
        .root_certs(RootCerts::PlatformVerifier)
        .build();

    let mut builder = Agent::config_builder()
        .tls_config(tls)
        .allow_non_standard_methods(true)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_connect(Some(Duration::from_secs(10)))
        .timeout_global(Some(global_timeout));

    if let Some(proxy) = Proxy::try_from_env() {
        builder = builder.proxy(Some(proxy));
    }

    Agent::new_with_config(builder.build())
}

/// 解析 HTTP `Retry-After` 响应头（支持整数秒格式，超范围钳位在 1s..=3600s）。
pub fn parse_retry_after_secs(header_val: Option<&str>) -> Option<Duration> {
    let raw = header_val?.trim();
    let secs = raw.parse::<u64>().ok()?;
    Some(Duration::from_secs(secs.clamp(1, 3600)))
}
