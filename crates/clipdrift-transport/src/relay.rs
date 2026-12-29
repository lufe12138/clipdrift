use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use clipdrift_core::{EnvelopeMeta, SecretString, fill_random_bytes};
use clipdrift_crypto::EncryptedPackage;
use serde::{Deserialize, Serialize};
use tungstenite::client::IntoClientRequest;
use tungstenite::http::HeaderValue;
use tungstenite::stream::MaybeTlsStream;
use tungstenite::{Error as WsError, Message, WebSocket};
use ureq::Agent;

use crate::http_client::{build_sync_http_agent, parse_retry_after_secs};
use crate::{PollHeadResult, RATE_LIMIT_BACKOFF_SECS, SyncTransport, TransportError};

/// Relay WebSocket 推送协议消息（服务端 ↔ 客户端共享模型）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RelayWsMessage {
    /// 服务端广播或客户端推送的新剪贴板头部元数据。
    Head { meta: Box<EnvelopeMeta> },
}

/// Relay 长连接推送线程上报给主同步循环的事件。
#[derive(Debug)]
pub enum RelayPushEvent {
    /// 长连接建立或断线重连成功（主循环应拉取一次 `/head` 补齐离线期间最后一条）。
    Connected { is_reconnect: bool },
    /// 收到同房间其他设备实时推送的 `EnvelopeMeta`。
    HeadReceived(Box<EnvelopeMeta>),
    /// 鉴权失败（401 / 403），已熔断停止自动重连。
    AuthFailed(String),
    /// 临时断连并计划重连（用于状态展示）。
    Disconnected { reason: String, retry_in_secs: u64 },
}

/// 自建中继服务 `clipdrift-relay` 同步客户端（HTTP 上传/拉取 + 轻量单线程 WS 实时接收）。
pub struct RelayTransport {
    base_url: String,
    room_id: String,
    token: SecretString,
    device_id: String,
    heartbeat_secs: u64,
    agent: Agent,
}

impl fmt::Debug for RelayTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayTransport")
            .field("base_url", &self.base_url)
            .field("room_id", &self.room_id)
            .field("token", &"[REDACTED]")
            .field("device_id", &self.device_id)
            .finish()
    }
}

impl RelayTransport {
    pub fn new(
        endpoint_url: impl Into<String>,
        room_id: impl Into<String>,
        token: SecretString,
        device_id: impl Into<String>,
        heartbeat_secs: u64,
    ) -> Result<Self, TransportError> {
        let base_url = normalize_relay_url(&endpoint_url.into())?;
        let room_id = validate_room_id(&room_id.into())?;

        Ok(Self {
            base_url,
            room_id,
            token,
            device_id: device_id.into(),
            heartbeat_secs: heartbeat_secs.clamp(10, 120),
            agent: build_sync_http_agent(Duration::from_secs(45)),
        })
    }

    fn bearer_header(&self) -> String {
        format!("Bearer {}", self.token.expose())
    }

    fn head_url(&self) -> String {
        format!("{}/v1/rooms/{}/head", self.base_url, self.room_id)
    }

    fn blob_url(&self, event_id: &str) -> String {
        format!(
            "{}/v1/rooms/{}/blobs/{}",
            self.base_url, self.room_id, event_id
        )
    }

    fn ws_url(&self) -> String {
        let ws_base = if let Some(rest) = self.base_url.strip_prefix("https://") {
            format!("wss://{rest}")
        } else if let Some(rest) = self.base_url.strip_prefix("http://") {
            format!("ws://{rest}")
        } else {
            self.base_url.clone()
        };
        format!(
            "{ws_base}/v1/rooms/{}/ws?device_id={}",
            self.room_id, self.device_id
        )
    }

    /// 启动轻量后台长连接线程（零 tokio，单阻塞 Socket + 心跳 + 指数退避自动重连）。
    pub fn spawn_subscriber(&self) -> (RelaySubscriber, Receiver<RelayPushEvent>) {
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));

        let ws_url = self.ws_url();
        let token = self.token.clone();
        let heartbeat = Duration::from_secs(self.heartbeat_secs);
        let stop_bg = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("clipdrift-relay-ws".to_owned())
            .spawn(move || {
                run_ws_loop(&ws_url, &token, heartbeat, &stop_bg, &tx);
            })
            .expect("spawn relay websocket subscriber thread");

        (
            RelaySubscriber {
                stop,
                handle: Some(handle),
            },
            rx,
        )
    }
}

impl SyncTransport for RelayTransport {
    fn upload_package(&self, pkg: &EncryptedPackage) -> Result<(), TransportError> {
        // 1. 大载荷先上传到 /blobs/{event_id}
        if let Some(blob_bytes) = &pkg.blob_ciphertext {
            let url = self.blob_url(&pkg.meta.event_id);
            let resp = self
                .agent
                .put(&url)
                .header("Authorization", &self.bearer_header())
                .header("Content-Type", "application/octet-stream")
                .send(blob_bytes.as_slice())
                .map_err(|e| TransportError::Network(format!("Relay 上传大载荷失败：{e}")))?;
            classify_relay_status(resp.status().as_u16(), retry_after_of(&resp), "上传大载荷")?;
        }

        // 2. 提交 EnvelopeMeta 到 /head，由服务端实时广播给同房间其余在线设备
        let body = serde_json::to_vec(&pkg.meta)
            .map_err(|e| TransportError::Protocol(format!("序列化 EnvelopeMeta 失败：{e}")))?;
        let resp = self
            .agent
            .put(&self.head_url())
            .header("Authorization", &self.bearer_header())
            .header("Content-Type", "application/json")
            .send(body.as_slice())
            .map_err(|e| TransportError::Network(format!("Relay 提交头部失败：{e}")))?;
        classify_relay_status(resp.status().as_u16(), retry_after_of(&resp), "提交头部")
    }

    fn poll_head(&self, _last_etag: Option<&str>) -> Result<PollHeadResult, TransportError> {
        let mut resp = self
            .agent
            .get(&self.head_url())
            .header("Authorization", &self.bearer_header())
            .call()
            .map_err(|e| TransportError::Network(format!("Relay 获取最新头部失败：{e}")))?;

        let status = resp.status().as_u16();
        match status {
            204 | 404 => Ok(PollHeadResult::Empty),
            200..=299 => {
                let bytes = resp
                    .body_mut()
                    .with_config()
                    .limit(256 * 1024)
                    .read_to_vec()
                    .map_err(|e| {
                        TransportError::Protocol(format!("读取 Relay 头部正文失败：{e}"))
                    })?;
                let meta: EnvelopeMeta = serde_json::from_slice(&bytes).map_err(|e| {
                    TransportError::Protocol(format!("解析 Relay 头部 JSON 失败：{e}"))
                })?;
                meta.validate_basic()
                    .map_err(|e| TransportError::Protocol(e.to_string()))?;
                Ok(PollHeadResult::Updated {
                    meta: Box::new(meta),
                    etag: None,
                })
            }
            _ => {
                classify_relay_status(status, retry_after_of(&resp), "拉取最新头部")?;
                Ok(PollHeadResult::Empty)
            }
        }
    }

    fn download_blob(&self, blob_name: &str, max_bytes: usize) -> Result<Vec<u8>, TransportError> {
        let event_id = extract_event_id_from_blob_name(blob_name)?;
        let url = self.blob_url(event_id);
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &self.bearer_header())
            .call()
            .map_err(|e| TransportError::Network(format!("Relay 下载密文大文件失败：{e}")))?;

        let status = resp.status().as_u16();
        match status {
            200..=299 => resp
                .body_mut()
                .with_config()
                .limit(max_bytes as u64)
                .read_to_vec()
                .map_err(|e| TransportError::Protocol(format!("读取 Relay 密文大文件失败：{e}"))),
            404 => Err(TransportError::NotFound(format!(
                "中继节点上未找到大文件 {event_id}（可能已过期被自动回收）"
            ))),
            _ => {
                classify_relay_status(status, retry_after_of(&resp), "下载密文大文件")?;
                unreachable!()
            }
        }
    }

    fn test_connection(&self) -> Result<String, TransportError> {
        let health_url = format!("{}/healthz", self.base_url);
        let resp = self
            .agent
            .get(&health_url)
            .call()
            .map_err(|e| TransportError::Network(format!("无法连接自建中继服务：{e}")))?;
        let health_status = resp.status().as_u16();
        if !(200..300).contains(&health_status) {
            return Err(TransportError::HttpStatus {
                status: health_status,
                message: "中继服务健康检查 /healthz 失败".to_owned(),
            });
        }

        // 进一步校验 Bearer Token 与房间访问权限
        let _ = self.poll_head(None)?;
        Ok(format!(
            "自建中继连接正常（房间 {}，鉴权通过）",
            self.room_id
        ))
    }
}

/// 长连接订阅线程句柄；Drop 时发送停止信号并优雅等待回收。
pub struct RelaySubscriber {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RelaySubscriber {
    pub fn shutdown(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RelaySubscriber {
    fn drop(&mut self) {
        self.shutdown();
    }
}

const WS_RECONNECT_LADDER_SECS: &[u64] = &[1, 2, 5, 15, 30];

fn run_ws_loop(
    ws_url: &str,
    token: &SecretString,
    heartbeat: Duration,
    stop: &AtomicBool,
    tx: &mpsc::Sender<RelayPushEvent>,
) {
    let mut attempt = 0usize;
    let mut connected_once = false;

    while !stop.load(Ordering::Relaxed) {
        match connect_ws(ws_url, token) {
            Ok(mut socket) => {
                let is_reconnect = connected_once;
                connected_once = true;
                attempt = 0;
                configure_socket_read_timeout(&mut socket, Duration::from_millis(500));

                if tx.send(RelayPushEvent::Connected { is_reconnect }).is_err() {
                    let _ = socket.close(None);
                    return;
                }

                let disconnect_reason = pump_ws_messages(&mut socket, heartbeat, stop, tx);
                let _ = socket.close(None);

                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let retry_secs = compute_jittered_backoff(attempt);
                attempt = attempt.saturating_add(1);
                if tx
                    .send(RelayPushEvent::Disconnected {
                        reason: disconnect_reason,
                        retry_in_secs: retry_secs,
                    })
                    .is_err()
                {
                    return;
                }
                sleep_interruptible(Duration::from_secs(retry_secs), stop);
            }
            Err(WsConnectFailure::AuthFailed(msg)) => {
                let _ = tx.send(RelayPushEvent::AuthFailed(msg));
                return;
            }
            Err(WsConnectFailure::Transient(reason)) => {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let retry_secs = compute_jittered_backoff(attempt);
                attempt = attempt.saturating_add(1);
                if tx
                    .send(RelayPushEvent::Disconnected {
                        reason,
                        retry_in_secs: retry_secs,
                    })
                    .is_err()
                {
                    return;
                }
                sleep_interruptible(Duration::from_secs(retry_secs), stop);
            }
        }
    }
}

enum WsConnectFailure {
    AuthFailed(String),
    Transient(String),
}

fn connect_ws(
    ws_url: &str,
    token: &SecretString,
) -> Result<WebSocket<MaybeTlsStream<std::net::TcpStream>>, WsConnectFailure> {
    let mut request = ws_url
        .into_client_request()
        .map_err(|e| WsConnectFailure::Transient(format!("无效的 WebSocket 地址：{e}")))?;

    let auth_val = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
        .map_err(|e| WsConnectFailure::AuthFailed(format!("访问令牌包含非法字符：{e}")))?;
    request.headers_mut().insert("Authorization", auth_val);

    match tungstenite::connect(request) {
        Ok((socket, _resp)) => Ok(socket),
        Err(WsError::Http(resp)) => {
            let status = resp.status().as_u16();
            if status == 401 || status == 403 {
                Err(WsConnectFailure::AuthFailed(format!(
                    "Relay WebSocket 认证失败（HTTP {status}），请检查访问令牌与房间配置"
                )))
            } else {
                Err(WsConnectFailure::Transient(format!(
                    "Relay WebSocket 握手失败（HTTP {status}）"
                )))
            }
        }
        Err(err) => Err(WsConnectFailure::Transient(format!(
            "连接 Relay WebSocket 失败：{err}"
        ))),
    }
}

fn configure_socket_read_timeout(
    socket: &mut WebSocket<MaybeTlsStream<std::net::TcpStream>>,
    timeout: Duration,
) {
    match socket.get_mut() {
        MaybeTlsStream::Plain(tcp) => {
            let _ = tcp.set_read_timeout(Some(timeout));
        }
        MaybeTlsStream::NativeTls(tls) => {
            let _ = tls.get_mut().set_read_timeout(Some(timeout));
        }
        _ => {}
    }
}

fn pump_ws_messages(
    socket: &mut WebSocket<MaybeTlsStream<std::net::TcpStream>>,
    heartbeat: Duration,
    stop: &AtomicBool,
    tx: &mpsc::Sender<RelayPushEvent>,
) -> String {
    let mut last_ping = Instant::now();

    while !stop.load(Ordering::Relaxed) {
        if last_ping.elapsed() >= heartbeat {
            if let Err(err) = socket.send(Message::Ping(Vec::new().into())) {
                return format!("发送心跳 Ping 失败：{err}");
            }
            last_ping = Instant::now();
        }

        match socket.read() {
            Ok(Message::Text(text)) => {
                if let Ok(RelayWsMessage::Head { meta }) = serde_json::from_str::<RelayWsMessage>(&text)
                    && meta.validate_basic().is_ok()
                    && tx.send(RelayPushEvent::HeadReceived(meta)).is_err()
                {
                    return "接收通道已关闭".to_owned();
                }
            }
            Ok(Message::Ping(payload)) => {
                if let Err(err) = socket.send(Message::Pong(payload)) {
                    return format!("回复 Pong 失败：{err}");
                }
            }
            Ok(Message::Pong(_)) | Ok(Message::Binary(_)) | Ok(Message::Frame(_)) => {}
            Ok(Message::Close(_)) => return "服务端主动关闭连接".to_owned(),
            Err(WsError::Io(io_err))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                // 正常读超时，回到循环检查退出标志与心跳定时器
            }
            Err(err) => return format!("长连接读取中断：{err}"),
        }
    }

    "客户端主动停止".to_owned()
}

fn compute_jittered_backoff(attempt: usize) -> u64 {
    let base = WS_RECONNECT_LADDER_SECS[attempt.min(WS_RECONNECT_LADDER_SECS.len() - 1)];
    let mut byte = [0u8; 1];
    fill_random_bytes(&mut byte);
    // 添加 0~25% 正向抖动，避免多设备同时惊群重连
    let max_jitter = (base / 4).max(1);
    let jitter = u64::from(byte[0]) % (max_jitter + 1);
    base + jitter
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool) {
    let deadline = Instant::now() + duration;
    while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remaining.min(Duration::from_millis(200)));
    }
}

fn normalize_relay_url(raw: &str) -> Result<String, TransportError> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(TransportError::Protocol(
            "Relay 服务地址必须以 https:// 或 http:// 开头".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn validate_room_id(raw: &str) -> Result<String, TransportError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TransportError::Protocol(
            "房间名仅允许 1-64 位字母、数字、连字符或下划线".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

fn extract_event_id_from_blob_name(blob_name: &str) -> Result<&str, TransportError> {
    let stripped = blob_name
        .strip_prefix("blobs/")
        .and_then(|s| s.strip_suffix(".enc"))
        .ok_or_else(|| TransportError::Protocol(format!("非法的 blob_name：{blob_name}")))?;
    if stripped.is_empty()
        || !stripped
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(TransportError::Protocol(format!(
            "非法的 blob event_id：{stripped}"
        )));
    }
    Ok(stripped)
}

fn retry_after_of(resp: &ureq::http::Response<ureq::Body>) -> Option<String> {
    resp.headers()
        .get("Retry-After")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

fn classify_relay_status(
    status: u16,
    retry_after: Option<String>,
    action: &str,
) -> Result<(), TransportError> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(TransportError::AuthFailed {
            status,
            message: format!("Relay {action}认证失败，请核对访问令牌与房间名"),
        }),
        429 | 503 => {
            let wait = parse_retry_after_secs(retry_after.as_deref())
                .map(|d| d.as_secs())
                .unwrap_or(RATE_LIMIT_BACKOFF_SECS[0]);
            Err(TransportError::RateLimited {
                status,
                retry_after_secs: wait,
                message: format!("Relay {action}被限流或繁忙"),
            })
        }
        other => Err(TransportError::HttpStatus {
            status: other,
            message: format!("Relay {action}返回异常状态"),
        }),
    }
}
