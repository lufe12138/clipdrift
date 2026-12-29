use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::{get, put};
use axum::{Json, Router};
use clipdrift_core::EnvelopeMeta;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;

/// 默认最大单条加密 blob 体积上限（12 MiB，为 10 MiB PNG + 加密/头开销留余量）。
pub const DEFAULT_MAX_BLOB_BYTES: usize = 12 * 1024 * 1024;
/// 默认大文件密文内存槽位 TTL（10 分钟后自动回收）。
pub const DEFAULT_BLOB_TTL_SECS: u64 = 600;
const BROADCAST_CAPACITY: usize = 32;

/// 自建中继服务运行配置（零数据库、纯内存单槽位转发）。
#[derive(Debug, Clone)]
pub struct RelayServerConfig {
    /// `room_id -> bearer_token` 映射表。
    pub rooms: HashMap<String, String>,
    pub max_blob_bytes: usize,
    pub blob_ttl: Duration,
}

impl RelayServerConfig {
    /// 从环境变量读取极简配置：
    /// - `CLIPDRIFT_ROOMS="room1=tok1,room2=tok2"`（多房间模式）
    /// - 或 `CLIPDRIFT_TOKEN="your-secret-token"`（单人默认房间 `main`）
    /// - `CLIPDRIFT_MAX_BLOB_BYTES`（默认 12 MiB）
    /// - `CLIPDRIFT_BLOB_TTL_SECS`（默认 600 秒）
    pub fn from_env() -> Result<Self, String> {
        let mut rooms = HashMap::new();

        if let Ok(raw_rooms) = std::env::var("CLIPDRIFT_ROOMS") {
            for pair in raw_rooms.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let Some((room, tok)) = pair.split_once('=') else {
                    return Err(format!("CLIPDRIFT_ROOMS 格式错误（应为 room=token）：{pair}"));
                };
                let room = room.trim();
                let tok = tok.trim();
                if !is_valid_ident(room) || tok.is_empty() {
                    return Err(format!("CLIPDRIFT_ROOMS 中房间名或 Token 无效：{room}"));
                }
                rooms.insert(room.to_owned(), tok.to_owned());
            }
        }

        if let Ok(token) = std::env::var("CLIPDRIFT_TOKEN") {
            let trimmed = token.trim();
            if !trimmed.is_empty() {
                rooms.insert("main".to_owned(), trimmed.to_owned());
            }
        }

        if rooms.is_empty() {
            return Err(
                "未配置访问令牌：请设置环境变量 CLIPDRIFT_TOKEN 或 CLIPDRIFT_ROOMS".to_owned(),
            );
        }

        let max_blob_bytes = std::env::var("CLIPDRIFT_MAX_BLOB_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 64 * 1024)
            .unwrap_or(DEFAULT_MAX_BLOB_BYTES);

        let blob_ttl_secs = std::env::var("CLIPDRIFT_BLOB_TTL_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&n| n >= 30)
            .unwrap_or(DEFAULT_BLOB_TTL_SECS);

        Ok(Self {
            rooms,
            max_blob_bytes,
            blob_ttl: Duration::from_secs(blob_ttl_secs),
        })
    }
}

struct StoredBlob {
    event_id: String,
    bytes: Bytes,
    expires_at: Instant,
}

struct RoomSlot {
    head: Option<EnvelopeMeta>,
    /// 每个房间最多保留最新 1 份大载荷密文，避免内存随剪贴板增长。
    latest_blob: Option<StoredBlob>,
    tx: broadcast::Sender<BroadcastEvent>,
}

impl RoomSlot {
    fn new() -> Self {
        let (tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            head: None,
            latest_blob: None,
            tx,
        }
    }
}

#[derive(Clone)]
struct BroadcastEvent {
    source_device_id: String,
    json_payload: Arc<str>,
}

#[derive(Clone)]
pub struct RelayAppState {
    config: Arc<RelayServerConfig>,
    rooms: Arc<RwLock<HashMap<String, RoomSlot>>>,
}

impl RelayAppState {
    pub fn new(config: RelayServerConfig) -> Self {
        let mut slots = HashMap::with_capacity(config.rooms.len());
        for room in config.rooms.keys() {
            slots.insert(room.clone(), RoomSlot::new());
        }
        Self {
            config: Arc::new(config),
            rooms: Arc::new(RwLock::new(slots)),
        }
    }

    /// 回收所有已过期的密文 blob 内存槽位。
    pub fn sweep_expired_blobs(&self) {
        let now = Instant::now();
        let mut guard = self.rooms.write().unwrap_or_else(|p| p.into_inner());
        for slot in guard.values_mut() {
            if let Some(blob) = &slot.latest_blob
                && now >= blob.expires_at
            {
                slot.latest_blob = None;
            }
        }
    }

    fn verify_room_auth(&self, room: &str, headers: &HeaderMap) -> Result<(), StatusCode> {
        let Some(expected) = self.config.rooms.get(room) else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Some(auth) = headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        let Some(provided) = auth.strip_prefix("Bearer ") else {
            return Err(StatusCode::UNAUTHORIZED);
        };
        if constant_time_eq(provided.as_bytes(), expected.as_bytes()) {
            Ok(())
        } else {
            Err(StatusCode::UNAUTHORIZED)
        }
    }
}

/// 构造完整的 Axum 路由（供 `main.rs` 独立部署与集成测试复用）。
pub fn build_router(state: RelayAppState) -> Router {
    let max_blob = state.config.max_blob_bytes;
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/rooms/{room}/ws", get(ws_upgrade))
        .route("/v1/rooms/{room}/head", get(get_head).put(put_head))
        .route(
            "/v1/rooms/{room}/blobs/{event_id}",
            put(put_blob)
                .get(get_blob)
                .layer(DefaultBodyLimit::max(max_blob)),
        )
        .with_state(state)
}

#[derive(Serialize)]
struct HealthResponse {
    ok: bool,
    version: &'static str,
}

async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse {
        ok: true,
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[derive(Deserialize)]
struct WsQuery {
    #[serde(default)]
    device_id: String,
}

async fn ws_upgrade(
    Path(room): Path<String>,
    Query(query): Query<WsQuery>,
    headers: HeaderMap,
    State(state): State<RelayAppState>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, StatusCode> {
    state.verify_room_auth(&room, &headers)?;
    let rx = {
        let guard = state.rooms.read().unwrap_or_else(|p| p.into_inner());
        guard
            .get(&room)
            .map(|slot| slot.tx.subscribe())
            .ok_or(StatusCode::UNAUTHORIZED)?
    };
    let device_id = query.device_id;
    Ok(ws.on_upgrade(move |socket| handle_ws_connection(socket, device_id, rx)))
}

async fn handle_ws_connection(
    mut socket: WebSocket,
    device_id: String,
    mut rx: broadcast::Receiver<BroadcastEvent>,
) {
    let mut ping_interval = tokio::time::interval(Duration::from_secs(30));
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 跳过立即触发的第一拍
    ping_interval.tick().await;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if socket.send(Message::Ping(Bytes::new())).await.is_err() {
                    break;
                }
            }
            event = rx.recv() => {
                match event {
                    Ok(ev) => {
                        if !device_id.is_empty() && ev.source_device_id == device_id {
                            continue;
                        }
                        if socket.send(Message::Text(ev.json_payload.to_string().into())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => {
                        // 慢消费者落后时继续转发最新事件，不堆积历史
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.recv() => {
                match incoming {
                    Some(Ok(Message::Ping(data))) => {
                        if socket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Text(_))) | Some(Ok(Message::Binary(_))) => {}
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                }
            }
        }
    }
}

async fn get_head(
    Path(room): Path<String>,
    headers: HeaderMap,
    State(state): State<RelayAppState>,
) -> Result<impl IntoResponse, StatusCode> {
    state.verify_room_auth(&room, &headers)?;
    let head = {
        let guard = state.rooms.read().unwrap_or_else(|p| p.into_inner());
        guard.get(&room).and_then(|slot| slot.head.clone())
    };
    match head {
        Some(meta) => Ok((StatusCode::OK, Json(meta)).into_response()),
        None => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

#[derive(Serialize)]
struct WsPushWire<'a> {
    #[serde(rename = "type")]
    msg_type: &'static str,
    meta: &'a EnvelopeMeta,
}

async fn put_head(
    Path(room): Path<String>,
    headers: HeaderMap,
    State(state): State<RelayAppState>,
    Json(meta): Json<EnvelopeMeta>,
) -> Result<StatusCode, StatusCode> {
    state.verify_room_auth(&room, &headers)?;
    if meta.validate_basic().is_err() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let push_json: Arc<str> = serde_json::to_string(&WsPushWire {
        msg_type: "head",
        meta: &meta,
    })
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    .into();

    let source_device_id = meta.source_device_id.clone();

    let mut guard = state.rooms.write().unwrap_or_else(|p| p.into_inner());
    let Some(slot) = guard.get_mut(&room) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    // 若新事件是小文本（无 blob），主动释放之前的大图片 blob 内存，守住极低内存占用
    if meta.blob_name.is_none() {
        slot.latest_blob = None;
    } else if let Some(blob) = &slot.latest_blob
        && blob.event_id != meta.event_id
    {
        slot.latest_blob = None;
    }

    slot.head = Some(meta);
    let _ = slot.tx.send(BroadcastEvent {
        source_device_id,
        json_payload: push_json,
    });

    Ok(StatusCode::OK)
}

async fn put_blob(
    Path((room, event_id)): Path<(String, String)>,
    headers: HeaderMap,
    State(state): State<RelayAppState>,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    state.verify_room_auth(&room, &headers)?;
    if !is_valid_ident(&event_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if body.len() > state.config.max_blob_bytes {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    let expires_at = Instant::now() + state.config.blob_ttl;
    let mut guard = state.rooms.write().unwrap_or_else(|p| p.into_inner());
    let Some(slot) = guard.get_mut(&room) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    slot.latest_blob = Some(StoredBlob {
        event_id,
        bytes: body,
        expires_at,
    });
    Ok(StatusCode::NO_CONTENT)
}

async fn get_blob(
    Path((room, event_id)): Path<(String, String)>,
    headers: HeaderMap,
    State(state): State<RelayAppState>,
) -> Result<impl IntoResponse, StatusCode> {
    state.verify_room_auth(&room, &headers)?;
    if !is_valid_ident(&event_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let now = Instant::now();
    let guard = state.rooms.read().unwrap_or_else(|p| p.into_inner());
    let Some(slot) = guard.get(&room) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    if let Some(blob) = &slot.latest_blob
        && blob.event_id == event_id
        && now < blob.expires_at
    {
        return Ok((StatusCode::OK, blob.bytes.clone()));
    }

    Err(StatusCode::NOT_FOUND)
}

fn is_valid_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
