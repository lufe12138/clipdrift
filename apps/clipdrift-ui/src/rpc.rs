//! WebView 前端与原生 Rust 宿主之间的强类型 RPC 信封。

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Deserialize)]
pub struct UiRpcRequest {
    pub id: u64,
    pub action: String,
    #[serde(default)]
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct UiRpcResponse {
    pub id: u64,
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl UiRpcResponse {
    pub fn ok<T: Serialize>(id: u64, data: T) -> Self {
        match serde_json::to_value(data) {
            Ok(val) => Self {
                id,
                ok: true,
                data: Some(val),
                error: None,
            },
            Err(err) => Self::err(id, format!("序列化响应失败：{err}")),
        }
    }

    pub fn err(id: u64, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            data: None,
            error: Some(message.into()),
        }
    }
}

#[derive(Debug)]
pub enum UiHostEvent {
    RpcReply(UiRpcResponse),
}

pub fn build_reply_script(resp: &UiRpcResponse) -> Option<String> {
    let json = serde_json::to_string(resp).ok()?;
    Some(format!(
        "window.__clipdriftReply && window.__clipdriftReply({json});"
    ))
}
