//! 前后台本地 IPC 通信协议（Windows 命名管道 `\\.\pipe\clipdriftd-v1`，macOS Unix Socket `clipdriftd-v1.sock`）。
//!
//! 采用单行 JSON 请求-响应帧，严禁监听任何 TCP 端口，且所有响应字段严格脱敏。

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::config::TransportMode;
use crate::model::SyncEventSummary;

pub const WINDOWS_IPC_PIPE_NAME: &str = r"\\.\pipe\clipdriftd-v1";
pub const UNIX_IPC_SOCKET_FILENAME: &str = "clipdriftd-v1.sock";
pub const MAX_IPC_LINE_BYTES: usize = 256 * 1024;

/// 守护进程当前同步连接态分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionHealth {
    /// 已连接就绪（Relay 长连接在线，或 WebDAV 最近一次探测成功）。
    Connected,
    /// 正在连接或重连退避中。
    Connecting,
    /// 用户手动暂停同步。
    Paused,
    /// 服务端 429/503 限流退避中。
    RateLimited,
    /// 401/403 认证熔断或尚未配置凭据。
    NeedsAttention,
}

/// 由 `clipdriftd` 实时回传给托盘与 `clipdrift-ui` 的脱敏运行快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusSnapshot {
    pub version: String,
    pub pid: u32,
    pub mode: TransportMode,
    pub health: ConnectionHealth,
    pub status_text: String,
    pub paused: bool,
    /// 端到端加密口令 8 位核对短指纹（如 `A7F3-9C12`），未设置口令时为 `None`。
    pub key_fingerprint: Option<String>,
    /// 专用物理内存占用（Windows 任务管理器专用工作集 / macOS 活动监视器 `phys_footprint`）。
    pub memory_bytes: Option<u64>,
    /// 总常驻工作集（RSS）。
    pub rss_bytes: u64,
    /// 最近一条同步摘要文本（完全脱敏，例如 `← Lufe-PC · 纯文本 128 B`）。
    pub latest_summary_label: Option<String>,
    /// 最近最多 20 条脱敏同步事件流（由新到旧）。
    pub recent_events: Vec<SyncEventSummary>,
}

/// 管理界面或 CLI 发往常驻守护进程 `clipdriftd` 的本地控制指令。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum UiToDaemonCommand {
    Ping,
    GetStatus,
    /// 通知守护进程重新加载 `config.json` 与系统凭据库，并复位限流/熔断状态。
    ReloadConfig,
    SetPaused { paused: bool },
    /// 立即向远端拉取最新一条剪贴板。
    PullNow,
    /// 优雅停止守护进程。
    Shutdown,
}

/// 常驻守护进程回传给客户端的强类型响应。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DaemonResponse {
    Pong { version: String, pid: u32 },
    Status { snapshot: Box<DaemonStatusSnapshot> },
    Ack { message: String },
    Error { reason: String },
}

/// 将 IPC 消息编码为以 `\n` 结尾的单行 UTF-8 JSON 帧。
pub fn encode_ipc_line<T: Serialize>(msg: &T) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(msg).map_err(|e| format!("IPC JSON 序列化失败：{e}"))?;
    if bytes.len() > MAX_IPC_LINE_BYTES {
        return Err("IPC 消息体积超出安全上限".to_owned());
    }
    bytes.push(b'\n');
    Ok(bytes)
}

/// 解码单行 IPC JSON 帧。
pub fn decode_ipc_line<T: DeserializeOwned>(line: &str) -> Result<T, String> {
    if line.len() > MAX_IPC_LINE_BYTES {
        return Err("IPC 帧超出最大允许长度".to_owned());
    }
    serde_json::from_str(line.trim()).map_err(|e| format!("IPC JSON 解析失败：{e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_command_and_response_line_roundtrip() {
        let cmd = UiToDaemonCommand::SetPaused { paused: true };
        let bytes = encode_ipc_line(&cmd).expect("encode cmd");
        let parsed: UiToDaemonCommand =
            decode_ipc_line(std::str::from_utf8(&bytes).unwrap()).expect("decode cmd");
        assert_eq!(parsed, cmd);

        let resp = DaemonResponse::Pong {
            version: "0.2.0".to_owned(),
            pid: 4242,
        };
        let rbytes = encode_ipc_line(&resp).expect("encode resp");
        let rparsed: DaemonResponse =
            decode_ipc_line(std::str::from_utf8(&rbytes).unwrap()).expect("decode resp");
        assert_eq!(rparsed, resp);
    }
}
