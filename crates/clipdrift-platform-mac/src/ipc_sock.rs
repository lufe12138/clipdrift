//! macOS 本地 Unix 域套接字 IPC 通道（`~/Library/Application Support/ClipDrift/clipdriftd-v1.sock`）。
//!
//! 严禁开放任何 TCP 端口，权限锁定 `0o600` 仅限当前用户，收到指令后立即唤醒 AppKit 主事件循环处理。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
#[cfg(unix)]
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[cfg(unix)]
use clipdrift_core::{decode_ipc_line, encode_ipc_line};
use clipdrift_core::{DaemonResponse, UNIX_IPC_SOCKET_FILENAME, UiToDaemonCommand, app_data_dir};

use crate::PlatformError;
#[cfg(target_os = "macos")]
use crate::runtime::notify_main_loop_ipc_command;

pub struct PendingIpcRequest {
    pub command: UiToDaemonCommand,
    reply_tx: mpsc::Sender<DaemonResponse>,
}

impl PendingIpcRequest {
    pub fn respond(self, response: DaemonResponse) {
        let _ = self.reply_tx.send(response);
    }
}

#[derive(Clone, Default)]
pub struct IpcCommandQueue {
    inner: Arc<Mutex<VecDeque<PendingIpcRequest>>>,
}

impl IpcCommandQueue {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&self, req: PendingIpcRequest) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.push_back(req);
        }
    }

    pub fn drain_all(&self) -> Vec<PendingIpcRequest> {
        let Ok(mut guard) = self.inner.lock() else {
            return Vec::new();
        };
        guard.drain(..).collect()
    }
}

pub struct LocalIpcServer {
    #[cfg(unix)]
    endpoint: String,
    stop_flag: Arc<AtomicBool>,
    queue: IpcCommandQueue,
    #[cfg(unix)]
    thread: Option<JoinHandle<()>>,
}

impl LocalIpcServer {
    pub fn start_default() -> Result<Self, PlatformError> {
        let endpoint = default_ipc_endpoint()?;
        Self::start_on(&endpoint)
    }

    pub fn start_on(endpoint: &str) -> Result<Self, PlatformError> {
        #[cfg(unix)]
        {
            let stop_flag = Arc::new(AtomicBool::new(false));
            let queue = IpcCommandQueue::new();
            let listener = unix_sock::bind_listener(endpoint)?;
            let thread_stop = Arc::clone(&stop_flag);
            let thread_queue = queue.clone();
            let handle = thread::Builder::new()
                .name("clipdrift-ipc-mac".to_owned())
                .spawn(move || {
                    unix_sock::run_server_loop(listener, &thread_stop, &thread_queue);
                })
                .map_err(|e| PlatformError::Ipc(format!("启动本地套接字监听线程失败：{e}")))?;
            Ok(Self {
                endpoint: endpoint.to_owned(),
                stop_flag,
                queue,
                thread: Some(handle),
            })
        }

        #[cfg(not(unix))]
        {
            let _ = endpoint;
            Err(PlatformError::Ipc(
                "Unix 域套接字仅在 macOS/Unix 平台可用".to_owned(),
            ))
        }
    }

    pub fn drain_pending(&self) -> Vec<PendingIpcRequest> {
        self.queue.drain_all()
    }
}

impl Drop for LocalIpcServer {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(unix)]
        {
            let _ = std::os::unix::net::UnixStream::connect(&self.endpoint);
            if let Some(handle) = self.thread.take() {
                let _ = handle.join();
            }
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

pub fn default_ipc_endpoint() -> Result<String, PlatformError> {
    let dir = app_data_dir().map_err(|e| PlatformError::Ipc(e.to_string()))?;
    Ok(dir
        .join(UNIX_IPC_SOCKET_FILENAME)
        .to_string_lossy()
        .into_owned())
}

pub fn send_ipc_command(
    cmd: &UiToDaemonCommand,
    timeout: Duration,
) -> Result<DaemonResponse, PlatformError> {
    let endpoint = default_ipc_endpoint()?;
    send_ipc_command_to(&endpoint, cmd, timeout)
}

pub fn send_ipc_command_to(
    endpoint: &str,
    cmd: &UiToDaemonCommand,
    timeout: Duration,
) -> Result<DaemonResponse, PlatformError> {
    #[cfg(unix)]
    {
        unix_sock::send_client_command(endpoint, cmd, timeout)
    }

    #[cfg(not(unix))]
    {
        let _ = (endpoint, cmd, timeout);
        Err(PlatformError::Ipc(
            "Unix 域套接字仅在 macOS/Unix 平台可用".to_owned(),
        ))
    }
}

#[cfg(unix)]
mod unix_sock {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use super::*;

    pub(super) fn bind_listener(endpoint: &str) -> Result<UnixListener, PlatformError> {
        let path = Path::new(endpoint);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| PlatformError::Ipc(format!("创建 IPC 目录失败：{e}")))?;
        }
        if path.exists() {
            let _ = fs::remove_file(path);
        }
        let listener = UnixListener::bind(path)
            .map_err(|e| PlatformError::Ipc(format!("绑定本地套接字失败：{e}")))?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        Ok(listener)
    }

    pub(super) fn run_server_loop(
        listener: UnixListener,
        stop_flag: &AtomicBool,
        queue: &IpcCommandQueue,
    ) {
        for incoming in listener.incoming() {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = incoming else {
                continue;
            };
            handle_stream(stream, queue);
        }
    }

    fn handle_stream(mut stream: UnixStream, queue: &IpcCommandQueue) {
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

        let Ok(cloned) = stream.try_clone() else {
            return;
        };
        let mut reader = BufReader::new(cloned);
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 {
            return;
        }

        let response = match decode_ipc_line::<UiToDaemonCommand>(&line) {
            Ok(command) => {
                let (reply_tx, reply_rx) = mpsc::channel();
                queue.push(PendingIpcRequest { command, reply_tx });
                #[cfg(target_os = "macos")]
                notify_main_loop_ipc_command();
                reply_rx
                    .recv_timeout(Duration::from_secs(8))
                    .unwrap_or_else(|_| DaemonResponse::Error {
                        reason: "后台守护主线程响应超时".to_owned(),
                    })
            }
            Err(err) => DaemonResponse::Error {
                reason: format!("IPC 指令格式错误：{err}"),
            },
        };

        if let Ok(encoded) = encode_ipc_line(&response) {
            let _ = stream.write_all(&encoded);
            let _ = stream.flush();
        }
    }

    pub(super) fn send_client_command(
        endpoint: &str,
        cmd: &UiToDaemonCommand,
        timeout: Duration,
    ) -> Result<DaemonResponse, PlatformError> {
        let mut stream = UnixStream::connect(endpoint)
            .map_err(|e| PlatformError::Ipc(format!("后台守护进程 clipdriftd 当前未运行：{e}")))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));

        let payload = encode_ipc_line(cmd).map_err(PlatformError::Ipc)?;
        stream
            .write_all(&payload)
            .map_err(|e| PlatformError::Ipc(format!("发送 IPC 指令失败：{e}")))?;
        stream
            .flush()
            .map_err(|e| PlatformError::Ipc(format!("刷新 IPC 通道失败：{e}")))?;

        let mut reader = BufReader::new(stream);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .map_err(|e| PlatformError::Ipc(format!("读取后台守护响应失败：{e}")))?;
        decode_ipc_line::<DaemonResponse>(&resp_line).map_err(PlatformError::Ipc)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn mac_unix_socket_ipc_roundtrip() {
        let endpoint = std::env::temp_dir()
            .join(format!("clipdrift-ipc-test-{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let server = LocalIpcServer::start_on(&endpoint).expect("start server");

        let client_ep = endpoint.clone();
        let client = thread::spawn(move || {
            send_ipc_command_to(&client_ep, &UiToDaemonCommand::Ping, Duration::from_secs(2))
        });

        for _ in 0..80 {
            let pending = server.drain_pending();
            if !pending.is_empty() {
                for req in pending {
                    assert_eq!(req.command, UiToDaemonCommand::Ping);
                    req.respond(DaemonResponse::Pong {
                        version: "0.2.0".to_owned(),
                        pid: 1234,
                    });
                }
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let resp = client.join().expect("join").expect("pong");
        assert_eq!(
            resp,
            DaemonResponse::Pong {
                version: "0.2.0".to_owned(),
                pid: 1234
            }
        );
    }
}
