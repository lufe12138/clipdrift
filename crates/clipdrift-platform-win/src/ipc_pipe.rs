//! Windows 本地命名管道 IPC 通道（`\\.\pipe\clipdriftd-v1`，Unix 平台测试回退至本地域套接字）。
//!
//! 启用 `PIPE_REJECT_REMOTE_CLIENTS` 严禁局域网访问，收到命令后立即向守护隐藏主窗口投递唤醒消息。

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use clipdrift_core::{
    DaemonResponse, UiToDaemonCommand, WINDOWS_IPC_PIPE_NAME, decode_ipc_line, encode_ipc_line,
};

use crate::PlatformError;
#[cfg(target_os = "windows")]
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
    endpoint: String,
    stop_flag: Arc<AtomicBool>,
    queue: IpcCommandQueue,
    thread: Option<JoinHandle<()>>,
}

impl LocalIpcServer {
    pub fn start_default() -> Result<Self, PlatformError> {
        let ep = default_ipc_endpoint()?;
        Self::start_on(&ep)
    }

    pub fn start_on(endpoint: &str) -> Result<Self, PlatformError> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let queue = IpcCommandQueue::new();

        let thread_endpoint = endpoint.to_owned();
        let thread_stop = Arc::clone(&stop_flag);
        let thread_queue = queue.clone();

        #[cfg(target_os = "windows")]
        let handle = thread::Builder::new()
            .name("clipdrift-ipc-win".to_owned())
            .spawn(move || {
                win_pipe::run_server_loop(&thread_endpoint, &thread_stop, &thread_queue);
            })
            .map_err(|e| PlatformError::Ipc(format!("启动 Windows 管道监听线程失败：{e}")))?;

        #[cfg(unix)]
        let handle = {
            let listener = unix_sock::bind_listener(&thread_endpoint)?;
            thread::Builder::new()
                .name("clipdrift-ipc-unix".to_owned())
                .spawn(move || {
                    unix_sock::run_server_loop(listener, &thread_stop, &thread_queue);
                })
                .map_err(|e| PlatformError::Ipc(format!("启动本地套接字监听线程失败：{e}")))?
        };

        Ok(Self {
            endpoint: endpoint.to_owned(),
            stop_flag,
            queue,
            thread: Some(handle),
        })
    }

    pub fn drain_pending(&self) -> Vec<PendingIpcRequest> {
        self.queue.drain_all()
    }
}

impl Drop for LocalIpcServer {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = wake_blocking_server(&self.endpoint);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.endpoint);
        }
    }
}

pub fn default_ipc_endpoint() -> Result<String, PlatformError> {
    #[cfg(target_os = "windows")]
    {
        Ok(WINDOWS_IPC_PIPE_NAME.to_owned())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = WINDOWS_IPC_PIPE_NAME;
        let dir = clipdrift_core::app_data_dir().map_err(|e| PlatformError::Ipc(e.to_string()))?;
        Ok(dir
            .join(clipdrift_core::UNIX_IPC_SOCKET_FILENAME)
            .to_string_lossy()
            .into_owned())
    }
}

pub fn send_ipc_command(
    command: &UiToDaemonCommand,
    timeout: Duration,
) -> Result<DaemonResponse, PlatformError> {
    let ep = default_ipc_endpoint()?;
    send_ipc_command_to(&ep, command, timeout)
}

pub fn send_ipc_command_to(
    endpoint: &str,
    command: &UiToDaemonCommand,
    timeout: Duration,
) -> Result<DaemonResponse, PlatformError> {
    #[cfg(target_os = "windows")]
    {
        win_pipe::send_command(endpoint, command, timeout)
    }
    #[cfg(unix)]
    {
        unix_sock::send_command(endpoint, command, timeout)
    }
}

fn dispatch_line_to_queue(line: &str, queue: &IpcCommandQueue) -> DaemonResponse {
    let command = match decode_ipc_line::<UiToDaemonCommand>(line) {
        Ok(cmd) => cmd,
        Err(reason) => return DaemonResponse::Error { reason },
    };

    let (reply_tx, reply_rx) = mpsc::channel();
    queue.push(PendingIpcRequest { command, reply_tx });

    #[cfg(target_os = "windows")]
    notify_main_loop_ipc_command();

    match reply_rx.recv_timeout(Duration::from_secs(10)) {
        Ok(resp) => resp,
        Err(_) => DaemonResponse::Error {
            reason: "后台守护主循环处理指令超时".to_owned(),
        },
    }
}

fn wake_blocking_server(endpoint: &str) -> Result<(), PlatformError> {
    #[cfg(target_os = "windows")]
    {
        win_pipe::poke_pipe(endpoint);
        Ok(())
    }
    #[cfg(unix)]
    {
        let _ = std::os::unix::net::UnixStream::connect(endpoint);
        Ok(())
    }
}

#[cfg(target_os = "windows")]
mod win_pipe {
    use clipdrift_core::MAX_IPC_LINE_BYTES;
    use windows::Win32::Foundation::{
        CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE,
        INVALID_HANDLE_VALUE,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
        FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_core::{HSTRING, PCWSTR};

    use super::*;

    const PIPE_BUFFER_SIZE: u32 = 64 * 1024;
    const PIPE_MAX_INSTANCES: u32 = 8;

    pub fn run_server_loop(endpoint: &str, stop_flag: &AtomicBool, queue: &IpcCommandQueue) {
        let pipe_name = HSTRING::from(endpoint);

        while !stop_flag.load(Ordering::SeqCst) {
            let handle = unsafe {
                CreateNamedPipeW(
                    PCWSTR(pipe_name.as_ptr()),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_MAX_INSTANCES,
                    PIPE_BUFFER_SIZE,
                    PIPE_BUFFER_SIZE,
                    5000,
                    None,
                )
            };

            if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
                thread::sleep(Duration::from_millis(120));
                continue;
            }

            let connected = unsafe {
                match ConnectNamedPipe(handle, None) {
                    Ok(()) => true,
                    Err(err) => err.code() == ERROR_PIPE_CONNECTED.to_hresult(),
                }
            };

            if stop_flag.load(Ordering::SeqCst) {
                unsafe {
                    let _ = DisconnectNamedPipe(handle);
                    let _ = CloseHandle(handle);
                }
                break;
            }

            if connected {
                handle_client_connection(handle, queue);
            }

            unsafe {
                let _ = FlushFileBuffers(handle);
                let _ = DisconnectNamedPipe(handle);
                let _ = CloseHandle(handle);
            }
        }
    }

    fn handle_client_connection(handle: HANDLE, queue: &IpcCommandQueue) {
        let Some(line) = read_line_from_handle(handle) else {
            return;
        };
        if line.trim().is_empty() {
            return;
        }
        let response = dispatch_line_to_queue(&line, queue);
        if let Ok(bytes) = encode_ipc_line(&response) {
            let _ = write_all_to_handle(handle, &bytes);
        }
    }

    pub fn poke_pipe(endpoint: &str) {
        let pipe_name = HSTRING::from(endpoint);
        unsafe {
            if let Ok(h) = CreateFileW(
                PCWSTR(pipe_name.as_ptr()),
                (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(0),
                None,
            ) && !h.is_invalid()
            {
                let _ = CloseHandle(h);
            }
        }
    }

    pub fn send_command(
        endpoint: &str,
        command: &UiToDaemonCommand,
        timeout: Duration,
    ) -> Result<DaemonResponse, PlatformError> {
        let payload = encode_ipc_line(command).map_err(PlatformError::Ipc)?;
        let pipe_name = HSTRING::from(endpoint);
        let timeout_ms = timeout.as_millis().clamp(200, 15_000) as u32;

        let handle = open_pipe_with_retry(&pipe_name, timeout_ms)?;

        let result = (|| {
            write_all_to_handle(handle, &payload)?;
            unsafe {
                let _ = FlushFileBuffers(handle);
            }
            let reply_line = read_line_from_handle(handle).ok_or_else(|| {
                PlatformError::Ipc("读取后台守护响应失败或管道已关闭".to_owned())
            })?;
            decode_ipc_line::<DaemonResponse>(&reply_line).map_err(PlatformError::Ipc)
        })();

        unsafe {
            let _ = CloseHandle(handle);
        }
        result
    }

    fn open_pipe_with_retry(pipe_name: &HSTRING, timeout_ms: u32) -> Result<HANDLE, PlatformError> {
        for attempt in 0..3 {
            let res = unsafe {
                CreateFileW(
                    PCWSTR(pipe_name.as_ptr()),
                    (FILE_GENERIC_READ | FILE_GENERIC_WRITE).0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAGS_AND_ATTRIBUTES(0),
                    None,
                )
            };
            match res {
                Ok(h) if !h.is_invalid() => return Ok(h),
                Ok(_) => {
                    return Err(PlatformError::Ipc("打开后台守护管道返回无效句柄".to_owned()));
                }
                Err(err) if err.code() == ERROR_PIPE_BUSY.to_hresult() && attempt < 2 => {
                    let waited = unsafe { WaitNamedPipeW(PCWSTR(pipe_name.as_ptr()), timeout_ms) };
                    if !waited.as_bool() {
                        return Err(PlatformError::Ipc("等待后台守护管道空闲超时".to_owned()));
                    }
                }
                Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
                    return Err(PlatformError::Ipc(
                        "后台守护进程 clipdriftd 当前未运行".to_owned(),
                    ));
                }
                Err(err) => {
                    return Err(PlatformError::Ipc(format!("连接后台守护管道失败：{err}")));
                }
            }
        }
        Err(PlatformError::Ipc("后台守护管道持续繁忙，请稍后重试".to_owned()))
    }

    fn write_all_to_handle(handle: HANDLE, mut data: &[u8]) -> Result<(), PlatformError> {
        while !data.is_empty() {
            let mut written: u32 = 0;
            unsafe {
                WriteFile(handle, Some(data), Some(&raw mut written), None)
                    .map_err(|e| PlatformError::Ipc(format!("写入后台管道失败：{e}")))?;
            }
            if written == 0 {
                return Err(PlatformError::Ipc("写入后台管道返回 0 字节".to_owned()));
            }
            data = &data[written as usize..];
        }
        Ok(())
    }

    fn read_line_from_handle(handle: HANDLE) -> Option<String> {
        let mut collected = Vec::with_capacity(512);
        let mut chunk = [0u8; 4096];
        loop {
            let mut bytes_read: u32 = 0;
            let ok = unsafe {
                ReadFile(handle, Some(&mut chunk), Some(&raw mut bytes_read), None).is_ok()
            };
            if !ok || bytes_read == 0 {
                break;
            }
            let slice = &chunk[..bytes_read as usize];
            if let Some(pos) = slice.iter().position(|&b| b == b'\n') {
                collected.extend_from_slice(&slice[..=pos]);
                break;
            }
            collected.extend_from_slice(slice);
            if collected.len() > MAX_IPC_LINE_BYTES {
                return None;
            }
        }
        if collected.is_empty() {
            return None;
        }
        String::from_utf8(collected).ok()
    }
}

#[cfg(unix)]
mod unix_sock {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    use super::*;

    pub fn bind_listener(endpoint: &str) -> Result<UnixListener, PlatformError> {
        let path = Path::new(endpoint);
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        UnixListener::bind(path)
            .map_err(|e| PlatformError::Ipc(format!("创建本地套接字失败 ({endpoint})：{e}")))
    }

    pub fn run_server_loop(
        listener: UnixListener,
        stop_flag: &AtomicBool,
        queue: &IpcCommandQueue,
    ) {
        for stream_res in listener.incoming() {
            if stop_flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut stream) = stream_res else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

            let mut line = String::new();
            let mut reader = BufReader::new(&stream);
            if reader.read_line(&mut line).is_ok() && !line.trim().is_empty() {
                let response = dispatch_line_to_queue(&line, queue);
                if let Ok(bytes) = encode_ipc_line(&response) {
                    let _ = stream.write_all(&bytes);
                    let _ = stream.flush();
                }
            }
        }
    }

    pub fn send_command(
        endpoint: &str,
        command: &UiToDaemonCommand,
        timeout: Duration,
    ) -> Result<DaemonResponse, PlatformError> {
        let payload = encode_ipc_line(command).map_err(PlatformError::Ipc)?;
        let mut stream = UnixStream::connect(endpoint)
            .map_err(|_| PlatformError::Ipc("后台守护进程 clipdriftd 当前未运行".to_owned()))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        stream
            .write_all(&payload)
            .map_err(|e| PlatformError::Ipc(format!("写入本地套接字失败：{e}")))?;
        stream
            .flush()
            .map_err(|e| PlatformError::Ipc(format!("刷新本地套接字失败：{e}")))?;

        let mut line = String::new();
        let mut reader = BufReader::new(&stream);
        let n = reader
            .read_line(&mut line)
            .map_err(|e| PlatformError::Ipc(format!("读取后台响应失败：{e}")))?;
        if n == 0 {
            return Err(PlatformError::Ipc("后台守护连接已关闭".to_owned()));
        }
        decode_ipc_line::<DaemonResponse>(&line).map_err(PlatformError::Ipc)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn win_crate_local_ipc_fallback_roundtrip() {
        let sock = std::env::temp_dir()
            .join(format!("clipdrift-win-ipc-test-{}.sock", std::process::id()))
            .to_string_lossy()
            .into_owned();
        let server = LocalIpcServer::start_on(&sock).expect("start server");

        let client_sock = sock.clone();
        let client_thread = thread::spawn(move || {
            send_ipc_command_to(&client_sock, &UiToDaemonCommand::Ping, Duration::from_secs(3))
        });

        for _ in 0..80 {
            let pending = server.drain_pending();
            if let Some(req) = pending.into_iter().next() {
                assert_eq!(req.command, UiToDaemonCommand::Ping);
                req.respond(DaemonResponse::Pong {
                    version: "0.2.0".to_owned(),
                    pid: 77,
                });
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        let resp = client_thread.join().unwrap().expect("client response");
        assert_eq!(
            resp,
            DaemonResponse::Pong {
                version: "0.2.0".to_owned(),
                pid: 77
            }
        );
    }
}
