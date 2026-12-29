use std::fmt;
use std::sync::Mutex;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use clipdrift_core::{EnvelopeMeta, SecretString};
use clipdrift_crypto::EncryptedPackage;
use ureq::Agent;
use ureq::http::Request;

use crate::http_client::{build_sync_http_agent, parse_retry_after_secs};
use crate::{PollHeadResult, RATE_LIMIT_BACKOFF_SECS, SyncTransport, TransportError};

const HEAD_FILENAME: &str = "clipdrift-head.json";

/// WebDAV 通道同步客户端（支持坚果云、Alist、Nextcloud 及自建 WebDAV）。
pub struct WebDavTransport {
    root_url: String,
    username: String,
    password: SecretString,
    device_tag: String,
    agent: Agent,
    last_uploaded_blob: Mutex<Option<String>>,
}

impl fmt::Debug for WebDavTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebDavTransport")
            .field("root_url", &self.root_url)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl WebDavTransport {
    pub fn new(
        endpoint_url: impl Into<String>,
        username: impl Into<String>,
        password: SecretString,
        device_id: &str,
    ) -> Result<Self, TransportError> {
        let normalized = normalize_root_url(&endpoint_url.into())?;
        let device_tag: String = device_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(12)
            .collect();
        let device_tag = if device_tag.is_empty() {
            "dev".to_owned()
        } else {
            device_tag
        };

        Ok(Self {
            root_url: normalized,
            username: username.into(),
            password,
            device_tag,
            agent: build_sync_http_agent(Duration::from_secs(45)),
            last_uploaded_blob: Mutex::new(None),
        })
    }

    fn auth_header_value(&self) -> String {
        let mut raw = String::with_capacity(self.username.len() + 1 + self.password.expose().len());
        raw.push_str(&self.username);
        raw.push(':');
        raw.push_str(self.password.expose());
        let encoded = BASE64.encode(raw.as_bytes());
        format!("Basic {encoded}")
    }

    fn join_path(&self, rel: &str) -> String {
        let trimmed = rel.trim_start_matches('/');
        format!("{}{}", self.root_url, trimmed)
    }

    fn put_bytes(
        &self,
        url: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<u16, TransportError> {
        let resp = self
            .agent
            .put(url)
            .header("Authorization", &self.auth_header_value())
            .header("Content-Type", content_type)
            .send(body)
            .map_err(|e| TransportError::Network(format!("WebDAV PUT 请求失败：{e}")))?;

        let status = resp.status().as_u16();
        let retry_after = resp
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        classify_write_status(status, retry_after.as_deref())?;
        Ok(status)
    }

    fn mkcol(&self, url: &str) -> Result<(), TransportError> {
        let req = Request::builder()
            .method("MKCOL")
            .uri(url)
            .header("Authorization", self.auth_header_value())
            .body(())
            .map_err(|e| TransportError::Protocol(format!("构造 MKCOL 请求失败：{e}")))?;

        let resp = self
            .agent
            .run(req)
            .map_err(|e| TransportError::Network(format!("WebDAV MKCOL 请求失败：{e}")))?;
        let status = resp.status().as_u16();
        // 201 Created / 405 Method Not Allowed（目录已存在）都视为就绪
        if (200..300).contains(&status) || status == 405 {
            return Ok(());
        }
        let retry_after = resp
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        classify_write_status(status, retry_after.as_deref())
    }

    fn try_move(&self, from_url: &str, dest_url: &str) -> Result<bool, TransportError> {
        let req = Request::builder()
            .method("MOVE")
            .uri(from_url)
            .header("Authorization", self.auth_header_value())
            .header("Destination", dest_url)
            .header("Overwrite", "T")
            .body(())
            .map_err(|e| TransportError::Protocol(format!("构造 MOVE 请求失败：{e}")))?;

        let resp = self
            .agent
            .run(req)
            .map_err(|e| TransportError::Network(format!("WebDAV MOVE 请求失败：{e}")))?;
        let status = resp.status().as_u16();
        if (200..300).contains(&status) {
            return Ok(true);
        }
        if matches!(status, 401) {
            return Err(TransportError::AuthFailed {
                status,
                message: "WebDAV 账号或应用密码无效，请检查凭据".to_owned(),
            });
        }
        if matches!(status, 429 | 503) {
            let retry_after = resp
                .headers()
                .get("Retry-After")
                .and_then(|v| v.to_str().ok());
            return Err(rate_limit_error(status, retry_after));
        }
        // 部分网盘（或只读 MOVE 限制）返回 400/403/405/501/502 时，由上层降级直接 PUT
        Ok(false)
    }

    fn delete_silent(&self, rel: &str) {
        let url = self.join_path(rel);
        let _ = self
            .agent
            .delete(&url)
            .header("Authorization", &self.auth_header_value())
            .call();
    }
}

impl SyncTransport for WebDavTransport {
    fn upload_package(&self, pkg: &EncryptedPackage) -> Result<(), TransportError> {
        // 1. 大载荷先传 blobs/<event_id>.enc，确保接收端读到 head 时 blob 已完整就绪
        if let (Some(blob_name), Some(blob_bytes)) =
            (&pkg.meta.blob_name, &pkg.blob_ciphertext)
        {
            let blob_url = self.join_path(blob_name);
            let first = self
                .agent
                .put(&blob_url)
                .header("Authorization", &self.auth_header_value())
                .header("Content-Type", "application/octet-stream")
                .send(blob_bytes.as_slice())
                .map_err(|e| TransportError::Network(format!("上传密文大文件失败：{e}")))?;
            let status = first.status().as_u16();
            if status == 404 || status == 409 {
                // blobs/ 子目录不存在时自动创建后再上传一次
                self.mkcol(&self.join_path("blobs/"))?;
                self.put_bytes(&blob_url, "application/octet-stream", blob_bytes)?;
            } else {
                let retry_after = first
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                classify_write_status(status, retry_after.as_deref())?;
            }
        }

        // 2. 写 clipdrift-head.json（优先写临时文件再 MOVE 原子替换，不支持 MOVE 时降级直接 PUT）
        let head_json = serde_json::to_vec(&pkg.meta)
            .map_err(|e| TransportError::Protocol(format!("序列化 EnvelopeMeta 失败：{e}")))?;
        let head_url = self.join_path(HEAD_FILENAME);
        let tmp_rel = format!("clipdrift-head.{}.tmp", self.device_tag);
        let tmp_url = self.join_path(&tmp_rel);

        let moved = match self.put_bytes(&tmp_url, "application/json", &head_json) {
            Ok(_) => match self.try_move(&tmp_url, &head_url) {
                Ok(true) => true,
                Ok(false) => {
                    self.delete_silent(&tmp_rel);
                    false
                }
                Err(err) => {
                    self.delete_silent(&tmp_rel);
                    return Err(err);
                }
            },
            Err(err) if err.is_auth_failure() || matches!(err, TransportError::RateLimited { .. }) => {
                return Err(err);
            }
            Err(_) => false,
        };

        if !moved {
            self.put_bytes(&head_url, "application/json", &head_json)?;
        }

        // 3. 顺手异步/静默清理本机上一次上传的旧 blob，防止网盘堆积垃圾文件
        let prev_blob = {
            let mut guard = self
                .last_uploaded_blob
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let old = guard.clone();
            if let Some(new_blob) = &pkg.meta.blob_name {
                *guard = Some(new_blob.clone());
            } else {
                *guard = None;
            }
            old
        };
        if let Some(old_blob) = prev_blob
            && pkg.meta.blob_name.as_deref() != Some(old_blob.as_str())
        {
            self.delete_silent(&old_blob);
        }

        Ok(())
    }

    fn poll_head(&self, last_etag: Option<&str>) -> Result<PollHeadResult, TransportError> {
        let head_url = self.join_path(HEAD_FILENAME);
        let mut req = self
            .agent
            .get(&head_url)
            .header("Authorization", &self.auth_header_value());

        if let Some(etag) = last_etag
            && !etag.trim().is_empty()
        {
            req = req.header("If-None-Match", etag);
        }

        let mut resp = req
            .call()
            .map_err(|e| TransportError::Network(format!("拉取 WebDAV 头部失败：{e}")))?;

        let status = resp.status().as_u16();
        match status {
            304 => Ok(PollHeadResult::Unchanged),
            404 => Ok(PollHeadResult::Empty),
            200..=299 => {
                let etag = resp
                    .headers()
                    .get("ETag")
                    .or_else(|| resp.headers().get("etag"))
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);

                // head JSON 正常小于 128 KiB（即使含 64 KiB 内联 Base64 密文约 90 KiB）
                let bytes = resp
                    .body_mut()
                    .with_config()
                    .limit(256 * 1024)
                    .read_to_vec()
                    .map_err(|e| {
                        TransportError::Protocol(format!("读取 WebDAV 头部正文失败：{e}"))
                    })?;
                let meta: EnvelopeMeta = serde_json::from_slice(&bytes).map_err(|e| {
                    TransportError::Protocol(format!("解析 clipdrift-head.json 失败：{e}"))
                })?;
                meta.validate_basic()
                    .map_err(|e| TransportError::Protocol(e.to_string()))?;

                Ok(PollHeadResult::Updated {
                    meta: Box::new(meta),
                    etag,
                })
            }
            401 | 403 => Err(TransportError::AuthFailed {
                status,
                message: "WebDAV 认证失败或无权限访问该目录，请检查用户名与应用密码".to_owned(),
            }),
            429 | 503 => {
                let retry_after = resp
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok());
                Err(rate_limit_error(status, retry_after))
            }
            301 | 302 | 307 | 308 => Err(TransportError::Protocol(format!(
                "WebDAV 服务器返回重定向（HTTP {status}），出于凭据安全已拒绝自动跟随，请填写最终直连地址"
            ))),
            other => Err(TransportError::HttpStatus {
                status: other,
                message: "拉取 WebDAV 同步头部失败".to_owned(),
            }),
        }
    }

    fn download_blob(&self, blob_name: &str, max_bytes: usize) -> Result<Vec<u8>, TransportError> {
        validate_relative_blob_name(blob_name)?;
        let url = self.join_path(blob_name);
        let mut resp = self
            .agent
            .get(&url)
            .header("Authorization", &self.auth_header_value())
            .call()
            .map_err(|e| TransportError::Network(format!("下载 WebDAV 密文文件失败：{e}")))?;

        let status = resp.status().as_u16();
        match status {
            200..=299 => resp
                .body_mut()
                .with_config()
                .limit(max_bytes as u64)
                .read_to_vec()
                .map_err(|e| TransportError::Protocol(format!("读取密文大文件失败：{e}"))),
            404 => Err(TransportError::NotFound(format!("未找到密文文件 {blob_name}"))),
            401 | 403 => Err(TransportError::AuthFailed {
                status,
                message: "WebDAV 下载认证失败，请更新凭据".to_owned(),
            }),
            429 | 503 => {
                let retry_after = resp
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok());
                Err(rate_limit_error(status, retry_after))
            }
            other => Err(TransportError::HttpStatus {
                status: other,
                message: format!("下载密文文件 {blob_name} 失败"),
            }),
        }
    }

    fn test_connection(&self) -> Result<String, TransportError> {
        let req = Request::builder()
            .method("PROPFIND")
            .uri(&self.root_url)
            .header("Authorization", self.auth_header_value())
            .header("Depth", "0")
            .body(())
            .map_err(|e| TransportError::Protocol(format!("构造 PROPFIND 请求失败：{e}")))?;

        let resp = self
            .agent
            .run(req)
            .map_err(|e| TransportError::Network(format!("WebDAV 连通性探测失败：{e}")))?;
        let status = resp.status().as_u16();
        match status {
            200..=299 => Ok(format!("WebDAV 目录连接正常（HTTP {status}）")),
            401 | 403 => Err(TransportError::AuthFailed {
                status,
                message: "WebDAV 账号或应用密码认证失败".to_owned(),
            }),
            404 => Err(TransportError::NotFound(
                "指定的 WebDAV 同步目录不存在，请先在网盘中创建该文件夹".to_owned(),
            )),
            429 | 503 => {
                let retry_after = resp
                    .headers()
                    .get("Retry-After")
                    .and_then(|v| v.to_str().ok());
                Err(rate_limit_error(status, retry_after))
            }
            301 | 302 | 307 | 308 => Err(TransportError::Protocol(format!(
                "WebDAV 返回重定向（HTTP {status}），出于安全禁止自动重定向，请补充末尾斜杠或使用最终地址"
            ))),
            other => Err(TransportError::HttpStatus {
                status: other,
                message: "WebDAV 连通性探测返回异常状态码".to_owned(),
            }),
        }
    }
}

fn normalize_root_url(raw: &str) -> Result<String, TransportError> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return Err(TransportError::Protocol(
            "WebDAV 地址必须以 https:// 或 http:// 开头".to_owned(),
        ));
    }
    if trimmed.ends_with('/') {
        Ok(trimmed.to_owned())
    } else {
        Ok(format!("{trimmed}/"))
    }
}

fn validate_relative_blob_name(blob_name: &str) -> Result<(), TransportError> {
    if !blob_name.starts_with("blobs/")
        || !blob_name.ends_with(".enc")
        || blob_name.contains("..")
    {
        return Err(TransportError::Protocol(format!(
            "拒绝访问非法的 blob 路径：{blob_name}"
        )));
    }
    Ok(())
}

fn classify_write_status(status: u16, retry_after: Option<&str>) -> Result<(), TransportError> {
    match status {
        200..=299 => Ok(()),
        401 | 403 => Err(TransportError::AuthFailed {
            status,
            message: "WebDAV 写入认证失败或目录无写权限".to_owned(),
        }),
        429 | 503 => Err(rate_limit_error(status, retry_after)),
        301 | 302 | 307 | 308 => Err(TransportError::Protocol(format!(
            "WebDAV 写入收到重定向（HTTP {status}），已拒绝跟随以防凭据泄露"
        ))),
        other => Err(TransportError::HttpStatus {
            status: other,
            message: "WebDAV 写入失败".to_owned(),
        }),
    }
}

fn rate_limit_error(status: u16, retry_after: Option<&str>) -> TransportError {
    let wait = parse_retry_after_secs(retry_after)
        .map(|d| d.as_secs())
        .unwrap_or(RATE_LIMIT_BACKOFF_SECS[0]);
    TransportError::RateLimited {
        status,
        retry_after_secs: wait,
        message: "网盘请求过于频繁或服务繁忙，将自动退避重试".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    use clipdrift_core::{ClipboardPayload, fill_random_bytes};
    use clipdrift_crypto::{MasterKey, decrypt_envelope, encrypt_payload, generate_kdf_salt};

    use super::*;

    type MockFileStore = Arc<Mutex<HashMap<String, (Vec<u8>, String)>>>;

    /// 极简本地 Mock WebDAV 服务器（支持 PROPFIND / MKCOL / PUT / MOVE / GET+ETag / DELETE）。
    struct MockWebDavServer {
        base_url: String,
        stop: Arc<AtomicBool>,
        handle: Option<thread::JoinHandle<()>>,
        files: MockFileStore,
    }

    impl MockWebDavServer {
        fn start(expected_user: &str, expected_pass: &str) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock webdav");
            let addr = listener.local_addr().expect("local addr");
            listener.set_nonblocking(true).expect("nonblocking");

            let stop = Arc::new(AtomicBool::new(false));
            let files: MockFileStore = Arc::new(Mutex::new(HashMap::new()));

            let expected_auth = format!(
                "Basic {}",
                BASE64.encode(format!("{expected_user}:{expected_pass}"))
            );
            let stop_bg = Arc::clone(&stop);
            let files_bg = Arc::clone(&files);

            let handle = thread::spawn(move || {
                let mut etag_seq = 0u64;
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                            handle_webdav_conn(&mut stream, &expected_auth, &files_bg, &mut etag_seq);
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            });

            Self {
                base_url: format!("http://{addr}/dav/ClipDrift/"),
                stop,
                handle: Some(handle),
                files,
            }
        }
    }

    impl Drop for MockWebDavServer {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn handle_webdav_conn(
        stream: &mut std::net::TcpStream,
        expected_auth: &str,
        files: &MockFileStore,
        etag_seq: &mut u64,
    ) {
        let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
        let mut req_line = String::new();
        if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
            return;
        }
        let parts: Vec<&str> = req_line.split_whitespace().collect();
        if parts.len() < 2 {
            return;
        }
        let method = parts[0];
        let path = parts[1].to_owned();

        let mut headers = HashMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            return;
        }

        if headers.get("authorization").map(String::as_str) != Some(expected_auth) {
            let _ = write!(
                stream,
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            return;
        }

        match method {
            "PROPFIND" => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 207 Multi-Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            "MKCOL" => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            "PUT" => {
                *etag_seq += 1;
                let etag = format!("\"v{etag_seq}\"");
                files.lock().unwrap().insert(path, (body, etag));
                let _ = write!(
                    stream,
                    "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            "MOVE" => {
                let dest_raw = headers.get("destination").cloned().unwrap_or_default();
                let dest_path = dest_raw
                    .find("/dav/")
                    .map(|idx| dest_raw[idx..].to_owned())
                    .unwrap_or(dest_raw);
                let mut map = files.lock().unwrap();
                if let Some((data, _)) = map.remove(&path) {
                    *etag_seq += 1;
                    map.insert(dest_path, (data, format!("\"v{etag_seq}\"")));
                    let _ = write!(
                        stream,
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                } else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                }
            }
            "DELETE" => {
                files.lock().unwrap().remove(&path);
                let _ = write!(
                    stream,
                    "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
            "GET" => {
                let map = files.lock().unwrap();
                if let Some((data, etag)) = map.get(&path) {
                    if headers.get("if-none-match").map(String::as_str) == Some(etag.as_str()) {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                    } else {
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nETag: {etag}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = stream.write_all(data);
                    }
                } else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    );
                }
            }
            _ => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
            }
        }
    }

    #[test]
    fn webdav_e2e_text_and_large_png_with_etag_and_blob_cleanup() {
        let server = MockWebDavServer::start("alice", "app-pass-123");
        let salt = generate_kdf_salt();
        let key = MasterKey::derive(&SecretString::new("sync-pass"), &salt).expect("derive");

        let client_a = WebDavTransport::new(
            &server.base_url,
            "alice",
            SecretString::new("app-pass-123"),
            "dev-mac-001",
        )
        .expect("client a");
        let client_b = WebDavTransport::new(
            &server.base_url,
            "alice",
            SecretString::new("app-pass-123"),
            "dev-win-002",
        )
        .expect("client b");

        // 错误密码必须触发 AuthFailed
        let bad_client = WebDavTransport::new(
            &server.base_url,
            "alice",
            SecretString::new("wrong-pass"),
            "dev-bad",
        )
        .expect("bad client");
        assert!(matches!(
            bad_client.test_connection(),
            Err(TransportError::AuthFailed { status: 401, .. })
        ));

        assert!(client_a.test_connection().is_ok());
        assert_eq!(client_b.poll_head(None).expect("empty"), PollHeadResult::Empty);

        // 1) A 上传内联文本 -> B 拉取并验证 ETag 304 零下载
        let text_payload = ClipboardPayload::text("WebDAV 端到端加密文本同步测试");
        let text_pkg = encrypt_payload(&key, &salt, "dev-mac-001", "MacBook", &text_payload)
            .expect("encrypt text");
        client_a.upload_package(&text_pkg).expect("upload text");

        let (meta1, etag1) = match client_b.poll_head(None).expect("poll text") {
            PollHeadResult::Updated { meta, etag } => (meta, etag.expect("etag")),
            other => panic!("unexpected poll result: {other:?}"),
        };
        let dec1 = decrypt_envelope(&key, &meta1, None).expect("decrypt text");
        assert_eq!(dec1.payload, text_payload);

        // 相同 ETag 必须返回 Unchanged (304)
        assert_eq!(
            client_b.poll_head(Some(&etag1)).expect("poll 304"),
            PollHeadResult::Unchanged
        );

        // 2) A 上传大 PNG 图片（走 blob 路径）-> B 拉取并校验像素完整
        let mut rgba = vec![0u8; 180 * 180 * 4];
        fill_random_bytes(&mut rgba);
        let img_payload = ClipboardPayload::from_rgba8(180, 180, &rgba).expect("png");
        let img_pkg = encrypt_payload(&key, &salt, "dev-mac-001", "MacBook", &img_payload)
            .expect("encrypt img");
        let first_blob = img_pkg.meta.blob_name.clone().expect("blob name");
        client_a.upload_package(&img_pkg).expect("upload img");

        let (meta2, _etag2) = match client_b.poll_head(Some(&etag1)).expect("poll img") {
            PollHeadResult::Updated { meta, etag } => (meta, etag),
            other => panic!("unexpected poll result: {other:?}"),
        };
        let blob_bytes = client_b
            .download_blob(meta2.blob_name.as_deref().unwrap(), 12 * 1024 * 1024)
            .expect("download blob");
        let dec2 = decrypt_envelope(&key, &meta2, Some(&blob_bytes)).expect("decrypt img");
        assert_eq!(dec2.payload, img_payload);

        // 3) A 再传一条小文本后，旧的大图片 blob 应被自动清理，避免网盘堆积
        let text_pkg2 = encrypt_payload(
            &key,
            &salt,
            "dev-mac-001",
            "MacBook",
            &ClipboardPayload::text("after image"),
        )
        .expect("encrypt text2");
        client_a.upload_package(&text_pkg2).expect("upload text2");
        let map = server.files.lock().unwrap();
        assert!(
            !map.contains_key(&format!("/dav/ClipDrift/{first_blob}")),
            "old blob should be cleaned up after newer upload"
        );
    }
}
