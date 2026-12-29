# ClipDrift 跨端同步与加密协议规范（`clipdrift-v1`）

本规范定义 ClipDrift 原生同步的数据模型、端到端加密（E2EE）信封格式、WebDAV 目录布局与自建中继 `clipdrift-relay` 通信协议。**WebDAV 与 Relay 共享完全一致的加密信封格式**，确保两套传输层可无缝切换，且任意托管服务端均为零知识（Zero-Knowledge）。

---

## 一、端到端加密设计（E2EE）

### 1. 密钥派生（KDF）

用户在多台设备输入相同的**同步口令（Sync Passphrase）**与**房间标识（Room ID / 同步目录盐值）**：

- 算法：**Argon2id**（固定版本 `0x13`）
- 参数基准（兼顾桌面安全与启动耗时 < 150ms）：
  - `m_cost = 65536`（64 MiB）
  - `t_cost = 3`（迭代 3 轮）
  - `p_cost = 1`
  - `output_len = 32` 字节（256-bit `master_key`）
- 盐值 `salt`（16 字节）：
  - 首次初始化同步目录/房间时由第一台设备用操作系统安全随机数（CSPRNG）生成并写入元信息 `kdf_salt`（Base64），后续设备读取同一 `kdf_salt` 派生出完全一致的 `master_key`；
  - 客户端在系统凭据库中缓存口令（或派生密钥材料），并计算 **口令核对短指纹** `key_fingerprint = HEX(BLAKE3/SHA256("clipdrift-v1-fp" || master_key)[0..4])`（8 位十六进制，如 `A7F3-9C12`），展示在设置页让用户一眼确认多台设备口令完全一致，而不会泄露密钥本身。

### 2. 载荷加密（AEAD）

- 算法：**XChaCha20-Poly1305**（24 字节随机 Nonce，每次加密强制由 CSPRNG 重新生成，永不复用）
- **关联认证数据（AAD）**：将信封未加密的路由头字段规范化串联后作为 AAD 绑定进 Poly1305 标签：
  ```text
  aad = "clipdrift-v1|" || event_id || "|" || source_device_id || "|" || kind || "|" || created_at_ms
  ```
  任何第三方篡改 `event_id`、`kind`、`source_device_id` 或密文主体都会导致解密鉴权直接失败并拒收。

### 3. 明文内部载荷格式（加密前）

加密前的明文主体采用轻量二进制帧或压缩封装（避免 Base64 膨胀 33% 体积）：

```text
+---------------+--------------------+------------------------+
| magic (4B)    | header_len (u32le) | header_json (UTF-8)    |
| "CDPL"        |                    | + payload_bytes (raw)  |
+---------------+--------------------+------------------------+
```

`header_json` 字段：
```json
{
  "kind": "text",
  "mime": "text/plain; charset=utf-8",
  "content_sha256": "e3b0c442...",
  "pixel_sha256": null,
  "width": null,
  "height": null,
  "source_device_name": "Lufe-MacBook"
}
```

- 当 `kind = "text"` 时，`payload_bytes` 为规范化 UTF-8 字节；
- 当 `kind = "image"` 时，`payload_bytes` 为标准 PNG 字节，`pixel_sha256`、`width`、`height` 用于防回环像素级去重（容忍 Windows/第三方工具重新编码 PNG）；
- 注意：`source_device_name` 放在加密体内部，不暴露在公网明文头里，保护设备命名隐私。

---

## 二、统一密文信封元数据（`EnvelopeMeta`）

无论通过 WebDAV 还是 Relay 传输，同步头信息统一使用以下极简 JSON（不含任何明文剪贴板内容）：

```json
{
  "protocol": "clipdrift-v1",
  "event_id": "01JGQX9K2M7N8P4R6S8T0VWXYZ",
  "source_device_id": "dev-8f3c1a2e-...",
  "kind": "text",
  "created_at_ms": 1766913600123,
  "kdf_salt_b64": "q83v...",
  "key_fingerprint": "A7F3-9C12",
  "nonce_b64": "9xK2...",
  "ciphertext_sha256": "5f4dcc3b...",
  "ciphertext_bytes": 1482,
  "inline_ciphertext_b64": "<仅当 ciphertext_bytes <= 65536 时内联，否则为 null>",
  "blob_name": "<大载荷如图片时为 blobs/<event_id>.enc，小文本内联时为 null>"
}
```

### 设计亮点
- **小文本零额外请求（单次往返）**：99% 的文本剪贴板密文体积 `< 64 KiB`，直接内联在 `inline_ciphertext_b64` 里——WebDAV 只需 **1 次 `PUT`** / **1 次 `GET`**，Relay 只需 **1 帧 WebSocket 推送**，速度极快且极大节省网盘请求配额。
- **大图片与元数据分离**：图片载荷单独存于 `blob_name`，接收端先读几百字节的 `EnvelopeMeta`，核验 `event_id`、`source_device_id`、`key_fingerprint` 和 `ciphertext_bytes`（检查是否超出本机体积上限）全部通过后，再流式拉取加密大文件。

---

## 三、通道 A：WebDAV 同步布局与防竞态流程

用户在设置页指定一个 WebDAV 文件夹（如 `https://dav.jianguoyun.com/dav/ClipDrift/`）：

```text
<WebDAV Root>/
├── clipdrift-head.json        # 最新一条剪贴板的 EnvelopeMeta（ETag 变更检测锚点）
└── blobs/
    └── <event_id>.enc         # 大载荷（图片）密文文件；仅保留最近 1~2 份，新写入后异步清理旧 blob
```

### 1. 上传流程（保证接收端绝不读到半截文件）
1. 若 `ciphertext_bytes > 65536`（如图片）：先 `PUT blobs/<event_id>.enc`；
2. 再 `PUT clipdrift-head.json`（优先写临时文件 `clipdrift-head.<dev>.tmp` 再 `MOVE` 覆盖；若网盘不支持 `MOVE` 覆盖则降级直接 `PUT`）；
3. 上传成功后，顺手 `DELETE` 上一次的旧 `blobs/<prev_event_id>.enc`（单次删除失败静默忽略，不阻塞同步），确保网盘永远只占几 MB 以内，不堆积垃圾文件。

### 2. 轮询拉取流程（极省请求配额）
1. 客户端本地缓存上次看到的 `last_etag` 与 `last_event_id`；
2. 定时向 `clipdrift-head.json` 发送带 `If-None-Match: <last_etag>` 的 `GET`（或不支持条件 GET 的网盘降级 `HEAD` 对比 `ETag`/`Last-Modified`）；
   - `304 Not Modified` → 零正文消耗，本轮结束；
   - `200 OK` → 解析 `EnvelopeMeta`：
     - 若 `event_id == last_event_id` 或 `source_device_id == self_device_id` → 更新 `last_etag` 后直接跳过；
     - 若 `key_fingerprint` 与本机不匹配 → 标记“口令不一致”状态提示，不盲目报错刷屏；
     - 若 `blob_name` 非空 → `GET <blob_name>` 下载密文并校验 `ciphertext_sha256`；
     - 解密验证 AAD → 登记防回环指纹 → 写入操作系统剪贴板。
3. **限流与故障退避**：
   - `429 / 503`：读取 `Retry-After` 头（缺失时按 `30s → 60s → 180s → 600s` 指数退避），在托盘/界面明确提示“网盘请求过于频繁，将于 HH:MM 自动恢复”；
   - `401 / 403`：立即进入熔断状态，停止自动轮询，通知用户更新密码。

---

## 四、通道 B：自建中继服务端 `clipdrift-relay` 协议

`clipdrift-relay` 是可选的极简 Rust 单文件服务端（支持 Docker / Linux / Windows / macOS 部署，内存占用仅几 MB，零数据库）。

### 1. 认证与房间隔离
- 启动时通过环境变量或配置文件设置一个或多个 `room_id -> bearer_token`（或单人模式仅配一个 `CLIPDRIFT_TOKEN`，所有自有设备共用默认房间）；
- 所有请求必须在 Header 携带 `Authorization: Bearer <token>`，生产环境强制经由 HTTPS/WSS（支持自带 TLS 证书或放在 Caddy/Nginx/Cloudflare 反向代理之后）。

### 2. HTTP & WebSocket 接口

| 端点 | 方法 | 用途 |
| :--- | :---: | :--- |
| `/healthz` | `GET` | 健康检查（返回 `{"ok":true,"version":"..."}`，无需鉴权，不泄露房间信息） |
| `/v1/rooms/{room}/ws` | `GET (WS)` | 建立实时长连接；客户端上报 `device_id`，服务端保活心跳（30s Ping/Pong）并实时推送新事件 |
| `/v1/rooms/{room}/head` | `GET` | 重连或手动拉取时获取当前房间最新一条 `EnvelopeMeta`（无数据时返回 `204`） |
| `/v1/rooms/{room}/head` | `PUT` | 提交新的 `EnvelopeMeta`（小文本可直接内联密文），服务端保存为当前最新槽位并立即向同房间其他在线 WS 连接广播 |
| `/v1/rooms/{room}/blobs/{event_id}` | `PUT` / `GET` | 上传/下载大载荷密文（受服务端最大体积限制如默认 `12 MiB`，按 TTL 如默认 `10 分钟` 或被新事件覆盖后自动从内存回收） |

### 3. 实时推送时序

```mermaid
sequenceDiagram
    participant Win as Windows (clipdriftd)
    participant Relay as clipdrift-relay
    participant Mac as macOS (clipdriftd)

    Win->>Win: 用户复制文本/截图 -> 隐私标记检查 -> 本地 E2EE 加密
    opt 大载荷（如图片 > 64 KiB）
        Win->>Relay: PUT /v1/rooms/main/blobs/{event_id} (密文)
        Relay-->>Win: 204 No Content
    end
    Win->>Relay: PUT /v1/rooms/main/head (EnvelopeMeta)
    Relay-->>Win: 200 OK
    Relay--)Mac: WS Push: {"type":"head","meta":{...}}
    opt 大载荷
        Mac->>Relay: GET /v1/rooms/main/blobs/{event_id}
        Relay-->>Mac: 200 OK (密文)
    end
    Mac->>Mac: 校验 AAD 与解密 -> 登记防回环指纹 -> 写入 NSPasteboard
```

---

## 五、关于未来扩展的协议预留（YAGNI 原则）

- **可选 SyncClipboard 兼容适配层（阶段四再评估）**：由于 SyncClipboard 的 WebDAV `SyncClipboard.json` / `ProfileDto` 协议为明文传输，而 ClipDrift 原生协议强制 E2EE，若未来为了直接复用 SyncClipboard 的 Android 客户端或 iOS 快捷指令，将以**独立、显式标注“兼容明文模式（非端到端加密）”的可选适配器**接入 `SyncTransport`，绝不污染 `clipdrift-v1` 的安全默认设计。
- **iOS 快捷指令直连 Relay（轻量扩展）**：后续可在 `clipdrift-relay` 视需要增加极简 Token 鉴权接口或提供配套快捷指令模板，按需扩展手机端而不引入笨重移动端工程。
