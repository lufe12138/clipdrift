# ClipDrift 系统架构蓝图

> 相关文档：
> - 最高优先级工程红线：[AGENTS.md](../AGENTS.md)
> - 同步与加密协议规范：[docs/PROTOCOL.md](PROTOCOL.md)
> - 分阶段实施路线图：[docs/ROADMAP.md](ROADMAP.md)

**ClipDrift** 是用纯 Rust（Edition 2024）打造的极轻跨平台实时剪贴板同步引擎，首发面向 **Windows 10/11 (x86_64)** 与 **macOS Apple Silicon (arm64)**，并原生同时支持 **WebDAV 轮询** 与 **自建中继长连接实时推送** 两种同步通道。

---

## 一、核心设计哲学：极轻搬运、零历史囤积、双进程隔离

市面上的跨平台剪贴板同步工具常把“历史记录管理 + 大图缓存墙 + 跨平台 UI 框架 + 运行时环境”全部绑在一个常驻进程里，导致闲置即占 60–150 MiB 内存，甚至随截图累积飙到数百 MiB。

ClipDrift 继承 DozeWall 验证成熟的**“常驻守护极致精简 + 管理界面关窗即退”**模式，同时把剪贴板同步本身做减法：

1. **只同步“最新一条”有效载荷（纯文本 / PNG 图片）**：传输完毕即释放内存缓冲，不在后台驻留任何历史库与缩略图缓存；本地历史管理天然交给 Kitty Tools、Raycast 或系统剪贴板历史接管。
2. **双模式传输共享同一套核心状态机与加密信封**：无论走免部署的 WebDAV 还是毫秒级的自建 `clipdrift-relay`，上层防回环、隐私拦截、体积限制与端到端加密逻辑 100% 复用。
3. **默认端到端加密（E2EE）**：文本与图片在离开设备前先于本机加密，网盘与中继节点只托管密文与不可逆摘要。

---

## 二、运行时三形态架构与资源预算

```mermaid
flowchart TD
    UI["apps/clipdrift-ui\n原生 WebView 设置中心\n按需启动，关闭窗口即彻底退出 (0 MB)"]
    Daemon["apps/clipdriftd\n常驻后台守护进程 (目标 2~6 MiB)\n零 WebView / 纯原生托盘 / 剪贴板监听与加解密"]
    OS["操作系统原生剪贴板\nWin32 Clipboard / macOS NSPasteboard"]
    DAV["WebDAV 通道（免部署）\n坚果云 / Alist / Nextcloud / NAS\nETag 增量轮询 + 429 指数退避"]
    Relay["apps/clipdrift-relay（可选自建）\n超轻单文件 Rust 中继服务 / Docker\nWebSocket 长连接实时推送 (< 1s 到达)"]

    UI <-->|"本地 IPC（Win 命名管道 / macOS Unix Socket）"| Daemon
    OS <-->|"事件驱动监听 / 写入 + 隐私标记过滤"| Daemon
    Daemon <-->|"SyncTransport: WebDAV (HTTPS + E2EE)"| DAV
    Daemon <-->|"SyncTransport: Relay (WSS + E2EE)"| Relay
```

### 资源占用目标基线

| 运行组件 / 状态 | 目标常驻内存（专用工作集 / footprint） | 目标 CPU 占用 | 说明 |
| :--- | :---: | :---: | :--- |
| **`clipdriftd`（闲置待命，Relay 长连接）** | **2.5 – 5.5 MiB** | **≈ 0.0%** | 零 WebView，无轮询空转，仅维持一条轻量 TLS Socket |
| **`clipdriftd`（闲置待命，WebDAV 轮询）** | **2.5 – 5.0 MiB** | **≈ 0.0%** | 周期性发单次 `HEAD/PROPFIND` 检查 ETag，未变更零下载 |
| **`clipdriftd`（同步一张 4 MiB 截图瞬间）** | 峰值短暂 +15~25 MiB，完成后回落 | 短暂峰值 | 编码/加密/写入剪贴板完毕立即 `drop` 缓冲 |
| **`clipdrift-ui`（关闭窗口后）** | **0 MB（进程退出）** | **0%** | 仅在修改同步配置、测试连接或查看状态时按需拉起 |
| **`clipdrift-relay`（单机自建服务端）** | **3 – 12 MiB**（含当前最新 1 条密文槽） | **≈ 0.0%** | 零数据库、单静态二进制，支持 Docker / systemd 一键运行 |

---

## 三、Workspace 模块边界与依赖图

```mermaid
flowchart LR
    Core["crates/clipdrift-core\n模型 / 防回环状态机 / 隐私策略 / 配置 / IPC"]
    Crypto["crates/clipdrift-crypto\nArgon2id + XChaCha20-Poly1305 信封"]
    Transport["crates/clipdrift-transport\nSyncTransport Trait / WebDAV / Relay WSS"]
    Win["crates/clipdrift-platform-win\nWin32 剪贴板 / 托盘 / 管道 / 凭据 / 自启"]
    Mac["crates/clipdrift-platform-mac\nNSPasteboard / 菜单栏 / Socket / 钥匙串"]
    Updater["crates/clipdrift-updater\nSHA-256 强校验按需更新"]
    Daemon["apps/clipdriftd\n常驻同步守护"]
    UI["apps/clipdrift-ui\n按需原生 WebView 设置中心"]
    Relay["apps/clipdrift-relay\n自建单文件推送中继服务端"]

    Crypto --> Core
    Transport --> Core
    Transport --> Crypto
    Win --> Core
    Mac --> Core
    Daemon --> Core
    Daemon --> Crypto
    Daemon --> Transport
    Daemon --> Win
    Daemon --> Mac
    UI --> Core
    UI --> Transport
    UI --> Updater
    UI --> Win
    UI --> Mac
    Relay --> Core
```

| 模块 | 核心职责 | 边界约束 |
| :--- | :--- | :--- |
| `crates/clipdrift-core` | `ClipboardItem`（Text/Image）、`DeviceId`、防回环引擎 `DriftEngine`、隐私拦截规则、频控与体积上限策略、`AppConfig` 原子读写、定长滚动脱敏日志器、前后台本地 IPC 协议 | 零平台 API、零网络、零加密库外部副作用 |
| `crates/clipdrift-crypto` | 从用户同步口令派生 256-bit 主密钥（Argon2id）、构造与校验 `EncryptedEnvelope`（XChaCha20-Poly1305 + AAD 绑定元数据防篡改） | 纯内存密码学原语，密钥结构体实现 `ZeroizeOnDrop` |
| `crates/clipdrift-transport` | 统一异步/事件抽象 `SyncTransport`；内置 **WebDAV 轮询实现**（ETag 短路、429 退避、401 熔断）与 **Relay 长连接实现**（WSS 自动重连、心跳保活、断线重连拉取最新槽位） | 强制系统根证书库与系统代理；严禁打印明文凭据 |
| `crates/clipdrift-platform-win` | `AddClipboardFormatListener` 零轮询监听、`OpenClipboard` 重试退避、Windows 隐私格式过滤、纯 Win32 高分屏托盘菜单、命名管道 `\\.\pipe\clipdriftd-v1`、Windows Credential Manager、注册表自启 | 零浏览器内核 |
| `crates/clipdrift-platform-mac` | `NSPasteboard` 自适应低频监听、macOS 隐私类型过滤、`NSStatusBar` 黑白模板图标与 `NSMenu`、Unix Socket、登录钥匙串、LaunchAgents | 零 Dock 图标、免辅助功能权限 |
| `crates/clipdrift-updater` | 按需检查 GitHub Release / 自定义镜像 `latest.json`，流式 SHA-256 校验后触发无感升级 | 仅由 `clipdrift-ui` 调用，后台零更新轮询 |
| `apps/clipdriftd` | 剪贴板监听 ↔ `DriftEngine` ↔ `SyncTransport` 调度主循环、崩溃钩子与关键状态脱敏落盘、本地 IPC 服务端、原生托盘与快速暂停/立即拉取/诊断日志入口 | 零 WebView，单实例锁保护 |
| `apps/clipdrift-ui` | `tao + wry` 设置窗口（向导配置、WebDAV/Relay 切换、连接测试、端到端加密口令管理、体积限制、应用排除清单、「诊断与日志」一键排障专区、卸载入口） | 关窗即退（0 MB） |
| `apps/clipdrift-relay` | 轻量多房间中继服务器：Token 鉴权、WebSocket 广播、每房间仅保留最新 1 份密文（带 TTL 自动过期） | 零数据库、零明文日志、内存占用有严格上限 |

---

## 四、关键子系统设计与排坑预设

### 1. 剪贴板捕获与写入（Windows & macOS 平台实坑预判）

| 维度 | Windows（`clipdrift-platform-win`） | macOS（`clipdrift-platform-mac`） |
| :--- | :--- | :--- |
| **变更监听机制** | 隐藏消息窗口调用 `AddClipboardFormatListener`，收到 `WM_CLIPBOARDUPDATE` 触发（**真零轮询**） | macOS 无系统级剪贴板推送通知，使用主事件循环轻定时读取 `NSPasteboard.changeCount`（单一整数读取，< 0.01ms）；屏幕休眠/锁屏自动停检，亮屏恢复 |
| **防占用失败重试** | Windows 下 `OpenClipboard` 常被远程控制/截图软件短暂锁死：必须做有限次短退避重试（如 `10ms → 25ms → 50ms → 100ms`，最多 5 次），绝不直接丢事件或阻塞主线程 | 主线程顺序读取，无需跨进程锁 |
| **隐私与敏感跳过** | 读取前先检查剪贴板是否包含 `ExcludeClipboardContentFromMonitorProcessing`、`CanIncludeInClipboardHistory == 0`、`Clipboard Viewer Ignore` 或 `DataObject` 隐藏标记；命中则**直接跳过，不读取正文** | 读取前先检查 `pasteboard.types` 是否包含 `org.nspasteboard.ConcealedType`、`org.nspasteboard.TransientType`、`org.nspasteboard.AutoGeneratedType`、`com.agilebits.onepassword`；命中则**直接跳过** |
| **图片统一归一化** | 读取 `CF_DIBV5` / `CF_DIB` / `PNG` 注册格式，统一转为标准 **PNG**（体积远小于未压缩 BMP/DIB）后再计算哈希与加密；写回时同时写入 `PNG` 与 `CF_DIB`，保证 Office/微信/浏览器全部可粘 | 读取 `NSPasteboardTypePNG` / `NSPasteboardTypeTIFF`，统一转为标准 **PNG**；写回时写入 `NSPasteboardTypePNG` |
| **防本机应用黑名单** | 可选按前台窗口进程名排除（如特定密码工具或虚拟机） | 可选按 `NSWorkspace.frontmostApplication.bundleIdentifier` 排除 |

### 2. 防回环状态机（Anti-Echo，杜绝与 Kitty Tools / 输入法死循环）

剪贴板同步最致命的 Bug 是“A 传给 B → B 写系统剪贴板 → 系统触发 B 变更事件 → B 又传回 A”。ClipDrift 在 `clipdrift-core::DriftEngine` 采用**三道联动防线**：

1. **写入前登记期望指纹**：远端到达并解密得到规范化载荷（文本为 UTF-8 字节、图片为标准 PNG 字节）后，先计算 `content_sha256` 并写入 `recent_applied: RingBuffer<(Sha256, Instant)>`（保留最近 8 条、窗口 10 秒）。
2. **平台层辅助重编码容忍**：Windows 写入 `CF_DIB` 或第三方剪贴板工具（如微信输入法、Kitty Tools）改写剪贴板格式时，图片重新编码后的 PNG 字节可能与原 PNG 略有差异——因此图片防回环同时记录**像素级摘要**（解码后 `width × height + RGBA 采样/像素 SHA-256`），即便其他软件重写了剪贴板格式也能精准认出是同一张图，绝不误判为新复制。
3. **单调事件号与设备标识**：每条同步消息携带 `source_device_id` 与 `event_id`（ULID / UUIDv7）。客户端收到 `source_device_id == self_device_id` 的广播或 WebDAV 头信息时直接忽略。

### 3. 两种传输后端的协同策略

- **单活清晰原则（KISS）**：用户在同一时刻从两种同步模式中二选一：
  - **模式 A：WebDAV（免自建服务器）**
    - 支持自定义轮询间隔（默认 `5 秒`，可选 `3s / 5s / 10s / 30s`；坚果云等限流网盘自动建议 `≥ 10s`）；
    - 每次轮询仅请求极轻量的 `HEAD` / `If-None-Match`（携带上次 `ETag`），若返回 `304 Not Modified` 零正文下载；
    - 锁屏、显示器关闭或电脑休眠期间自动暂停轮询，解锁瞬间立即触发一次同步。
  - **模式 B：自建中继 `clipdrift-relay`（推荐，秒级体验）**
    - 客户端通过一条 `WSS`（WebSocket over TLS）长连接挂在自建服务上；
    - 任一设备复制内容后先通过 HTTPS `PUT` 上传密文（小文本 < 64 KiB 可直接随 WS 帧携带，省一次 HTTP 往返），服务端立刻向同房间其余在线设备广播通知，**跨外网延迟通常 < 300ms**；
    - 断网/休眠唤醒后采用带抖动的指数退避自动重连（`1s → 2s → 5s → 15s → 30s`），重连成功即刻校验远端最新 `event_id` 补齐离线期间的最后一条剪贴板。

### 4. 安全与凭据体系

- **三类敏感凭据全进系统凭据库**：
  - `ClipDrift:WebDAV`（WebDAV 密码 / 应用专用密码）
  - `ClipDrift:Relay`（自建中继访问 Token）
  - `ClipDrift:SyncPassphrase`（端到端加密同步口令）
- **配置与日志目录严格规范**：
  - Windows：`%APPDATA%\ClipDrift\config.json` 与 `%APPDATA%\ClipDrift\logs\`
  - macOS：`~/Library/Application Support/ClipDrift/config.json` 与 `~/Library/Application Support/ClipDrift/logs\`
  - 不落盘任何明文剪贴板历史；大图片加密传输全程优先走流式或受限内存缓冲，完成即清零释放。

### 5. 诊断与轻量滚动日志子系统（Diagnostics & Rolling Logs）

兼顾极致低开销与用户自助排障提交 Issue 的零隐私风险：

- **定长封顶滚动日志（永不撑爆磁盘）**：
  - 存放于应用数据目录 `logs/` 下，主文件 `clipdrift.log` 单文件上限 **`2 MiB`**，最多保留 **`2` 份**（`clipdrift.log` + `clipdrift.log.1`），总磁盘占用硬封顶 **`4 MiB`**；超出阈值时自动原子轮转覆写旧文件。
  - **闲置零刷盘**：仅记录启动/退出、通道连接状态变更、限流退避、认证熔断、错误告警与 `std::panic::set_hook` 崩溃钩子（程序意外闪退前自动把 panic 发生的文件行号与错误摘要写入日志）；正常待命期间 0 次磁盘 I/O，不额外启刷盘线程。
- **强制自动脱敏管道（Redaction Pipeline）**：
  - 落盘与生成诊断快照前强制经过脱敏过滤器，**严禁**出现任何 WebDAV 密码、访问 Token、端到端加密口令、剪贴板正文，以及**完整个人账号路径**（自动将 `/Users/<username>` 掩码为 `~`、`C:\Users\<username>` 掩码为 `%USERPROFILE%`，并对 WebDAV/Relay URL 中可能包含的个人邮箱、用户名或查询令牌脱敏为 `[REDACTED]`），保证用户直接把日志文件打包发来提 Issue 也不会泄露任何个人隐私。
- **一站式排障交付体验**：
  - 入口统一收敛在**托盘 / 菜单栏菜单**与**设置管理界面**的「**诊断与日志**」中；
  - 界面采用上下分区：**顶部展示实时运行状态与常驻内存快照**（守护进程版本、系统平台、PID、实时内存占用、通道状态、口令 8 位核对指纹），**下方展示最近脱敏日志与同步事件流**，并固定提供 **「一键复制诊断信息」** 和 **「打开日志文件夹」** 两个按钮。

---

## 五、UI 与交互设计原则

延续 DozeWall 轻量精致、无打扰的风格：
- **托盘 / 菜单栏是日常主入口**：一眼看到当前同步状态（已连接 Relay / WebDAV 就绪 / 已暂停 / 限流退避）、最近同步摘要（如“2 分钟前 ← MacBook · 文本 128 字”），支持一键**暂停同步**、**立即拉取**、**诊断与日志**（含打开日志目录）、**打开设置**、**退出**。
- **按需设置中心 `clipdrift-ui`**（纯原生 `index.html / styles.css / app.js`，零 Node 构建，支持浅色高亮白与深色切换）：
  1. **同步通道配置**：在「WebDAV（免部署）」与「自建中继（秒级推送）」之间清晰切换，表单配置折叠脱敏展示，测试连接失败绝不清空用户输入；
  2. **加密与隐私护栏**：端到端加密口令设置（附密码指纹校验码，方便肉眼核对多台设备口令是否输一致）、文本/图片体积上限、排除应用列表；
  3. **诊断与日志**：顶部集中展示实时连接状态与守护进程内存快照，下方展示最近脱敏日志与最近 20 条脱敏同步事件（只显示方向、类型、大小、来源设备、耗时，绝不显示正文），提供**「一键复制诊断信息」**与**「打开日志文件夹」**双按钮，报 Bug 一键即发；
  4. **通用与更新**：开机静默自启、托盘显示、按需远程更新与内置干净卸载入口。
