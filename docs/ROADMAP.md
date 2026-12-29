# ClipDrift 分阶段实施规划与里程碑（ROADMAP）

本规划遵循 **KISS / YAGNI / 渐进实机验证** 原则：每个阶段产出独立可运行、可实测的里程碑，先验证最核心的跨端实时同步与极致低占用，再逐步补齐桌面体验、自建中继与发版打包。

---

## 阶段零：蓝图审定与工程脚手架

- [x] 建立同级独立仓库 `/Users/lufe/Developer/github/clipdrift`（MITNC-1.1 协议）
- [x] 完成 `AGENTS.md` 工程红线、`docs/ARCHITECTURE.md` 架构蓝图、`docs/PROTOCOL.md` 协议规范与 `docs/ROADMAP.md` 实施规划
- [x] 审定阶段一范围（专注纯文本 + 图片统一转 PNG、只同步最新一条、不做历史面板，与 Kitty Tools 互补），初始化 Rust Workspace（Edition 2024）并打通 macOS 与 Windows `x86_64-pc-windows-msvc` 双端交叉 Clippy

---

## 阶段一（v0.1.0）：核心同步内核 + 端到端加密 + 双通道打通（MVP）✅ 已完成

**范围锁定**：专注**纯文本 + 图片（统一转 PNG）**、**只同步最新一条**、**不做历史面板**（与 Kitty Tools、Raycast 等本地历史工具自然互补）。

**目标**：用命令行 / 极简配置在真实 **Windows + macOS** 双机之间跑通**文本 + PNG 图片实时加密同步**，验证防回环、隐私跳过与内存占用达标。

1. **`crates/clipdrift-core`**：
   - 定义 `ClipboardPayload`（Text / Image）、`DeviceId`、`PrivacyPolicy`（敏感标记/体积上限/应用黑名单）、`AppConfig` 原子读写与防回环状态机 `DriftEngine`；
   - 补齐防回环、文本/图片像素指纹去重、体积超限拦截、隐私标记跳过等离线单元测试。
2. **`crates/clipdrift-crypto`**：
   - 实现 Argon2id 密钥派生、口令 8 位核对短指纹、XChaCha20-Poly1305 加解密信封（带 AAD 绑定）与 `ZeroizeOnDrop`；
   - 补齐篡改 AAD/密文拒收、错误口令识别、跨字节流往返单测。
3. **`crates/clipdrift-transport` + `apps/clipdrift-relay`**：
   - 实现 **WebDAV 同步后端**（`ureq 3.x` + `NativeTls` + 系统代理 + `allow_non_standard_methods` + `max_redirects(0)` + ETag 条件拉取 + `429` 指数退避 + `401/403` 熔断）；
   - 实现 **自建中继服务端 `clipdrift-relay`**（单二进制 + `Dockerfile`，支持 WS 实时推送、Token 鉴权、最新单条内存槽位与 TTL 回收）及客户端 WSS 自动重连传输实现；
   - 搭建本机自动化集成测试（模拟双客户端通过本地 Mock WebDAV 与本地 `clipdrift-relay` 互传文本与图片，断言零回环）。
4. **双平台剪贴板读写与监听**：
   - `crates/clipdrift-platform-win`：`AddClipboardFormatListener` 零轮询监听、`OpenClipboard` 退避重试、Windows 隐私标记过滤、PNG ↔ `CF_DIB` 双向转换、Credential Manager 凭据读写；
   - `crates/clipdrift-platform-mac`：`NSPasteboard` 变更监听（锁屏/休眠停检）、macOS 隐私类型过滤、PNG/TIFF 读写、登录钥匙串读写。
5. **阶段一实机验收指标**：
   - Windows ↔ macOS 文本与截图双向同步成功（与 Kitty Tools 并存无死循环）；
   - Relay 模式下跨机到达延迟 **< 1 秒**；WebDAV 模式下空闲轮询无 `429` 且 ETag 未变时零正文下载；
   - 密码管理器复制条目被严格跳过不上传；
   - `clipdriftd` 闲置常驻内存 **< 6 MiB**，CPU **≈ 0%**。

---

## 阶段二（v0.2.0）：原生系统托盘 + 按需 WebView 设置中心 + 关窗即退 ✅ 已完成

**目标**：交付日常真正顺手的双端桌面产品，零命令行门槛。

1. **双端原生托盘 / 菜单栏（接入方案 A 正式品牌图标资产 `assets/`）**：
   - Windows：纯 Win32 高分屏抗锯齿托盘菜单（复用 DozeWall 成熟的离屏 DIB + SDF 圆角阴影渲染），显示同步通道状态、最近一条摘要、一键暂停/恢复、立即拉取、**诊断与日志**、打开设置、退出；
   - macOS：纯原生 `NSStatusBar` 黑白模板图标（`assets/menubar-template*`，`Accessory` 无 Dock 常驻）+ `NSMenu`。
2. **轻量滚动脱敏诊断日志底座**：
   - 在应用数据目录 `logs/` 下落地定长滚动日志（单文件 `2 MiB`、最多保留 `2` 份，总占用封顶 `4 MiB`），仅记录关键状态变更、警告、错误与 `panic` 崩溃钩子，闲置零刷盘；
   - 内置强制脱敏过滤器与单测：严禁写入任何密码/Token/同步口令、完整个人账号路径（系统用户目录与敏感 URL 账号段自动掩码）及剪贴板正文。
3. **本地 IPC 通信**：
   - Windows Named Pipe（`\\.\pipe\clipdriftd-v1`）与 macOS Unix Domain Socket（`clipdriftd-v1.sock`），支持热重载配置、即时测试通道、实时状态/内存快照与脱敏诊断日志查询、优雅退出。
4. **按需设置界面 `apps/clipdrift-ui`（关窗即退 0 MB）**：
   - 明亮高亮白 / 深色外观切换 + 强调色；
   - 首次轻引导：选择「WebDAV（免部署）」或「自建中继（秒级推送）」并设置端到端加密口令（实时展示 8 位核对指纹）；
   - 已保存凭据折叠脱敏展示，连接测试失败绝不清空用户输入并常驻完整中文报错；
   - 隐私与护栏设置页：文本/图片最大体积上限、暂停同步快捷键（可选系统托管热键）、按应用名排除清单；
   - **「诊断与日志」专区**：顶部展示实时状态与守护进程内存快照，下方展示最近脱敏日志与最近 20 条脱敏同步事件，提供**「一键复制诊断信息」**与**「打开日志文件夹」**两个按钮。
5. **开机静默自启**：
   - Windows 注册表 `HKCU\...\Run`；macOS `~/Library/LaunchAgents/`。

---

## 阶段三（v0.3.0）：双端打包发布、自动更新与干净卸载 ✅ 已完成

**目标**：建立与 DozeWall 同等级别的工程交付体验，支持一键安装、安全更新与无残留卸载。

1. **安装打包与签名结构**：
   - Windows：Inno Setup 6 安装器（UTF-8 BOM，免管理员权限，升级自动优雅停止旧守护、`/SILENT` 自动重开 UI、卸载可选清理配置/`logs` 日志与系统凭据）+ 便携 ZIP；
   - macOS：`ClipDrift.app` + `.dmg` + `.zip`（Apple Silicon `arm64`）；
   - 服务端：`clipdrift-relay` 预编译二进制（Linux `x86_64/arm64`）与精简 `Dockerfile` + `docker-compose.yml` 示例。
2. **按需远程更新 `crates/clipdrift-updater`**：
   - 打开设置中心时最多每 24 小时按需检查一次 `latest.json`（支持自定义镜像地址），强制 SHA-256 校验，关窗零后台联网。
3. **内置干净卸载**：
   - 优雅停止守护、移除自启项与系统凭据、macOS 原生 `NSFileManager::trashItemAtURL` 移入废纸篓、Windows 拉起标准卸载程序。
4. **GitHub Actions 双端 + 服务端自动发版流水线**：
   - 推送语义化标签 `vX.Y.Z` 自动构建发布全平台资产、`latest.json` 与 `SHA256SUMS.txt`。

---

## 阶段四（远期按需扩展，严格遵循 YAGNI）

仅在日常使用明确产生刚需时按需开启，绝不提前堆砌复杂度：

- **iOS 快捷指令配套包**：提供开箱即用的“上传剪贴板 / 拉取剪贴板”快捷指令模板（通过 `clipdrift-relay` 轻量端或兼容通道联动）；
- **可选 `SyncClipboard` 明文 WebDAV 兼容适配器**：如需直接对接现有 SyncClipboard Android 客户端，作为独立显式选项提供（界面明确提示为明文兼容模式）；
- **Linux 桌面适配**（X11 / Wayland 剪贴板监听 + Secret Service 凭据库）；
- **局域网直连发现（mDNS / LAN Peer）**：同一局域网内免公网中转点对点加密直传大截图。
