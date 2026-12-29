<p align="center">
  <img src="assets/logo.svg" width="112" height="112" alt="ClipDrift Logo" />
</p>

<h1 align="center">ClipDrift</h1>

<p align="center">
  极轻、无感、端到端加密的 Rust 跨平台实时剪贴板同步引擎（Windows + macOS）
</p>

**ClipDrift** 专注做好一件事：**让你在 Windows 与 macOS 之间复制一段文字或一张图片后，瞬间轻盈地漂移到另一台电脑上直接粘贴**——同时守住几 MB 级别的极低常驻内存，不囤积历史、不打扰桌面、不裸奔上传隐私。

它既可以独立使用，也能与 **Kitty Tools**、Raycast 等本地剪贴板历史工具无缝互补：ClipDrift 负责跨设备“搬运最新一条”，本地工具负责历史检索与收藏。

---

## 核心特性

- **极致轻量化架构**：纯 Rust 编写，常驻后台守护 `clipdriftd` 零 WebView、目标内存 **< 6 MiB**、闲置 **0% CPU**；设置窗口 `clipdrift-ui` 按需启动、**关窗即彻底退出（0 MB）**。
- **双通道传输，丰俭由人**：
  - **WebDAV 模式（免部署）**：直接复用坚果云、Alist、Nextcloud 或自建 NAS 的 WebDAV 文件夹，自带 ETag 增量探测与 `429` 限流退避；
  - **自建中继模式（秒级推送）**：配套超轻 Rust 单文件服务端 `clipdrift-relay`（支持 Docker、零数据库），通过 WebSocket 长连接做到 **1 秒内实时推送**、零无效轮询。
- **默认端到端加密（E2EE）**：文本与图片离开本机前先用 **XChaCha20-Poly1305** 本地加密，网盘与中继服务器仅托管密文，无法窥探内容。
- **隐私与防打架保护**：
  - 自动识别 Windows / macOS 的密码管理器与隐私跳过标记，密码与敏感条目绝不上传；
  - 内置内容 SHA-256 指纹去重与源设备防回环，与 Kitty Tools、微信输入法等并存不死循环互传。
- **双平台原生体验**：Windows 原生事件驱动监听（零轮询）+ 纯 Win32 高分屏托盘菜单；macOS 原生菜单栏黑白模板图标（无 Dock 常驻）+ 系统钥匙串凭据托管。
- **零负担诊断与滚动脱敏日志**：本地 `logs/` 定长滚动日志硬封顶 `4 MiB`（`2 MiB × 2`）、闲置零刷盘、内置崩溃钩子，并强制脱敏全部凭据、个人账号路径与剪贴板正文；托盘与界面支持「一键复制诊断信息」与「打开日志文件夹」。
- **按需安全更新与干净卸载**：仅在打开设置中心时最多每 24 小时按需检查一次 `latest.json`（支持自定义 HTTPS 镜像），下载安装包流式核验 SHA-256 指纹，关闭窗口零后台联网；内置跨平台一键卸载，优雅停守护、清自启与系统凭据（macOS 原生移入废纸篓，Windows 拉起标准卸载向导）。

---

## 安装与发版交付

推送语义化标签（如 `v0.3.0`）至 GitHub 后，[`.github/workflows/release.yml`](.github/workflows/release.yml) 会自动构建并发布全平台产物、`latest.json` 与 `SHA256SUMS.txt`：

- **Windows (x86_64)**：`ClipDrift-Setup-x86_64.exe`（Inno Setup 6 免管理员权限安装器，升级自动优雅停守护）与 `clipdrift-windows-x86_64.zip` 便携包；
- **macOS (Apple Silicon arm64)**：`ClipDrift-macos-arm64.dmg`（拖入「应用程序」即用）与 `ClipDrift-macos-arm64.zip`；
- **自建中继服务端 (Linux x86_64 / arm64)**：`clipdrift-relay-linux-*.tar.gz` 单文件二进制与 [`apps/clipdrift-relay/Dockerfile`](apps/clipdrift-relay/Dockerfile) / [`docker-compose.yml`](apps/clipdrift-relay/docker-compose.yml)。

---

## 工程文档

详细架构、加密协议与阶段里程碑见：

- [AGENTS.md](AGENTS.md) — 最高优先级工程红线与协作规范
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — 三进程架构、模块依赖、防回环与资源预算
- [docs/PROTOCOL.md](docs/PROTOCOL.md) — `clipdrift-v1` 端到端加密信封、WebDAV 布局与 Relay 推送协议
- [docs/ROADMAP.md](docs/ROADMAP.md) — 分阶段实施规划、验收指标与后续扩展路线

---

## 许可协议

本项目采用 [MITNC-1.1](LICENSE) 许可协议发布。
