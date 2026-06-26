# MultiCopy

> 跨端剪贴板与文件互传软件 — Rust + Tauri + Cloudflare R2

覆盖 **Windows 11、macOS、Linux、iOS、Android** 五端。任意一端复制的内容（文字 / 文件 / 图片），其它已配对端可一键粘贴或接收。文件经 Cloudflare R2 中转，端到端加密，协调服务零知识。

详细设计见 [`规划书.md`](./规划书.md)。

## 仓库结构

```
.
├── crates/core/          # 跨端共享 Rust 库（加密 / 分片 / 协议 / R2 / 剪贴板抽象）
├── apps/desktop/         # Tauri 2 桌面端（Win/macOS/Linux）
│   ├── src/              #   Rust 后端
│   └── frontend/         #   Vite + TS 前端
├── workers/              # Cloudflare Workers 协调服务（配对 / R2 预签名 / Pub-Sub）
│   ├── src/index.ts
│   ├── migrations/       #   D1 schema
│   └── wrangler.toml
├── 规划书.md
└── Cargo.toml            # workspace
```

## 环境要求

- Rust 1.91+（`cargo`、`rustc`）
- Node.js 20+（前端 / Workers）
- Cloudflare 账号（R2、D1、KV、Workers）— 部署时需要

## 快速开始

### 1. 编译核心库

```bash
cargo build -p multicopy-core
cargo test  -p multicopy-core
```

### 2. 运行桌面端（需先装前端依赖）

```bash
cd apps/desktop/frontend
npm install
cd ../..
cargo tauri dev      # 需安装 tauri-cli: cargo install tauri-cli --version "^2"
```

> 生成各平台图标（首次）：`cargo tauri icon apps/desktop/icons/icon.png`

### 3. 本地运行协调服务

```bash
cd workers
npm install
npx wrangler d1 create multicopy          # 复制 database_id 到 wrangler.toml
npx wrangler kv:namespace create PAIR_CODES # 复制 id 到 wrangler.toml
npx wrangler d1 execute multicopy --file=migrations/0001_init.sql
# 设置 R2 S3 兼容凭据（在 Cloudflare 控制台 R2 > Manage API Tokens 创建）
npx wrangler secret put R2_ACCESS_KEY_ID
npx wrangler secret put R2_SECRET_ACCESS_KEY
npm run dev
```

## M0 已完成

- [x] Cargo workspace + `multicopy-core` 骨架
- [x] 端到端加密模块（X25519 + HKDF + AES-256-GCM，含单测）
- [x] 文件分片与完整性校验（FileManifest + SHA256，含单测）
- [x] 协议消息（serde：DeviceInfo / Envelope / PayloadKind / 配对请求响应）
- [x] R2 上传/下载客户端 + 剪贴板平台抽象 trait
- [x] 设备配对原语（DeviceIdentity / TrustEntry）
- [x] Tauri 2 桌面端骨架（crypto_demo / read_clipboard 命令）
- [x] Cloudflare Workers 协调服务 + D1 初始 schema

## M1 已完成

- [x] Durable Objects 实时 Pub/Sub 通道（`RealtimeChannel`，WebSocket 广播加密密文）
- [x] R2 SigV4 预签名 URL 生成（`presign.ts`，替换 M0 字节代理，客户端直传 R2）
- [x] 配对完整流程：`/pair/init` + `/pair/claim` + `/pair/poll/:code`（initiator 轮询）
- [x] core 同步引擎（`sync.rs`：WebSocket 客户端 + 防重放窗口 + 自动重连）
- [x] 桌面端接入：`pair_init` / `pair_claim` / `pair_poll` / `start_sync` / `send_clipboard` 命令
- [x] 前端配对与同步面板（生成配对码 / 加入 / 启动同步 / 推送剪贴板）

## M2 已完成

- [x] core 文件传输管理器（`transfer.rs`：分片加密上传/下载 + SHA256 校验 + 10MB 限额）
- [x] core 剪贴板快照变更检测（`ClipboardSnapshot`：SHA256 比对，轮询式监听基础）
- [x] 桌面端剪贴板自动监听（500ms 轮询，复制即同步，防回环 suppress 标志）
- [x] 桌面端文件发送（`send_file`：读盘 → 分片加密 → R2 直传 → 广播 File 信封）
- [x] 桌面端文件接收（入站 File 信封 → R2 拉取 → 解密 → SHA256 校验 → 存入下载目录）
- [x] 前端文件互传面板 + 文件收发事件监听（incoming/sent/received/error）

## 后续里程碑

见 [`规划书.md`](./规划书.md) §九。下一步 M3：移动端 MVP（iOS/Android 配对 + 剪贴板 + 文件收发 + 后台权限处理）。
