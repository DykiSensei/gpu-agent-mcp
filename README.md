# GPU Agent MCP

一个自托管的远程 GPU 作业与会话 MCP 服务（Self-hosted MCP Server），用于在个人 VPS 上通过官方 Google Colab CLI 与 Google Drive 直传，为 **OpenClaw、ChatGPT、Claude** 等 AI 助手统一提供安全、可控、可审计的远程 Python 计算能力。

> **说明**：这是一个高度个人化的自托管参考项目，面向“单台个人 VPS + 所有者自己的 Google 账号 / Colab 订阅”场景设计。所有示例域名（`gpu.example.com`）、配置项与验证记录均已脱敏；如需自建，请根据自身环境配置域名、OAuth、Passkey 与资源策略，并遵守 Google Colab 及相关平台服务条款。

## 核心特性

- **统一 MCP 入口（18 个工具）**：基于 Streamable HTTP 提供作业提交、交互式内核会话、日志流式查询、文件与产物管理、算力/并发监控等完整工具集，并内置只读 `/skill.md` 客户端接入指南。
- **双认证与最小权限隔离**：支持长期 `X-API-Key`（适用于 OpenClaw / CLI 客户端）与标准 **OAuth 2.1 + PKCE**（适用于 ChatGPT / Claude 官方自定义连接器）；按私有空间（`private/{bot}`）与显式共享项目空间（`projects/{slug}`）隔离数据，支持即时撤权。
- **本人 Passkey 审批闭环**：T4 / L4 等常规机型可按策略自动申请，更高成本加速器或临时追加当日预算必须由所有者本人在独立 HTTPS 域名通过 **WebAuthn Passkey** 人工核对批准，Bot 无法代批。
- **Google Drive 双向直传（绕过小带宽 VPS）**：小文件（≤ 12–16 MiB）走 VPS 本地通道，大数据集、Checkpoint 与模型权重由 Colab VM 通过官方 `gwscli` 直接与专用 Google Drive 根目录传输，VPS 仅通过内网凭据代理按需签发短期令牌并经 Drive REST v3 独立校验 SHA-256。
- **弹性并发、长任务与滚动预算控制**：
  - 本地默认不设硬并发上限（`max_gpu_sessions=0`、`max_cpu_sessions=0`），动态并发配额交由 Google Colab 控制，触达上游限额自动退回排队（`WAITING_UPSTREAM_CAPACITY`）并在实例释放后即时唤醒。
  - 异步作业最长运行 12 小时（另含 15 分钟 `PREPARING` 准备缓冲），交互会话最长 2 小时，按机型配置空闲自动回收。
  - 所有 Bot 共享可配置的 UTC 日预算（样例默认 `6.0 CU`，按需调整）与 `10.0 CU` 账户余额保护线，采用 **30 分钟滚动切片预留**，预算见底时优雅中止并保留 `COLLECTING` 窗口抢救产物。
- **独立 Watchdog 与释放二次确认**：`api` / `worker` / `watchdog` 三容器非 root 权限隔离；回收产物期间禁止空闲误杀，停机后等待 5 秒复查 Colab 后端端点列表确认彻底释放，严禁 `stop --all` 误停手动 Notebook。

## 架构概览

```text
OpenClaw / ChatGPT / Claude
        │  HTTPS (MCP Streamable HTTP / OAuth 2.1 / API Key / Passkey)
        ▼
  Nginx Reverse Proxy
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│  Docker Compose (Non-root, Isolated Volumes)             │
│  ├─ api      : FastAPI + FastMCP + Auth + File Tickets   │
│  ├─ worker   : Async Job Pool + Colab CLI + Drive Broker │
│  ├─ watchdog : 30s Lease/Deadline/Cleanup Verifier       │
│  └─ SQLite (WAL) + Local Artifact Store                  │
└───────────────┬──────────────────────────────────────────┘
                │ Google Colab CLI / Drive REST v3 Verification
                ▼
     Google Colab VM  ◄──── gwscli Direct Transfer ────►  Dedicated Google Drive
```

## 快速开始（自托管）

> 详细部署步骤、安全配置、备份恢复与应急释放请阅读 [运维手册](docs/RUNBOOK.md)。

1. **准备配置与环境变量**（切勿将真实密钥提交到仓库）：
   ```bash
   cp .env.example /etc/gpu-agent-mcp/.env
   cp config.example.toml /etc/gpu-agent-mcp/config.toml
   chmod 600 /etc/gpu-agent-mcp/.env
   ```
   在 `.env` 中设置你的正式域名（`GPU_AGENT_ALLOWED_HOSTS`、`GPU_AGENT_ALLOWED_ORIGINS`、`GPU_AGENT_DRIVE_BROKER_URL`）及随机密钥，并在 `config.toml` 中调整日预算、允许机型与 Drive 根目录开关。

2. **启动服务栈**：
   ```bash
   docker compose --env-file /etc/gpu-agent-mcp/.env up -d --build
   ```

3. **配置反代与初始化**：
   - 参考 [deploy/nginx-gpu-agent-mcp.conf.example](deploy/nginx-gpu-agent-mcp.conf.example) 配置独立 HTTPS 站点（关闭流式缓冲与敏感路径日志）。
   - 在 `worker` 容器中完成 Colab CLI（及可选的 `gwscli`）非 root 授权。
   - 初始化数据库、签发客户端 Key 与所有者 Passkey：
     ```bash
     docker compose exec api gpu-agent init-db
     docker compose exec api gpu-agent key create --name openclaw --no-expiry
     docker compose exec api gpu-agent passkey bootstrap
     ```

4. **本地开发与测试**：
   ```bash
   uv sync
   uv run ruff check src tests examples
   uv run pytest -q
   ```

## 文档导航

| 文档 | 内容说明 |
| --- | --- |
| [项目设计](DESIGN.md) | 部署架构、身份隔离、Passkey 审批、作业恢复、算力保护、Drive 直传与数据模型 |
| [接口契约](API.md) | 18 个 MCP 工具定义、HTTP 文件接口、审批流程、错误码与调用示例 |
| [运维手册](docs/RUNBOOK.md) | 首次部署检查清单、SQLite 在线备份恢复、应急释放、策略调整与回滚 |
| [开发与验收计划](DEVELOPMENT_PLAN.md) | P0–P5 交付路线、27 项验收矩阵与演进记录 |
| [验证与实测报告](docs/p0/REPORT.md) | [P0 总报告](docs/p0/REPORT.md) · [Drive 直传报告](docs/p0/DRIVE_DIRECT_REPORT.md) · [历史挂载评估](docs/p0/DRIVE_FEASIBILITY.md) · [部署验收记录](docs/p4/VERIFICATION.md) |
