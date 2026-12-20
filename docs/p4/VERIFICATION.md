# Phase P4 与 P0.2 VPS 临时 Docker Compose 实测验收记录

- **日期 (UTC)**: `2026-12-19T20:21Z`
- **目标主机**: 个人 VPS（Ubuntu 24.04.5 LTS x86_64，Docker Compose v5.5.1）
- **隔离方案**: 独立 Compose 项目名 `-p gpu-agent-p4test`，仅监听 `127.0.0.1:18099`，独立命名卷与桥接网络；测试结束自动执行 `docker compose down -v --rmi local` 并清理 `/tmp/p4-live`。未修改宿主机 Nginx、未触碰宿主机原有容器服务及并发运行中的 P0.11 测试会话 `<external_endpoint_id>`。

## 1. 容器构建、非 root 与权限隔离（P4.1）

- 镜像基于 `python:3.12-slim`，使用 `uv==0.13.14 --frozen --no-dev` 安装项目，内置 `google-colab-cli==0.8.1`、`keyrings.alt==5.0.2` 与 `gwscli`。
- 运行账户实测：
  - `api`: `uid=10001(gpuapi) gid=10000(gpuserv)`，根文件系统 `read_only: true`，1 秒内进入 Docker `healthy`。
  - `worker`: `uid=10002(gpuworker) gid=10000(gpuserv)`。
  - `watchdog`: `uid=10002(gpuworker) gid=10000(gpuserv)`。
- 权限隔离实测：
  - `api` 无法访问 `/var/lib/gpu-agent-worker`（未挂载且拒绝读取）。
  - 实测中发现并修复了跨 UID（`10001` 与 `10002`）共享 SQLite WAL 文件时因 SQLite 默认 `0644` 建文件导致 `-shm`/`db` 互相只读的问题；修复后 `gpu_agent.db` / `-wal` / `-shm` 均为 `-rw-rw---- <uid> gpuserv`，三容器并发读写正常。

## 2. P0.2 非 root 容器凭据持久性与重启验证

在 `worker` 容器命名卷 `/var/lib/gpu-agent-worker`（目录 `0700`，凭据文件 `0600`，属主 `10002:10000`）中验证：

| 检查项 | 重启前（uid 10002） | `docker compose restart worker watchdog` 后（uid 10002） |
| --- | --- | --- |
| `colab version` | `0.8.1` | 正常 |
| `colab usage` | `399.94 CU`（活跃 1：外部 P0.11 会话） | `399.94 CU`（无需登录提示） |
| `colab sessions` | 正常列出 `[?] <external_endpoint_id>` | 正常列出，未干扰外部会话 |
| `gwscli auth status` | `drive.file`, `drive.metadata.readonly`, `drive.readonly` | 相同 3 个 scope |
| `gwscli auth refresh` | — | `Successfully refreshed OAuth token!`（无 TTY 无浏览器提示） |

Worker 重启日志显示 fencing 租约代次由 `1` 递增至 `2`，并将外部未纳管实例记入 `external_unmanaged_endpoints` 而未误停。

## 3. OpenClaw 风格 16 工具 + HTTP + 真机 Colab 全链路闭环

通过 `http://127.0.0.1:18099` 对容器栈执行全链路调用：

1. `gpu-agent key create --name openclaw` 与 `gpu-agent workspace create-project --slug openclaw-demo --owner openclaw` 创建固定 Key 与项目空间 `<workspace_id>`。
2. `GET /health` 返回 `200 {"status":"ok"}`。
3. `POST /mcp` 完成 `initialize` 与 `tools/list`，发现全部 **16 个** v0.1 工具。
4. `get_usage` 由无 Colab 凭据的 `api` 容器从 `worker` 写入的 SQLite 采样表返回真实余额 `399.94 CU` 与每日预算 `6.0 CU`。
5. `write_file` 写入 `lib/helper.py`；`POST /api/v1/files`（带 `Idempotency-Key`）流式上传 `run.py`（222 字节）。
6. `submit_job`（`accelerator=CPU`, `entrypoint=run.py`, `outputs=["out/result.json"]`）入队 `<job_id>`。
7. `worker` 容器自动调起真实 Colab CPU 实例、上传双文件、执行脚本、回收 `out/result.json` 并完成停止核对（总耗时 `48.3s`）：
   - `state=SUCCEEDED`, `execution_state=SUCCEEDED`, `artifact_state=VERIFIED`, `cleanup_state=RELEASED`, `error=null`。
   - `get_logs` 返回 `'P4_DOCKER_JOB_VAL=2026\n'`。
   - `get_artifacts(issue_links=True)` 签发短期 `/d/{ticket}` 链接；验证 `Range: bytes=0-9` 返回 `206`、全量下载返回 `200`，内容 `{"ok": true, "val": 2026}` 与登记 SHA-256（前 16 位 `ee7063b4d837c212`）完全一致。

## 4. 在线 SQLite 备份与宿主零影响核对

- `gpu-agent backup --out /var/lib/gpu-agent-mcp/state/p4_backup.db` 生成 `401408` 字节一致性快照。
- 对备份库执行 `PRAGMA integrity_check` 返回 `ok`，验证包含 `succeeded_jobs=1`、`published_files=3`。
- 宿主机 `docker ps` 确认原有容器服务全部健康运行，`nginx` 为 `active`，外部 P0.11 会话仍在运行且本次作业临时会话已彻底释放。

## 5. 正式生产上线核验（P4.2 — `https://gpu.example.com`，`2026-12-19T20:56Z`）

- **DNS 与 TLS**：`gpu.example.com` `A` 记录解析至 `<VPS_PUBLIC_IP>`；通过 `certbot --webroot -w /var/www/gpu-agent-mcp` 签发独立 ECDSA 证书（`CN=gpu.example.com`，自动续期钩子 `nginx -t && systemctl reload nginx`）。
- **生产容器栈**：部署于 `/opt/gpu-agent-mcp` 与 `/etc/gpu-agent-mcp/config.toml`（`.env` `0600`），仅绑定 `127.0.0.1:18090`；`gpu-agent-mcp-api-1`（`uid=10001`, `healthy`）、`gpu-agent-mcp-worker-1` 与 `gpu-agent-mcp-watchdog-1`（`uid=10002`）全部运行正常，非 root 凭据验证 `colab 0.8.1`（`399.90 CU`, `Active assignments: 0`）与 `gwscli`（3 个精确 scope）。
- **独立 Nginx 站点**：`/etc/nginx/sites-enabled/gpu-agent-mcp.conf` 经 `nginx -t` 通过并平滑重载（`log_format gpu_agent_safe` 不记录 query string、票据路径与凭据头；`/d/`、`/u/`、`/approve/`、`/owner/`、`/oauth/`、`/internal/drive-token` 关闭 access log；`/mcp` 关闭缓冲；文件接口限额 `16m`；强制 HSTS 与 HTTP→HTTPS 301）。
- **公网 HTTPS 实测（外部客户端 → `https://gpu.example.com`）**：
  - `GET /health` → `200 {"status":"ok"}`
  - `GET /.well-known/oauth-protected-resource` & `/.well-known/oauth-authorization-server` → `200`
  - 匿名 `POST /mcp` → `401` 并返回 `WWW-Authenticate: Bearer resource_metadata="https://gpu.example.com/.well-known/oauth-protected-resource"` 与 `Cache-Control: no-store`
  - 无效引导 `POST /internal/drive-token` → `401 AUTH_REQUIRED`（P0.8 正式域名 HTTPS 通道已就绪）
  - 使用已签发固定 Key（公开 ID `<key_id>`）访问 `POST /mcp`：`tools/list` 返回全部 **17 个工具**，`get_usage` 返回实时余额 `399.90 CU` 与每日预算 `6.0 CU`。
- **宿主机原有服务零影响**：宿主机上原有 HTTPS 站点与容器服务均与部署前基线完全一致。

## 6. Drive 放行核对、专用根目录配置与 P4.5 降级演练（`2026-12-19T21:07Z`）

- **放行条件逐项核对**：`P0.7`、`P0.8`（含正式域名 HTTPS `/internal/drive-token`）、`P0.10`（100 MiB 直传与 VPS 零大流量）、`P0.11`（75.1 分钟实钟跨小时续期）、`P0.12`（中断与安全释放）、`P0.13`（4 代 Checkpoint 换 VM 比特级恢复）全部通过。
- **专用项目根目录**：通过 `uid=10002` Worker 凭据在 Google Drive 新建应用专属根目录 **`gpu-agent-mcp-projects`**（Folder ID：`<DRIVE_ROOT_FOLDER_ID>`），已写入 `/etc/gpu-agent-mcp/config.toml`（`[drive] enabled = true`、`root_folder_id = "<DRIVE_ROOT_FOLDER_ID>"`，不含任何凭据）。
- **P4.5 在线演练（经公网 `https://gpu.example.com/mcp`）**：
  1. 在新目录下创建锁定版本的探针文件并提交在途 Drive 作业 `<drive_job_id>`。
  2. 作业在途期间将 `/etc/gpu-agent-mcp/config.toml` 改为 `enabled = false` 并仅重启 `api`：
     - 新提交的 `storage_backend="google_drive"` 作业立即被拒绝（`POLICY_DENIED`）。
     - 在途 Drive 作业 `<drive_job_id>` 由 `worker` 顺利执行收尾（`47.0s`，`SUCCEEDED / VERIFIED / RELEASED`）。
     - 同步提交的 `storage_backend="local"` 本地模式作业正常完成（`44.1s`，`SUCCEEDED / VERIFIED / RELEASED`）。
     - 核实已验证的 Drive 产物/作业索引（`get_artifacts`）与远端 Drive 文件本身（`trashed=false`、SHA-256 一致）完好保留。
  3. 演练后已恢复 `[drive] enabled = true` 并重启确认 `api` 健康，禁用临时演练 Bot、清理探针文件，确认 `colab sessions` 为空（`Active assignments: 0`，余额 `399.90 CU`）。

## 7. 剩余待本人外部联调项（未勾选事项说明）

- **P4.3 / P4.4**：待在正式 OpenClaw 宿主机连接 `https://gpu.example.com/mcp` 跑完端到端作业，并在浏览器完成首次 Passkey 绑定与私聊审批实测。
- **P0.6 / P0.9 / P5.3 / P5.4**：待在官方 ChatGPT / Claude 产品界面添加 `https://gpu.example.com/mcp` 自定义连接器完成三端联调。
