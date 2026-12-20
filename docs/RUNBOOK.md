# GPU Agent MCP 运维、应急释放与回滚手册（v1.1）

## 1. 首次部署检查清单
1. 独立创建 `/etc/gpu-agent-mcp/config.toml`（参照 [config.example.toml](../config.example.toml)，默认 `drive.enabled = false`）与 `/etc/gpu-agent-mcp/.env`（`chmod 600`，参照 [.env.example](../.env.example)）。
2. 启动独立 Compose 项目（不触碰宿主机其他已有服务）：
   ```bash
   docker compose --env-file /etc/gpu-agent-mcp/.env up -d --build
   ```
3. 在 `worker` 容器内以非 root `gpuworker` 完成 Google Colab CLI 凭据放置（`0600`）并验证：
   ```bash
   docker compose exec worker colab version
   docker compose exec worker colab sessions
   docker compose exec worker colab usage
   ```
4. 初始化数据库、签发 OpenClaw 长期 Key、签发本人首枚 Passkey 引导：
   ```bash
   docker compose exec api gpu-agent init-db
   docker compose exec api gpu-agent key create --name openclaw --no-expiry
   docker compose exec api gpu-agent passkey bootstrap
   ```
5. 部署独立 Nginx 站点 [nginx-gpu-agent-mcp.conf.example](../deploy/nginx-gpu-agent-mcp.conf.example)，先执行 `nginx -t` 再 `systemctl reload nginx`，并核实宿主机原有站点均正常。

## 2. 一致性备份与隔离恢复
- **备份**（严禁直接复制正在写入的主 `.db` 文件）：
  ```bash
  docker compose exec api gpu-agent backup --out /var/lib/gpu-agent-mcp/state/backup-$(date -u +%Y%m%dT%H%M%SZ).db
  ```
- **恢复**：先停 `worker` 与 `watchdog`（`docker compose stop worker watchdog`），校验备份 SHA-256，替换数据库文件，废止旧未决审批和票据，再启动后先执行只读核对 `gpu-agent reconcile --dry-run`。

## 3. 应急释放与故障排查
- 查看本地未释放实例与远端状态：
  ```bash
  docker compose exec api gpu-agent reconcile --dry-run
  docker compose exec worker colab sessions
  docker compose exec worker colab usage
  ```
- **严禁执行 `colab stop --all`**（避免误停本人手动打开的 Notebook）。仅按本服务记录的精确会话名或端点 ID 停止：
  ```bash
  docker compose exec worker colab stop -s <managed_endpoint_id>
  ```
- 若本人所有 Passkey 丢失，仅可在 VPS 本地执行恢复（立即废止全部旧 Passkey、浏览器会话与未决审批）：
  ```bash
  docker compose exec api gpu-agent passkey recover
  ```

## 4. 并发、日预算与时长策略调整
- 所有者可在 `/etc/gpu-agent-mcp/config.toml` 中调整以下核心策略并重启 `api` / `worker` 生效（重载保留当日已记消费，不清零）：
  - `[budget] daily_cu_limit = 30.0`（每日共享预算，默认样例 `6.0`）、`rolling_slice_s = 1800`（30 分钟滚动切片预留）。
  - `[allocation] max_gpu_sessions = 0`、`max_cpu_sessions = 0`（`0` = 本地不设硬上限，交由 Google Colab 动态控制；设为正整数则恢复本地硬上限）、`max_task_minutes = 720`（异步作业最长 12 小时）、`max_session_minutes = 120`（交互会话最长 2 小时）。
- **无中断升级注意**：升级/重启 `worker` 前必须先核对无 `RUNNING` / `COLLECTING` 作业（`colab sessions` 为空），避免中断在跑训练并触发 `UNKNOWN` 状态。

## 5. Drive 禁用与服务回滚
- **禁用 Drive 直传并退回本地模式**：将 `/etc/gpu-agent-mcp/config.toml` 中 `[drive] enabled = false`，重启 `api` / `worker`。在途任务按原回收规则收尾，已验证的 Drive 文件与恢复索引完整保留。
- **版本回滚**：
  1. 先暂停新任务接单（`docker compose stop api`），保留 `worker` / `watchdog` 收尾或人工导出未结实例清单。
  2. 确认所有受管 Colab 端点已释放（未知归属实例保留给本人核实）。
  3. 仅回退本项目镜像版本、配置与一致性备份，仅撤销本项目 Nginx 站点配置。
  4. 启动后核对远端 `colab sessions` 与宿主机其他已有站点可用性。
