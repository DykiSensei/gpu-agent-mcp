# GPU Agent MCP 接口契约

[项目入口](README.md) · [系统设计](DESIGN.md) · [开发计划](DEVELOPMENT_PLAN.md)

本文定义接口契约 v1，供客户端配置、联调和契约测试使用。服务入口示例为 `https://gpu.example.com/mcp`，匿名客户端说明位于 `https://gpu.example.com/skill.md`。客户端从 `tools/list` 发现当前有权使用的工具，不能以此代替服务端授权。

## 1. 接入

统一入口为 `https://gpu.example.com/mcp`，传输采用 Streamable HTTP。由 SDK 处理版本协商、JSON-RPC、流式响应和连接取消。只对当前协商版本开放必要方法。HTTP 文件接口在同一主机的 `/api/v1` 下。客户端断开仅结束本次请求，取消已经持久化的计算必须显式调用 `cancel_job`。

| 客户端 | 常用凭据 | 配置约束 |
| --- | --- | --- |
| OpenClaw | `X-API-Key`，也支持 OAuth | 每个实例独立密钥，使用环境变量注入。切换 OAuth 时移除静态请求头。 |
| ChatGPT 官方连接器 | OAuth 2.1 | 核验写工具权限、资源发现、回调、续期和下载。凭据留在客户端配置中。 |
| Claude 官方连接器 | OAuth 2.1 或 `X-API-Key` | 单次请求只选一种。个人连接器不得发布给无权使用该账户的人。 |

### OpenClaw 配置

```json
{
  "mcp": {
    "servers": {
      "gpu-agent": {
        "url": "https://gpu.example.com/mcp",
        "transport": "streamable-http",
        "headers": {
          "X-API-Key": "${GPU_AGENT_API_KEY}"
        },
        "requestTimeoutMs": 60000,
        "connectionTimeoutMs": 10000
      }
    }
  }
}
```

由私有环境的密钥管理机制提供 `GPU_AGENT_API_KEY`，配置文件不存真值。改用 OAuth 时，删除 `headers` 并增加 `"auth": "oauth"`，通过 `openclaw mcp login gpu-agent` 走授权流程。对同一个 Bot 预先绑定两种凭据，切换后仍可查询原来的任务。

### HTTP 与认证

- 需要认证的请求只能有一个 `X-API-Key` 或一个 `Authorization: Bearer <access_token>`。重复头、同时提供两类、格式歧义返回 400。认证失败禁止降级。匿名或过期凭据返回 401，OAuth 启用时附带指向受保护资源元数据的 `WWW-Authenticate`。权限不足返回 403，跨空间猜测对象 ID 统一返回 404。
- 反代和应用均禁止记录凭据、签名路径、文件正文和授权码。按身份、来源 IP 和路由限流，429 附 `Retry-After`。MCP 访问令牌必须针对该资源签发，不能拿 Google Token 访问服务。
- 原生连接器无法给独立下载请求加头时，授权调用 `get_artifacts` 取得单文件短期链接。下载器无需知道长期密钥。OAuth 令牌仅在其声明的资源范围内使用，不能假设 MCP 令牌也适用于文件 API。

## 2. MCP 工具

当前对外开放 **18 个 MCP 工具**（首版 16 工具 + `create_upload_ticket` + `list_workspaces`）。

表中 `?` 表示可选，未列参数默认拒绝。服务端从认证上下文取得操作者，忽略客户端声称的所有权并拒绝 `bot_id`、本地绝对路径及原始 CLI 参数。所有 ID 为不透明字符串，时间使用 UTC RFC 3339，大小单位为字节。列表默认每页 20 条，上限 100 条，使用 `cursor` 翻页。

| 工具 | 主要输入 | 成功结果 | 最低权限 |
| --- | --- | --- | --- |
| `list_workspaces` | `kind?, cursor?, limit?` | 已授权私有与共享工作空间列表（含 `workspace_id, slug, role, can_write, drive_enabled, drive_root_folder_id`） | 已认证即可 |
| `get_usage` | 无 | `balance_cu, account_rate_cu_h, active_count, observed_at, stale, daily_budget, concurrency` | `usage:read` |
| `request_budget_increase` | `budget_date, extra_cu, reason, request_id` | `approval_id, state, approval_url, expires_in_s` | `budget:request`，无审批权 |
| `list_sessions` | `workspace_id?, cursor?` | 可见会话、实际硬件、租约、状态、`idle_timeout_s, idle_deadline, collection_protected` | `session:read` |
| `create_session` | `workspace_id, accelerator, request_id, timeout_s?` | `session_id, state`，异步创建（`timeout_s` 上限 7200s / 2 小时） | `session:write` |
| `stop_session` | `session_id, request_id` | `session_id, cleanup_state` | `session:stop` |
| `execute_python` | `session_id, code, request_id, timeout_s?, outputs?` | `job_id, state`，排入当前内核 | `session:execute`、`job:write` |
| `install_packages` | `session_id, packages, request_id` | `job_id, state`，在远端安装 | `session:execute`、`job:write` |
| `submit_job` | 见下方示例（`storage_backend` 枚举 `"local"` \| `"google_drive"`，`timeout_s` 上限 43200s / 12 小时） | `job_id, state, poll_after_s` | `job:write` |
| `get_job` | `job_id` | 作业状态、阶段、`waiting_reason`（排队原因）、时限、执行结果、产物与释放状态 | `job:read` |
| `list_jobs` | `workspace_id?, state?, cursor?` | 可见作业列表与下一页游标 | `job:read` |
| `get_logs` | `job_id, cursor?, limit_bytes?` | `text, next_cursor, truncated, eof`（含 `[drive-pull]` / `[drive-push]` 进度与速率） | `job:read`，他人作业另需 `logs:shared` |
| `cancel_job` | `job_id, request_id` | `job_id, state, cleanup_state`（准备/运行中每 2 秒响应实时中止并释放 VM） | `job:cancel` |
| `write_file` | `workspace_id, path, text, request_id` | `file_id, size, sha256` | `file:write` |
| `create_upload_ticket` | `workspace_id, path, size, sha256, request_id` | 预留 `file_id` 与 10 分钟单次 `POST /u/{ticket}` 地址 | `file:write` |
| `list_files` | `workspace_id, prefix?, cursor?` | 可见文件版本、大小、摘要及 Drive 产物的 `drive_file_id / drive_revision_id` | `file:read` |
| `read_file` | `file_id, offset?, limit_bytes?` | UTF-8 片段、下一偏移量 | `file:read` |
| `get_artifacts` | `job_id, issue_links?` | 产物清单、校验值、本地可选 `/d/{ticket}` 或 Drive `drive_file_id / drive_revision_id` | `job:read`、`file:read` |

权限还需叠加工作空间、对象归属及运行策略检查。创建工作空间及成员授权由管理端完成。`submit_job` 引用文件时校验读取权限，声明产物时校验写入权限。只有查询类工具标记只读。签发链接、占用资源、写入和停止工具给出明确的副作用说明。

### 约定与幂等性

- 所有修改型工具携带客户端生成的 `request_id`。以 `(principal_id, tool, request_id)` 和规范化参数摘要记账，在同一事务提交对象及去重记录后才返回。相同参数返回同一对象，参数不同时返回 `IDEMPOTENCY_CONFLICT`。客户端重试必须沿用原值。新建同一实验使用新值。
- `workspace_id` 来自管理员配置，`file_id` 指向不可变文件版本。`entrypoint` 必须匹配输入中的相对路径。`args` 为独立字符串数组，`dependencies` 仅接受规定格式的包名与版本，禁止 CLI 开关和本地路径。`outputs` 限定在本次远端任务目录，禁止绝对路径、越界和符号链接逃逸。
- `timeout_s` 正整数，受服务端上限约束。`accelerator` 只能从配置允许的硬件列表选择，未知型号直接拒绝。资源不足时返回可读原因，不能自动改用更昂贵型号。
- 文本工具默认每次最多 64 KiB，日志默认返回末段或游标后的 16 KiB，上限 64 KiB。文件过大时引导走 HTTP 接口。日志有截断或游标过期时明确标识。

### 查询日预算、并发状态与追加额度

`get_usage` 返回的 `daily_budget` 与 `concurrency` 示例见下。`remaining_cu` 已扣除在跑任务的滚动预留（每 30 分钟切片滚动结算），实际准入还受账户 `10.0 CU` 余额保护约束。所有 Bot 共用，服务从策略配置读取基础限额，不允许 Bot 修改。

```json
{
  "daily_budget": {
    "budget_date": "2026-12-20",
    "timezone": "UTC",
    "base_limit_cu": 30.0,
    "approved_extra_cu": 0.0,
    "estimated_used_cu": 3.5,
    "reserved_cu": 1.32,
    "remaining_cu": 25.18,
    "reserve_floor_cu": 10.0,
    "resets_at": "2026-12-21T00:00:00Z"
  },
  "concurrency": {
    "mode": "upstream_managed",
    "max_gpu_sessions": 0,
    "max_cpu_sessions": 0,
    "active_gpu_sessions": 2,
    "active_cpu_sessions": 1,
    "running_jobs": 3,
    "queued_jobs": 1,
    "upstream_gpu_backoff_until": null,
    "upstream_gpu_backoff_reason": null,
    "upstream_cpu_backoff_until": null,
    "upstream_cpu_backoff_reason": null
  }
}
```

当作业处于 `QUEUED` 时，`get_job` 通过 `waiting_reason` 明确反馈排队原因（如 `WAITING_UPSTREAM_CAPACITY` 表示触达 Google Colab 动态并发上限等待空位，`WAITING_BUDGET_SETTLEMENT` 表示当日剩余额度足够但正被在跑任务的临时预留占用，`WAITING_EXTERNAL_GPU` 表示账号存在外部未受管 GPU 会话）。

`request_budget_increase` 只能申请当日正数 CU，按 `request_id` 去重。Bot 私聊发链接，实际批准须本人 Passkey。批准后重新读取 `get_usage`，不得自动重放执行中的任务。追加申请与机型申请分别授权，不能彼此替代。

### 高成本资源审批

`submit_job` 和 `create_session` 同样受全局策略约束。T4、L4 自动申请，其他受支持的加速器需要本人批准。本地默认不设并发硬上限（交由 Google Colab 动态控制），异步作业 `RUNNING` 上限 `43200` 秒（12 小时，另含最多 15 分钟 `PREPARING` 准备缓冲），交互式会话上限 `7200` 秒（2 小时）；每日共享预算由所有者配置（样例默认 `6.0 CU`，生产可配置如 `30.0 CU`），采用 30 分钟滚动切片预留，账户保护线 `10.0 CU`。空闲交互会话按 CPU 900、T4 300、L4 和 TPU 180、G4 120、A100 和 H100 60 秒回收。执行、传输和校验不计入空闲。审批响应示例中链接为虚构占位符。

```json
{
  "job_id": "job_02",
  "state": "AWAITING_APPROVAL",
  "approval_id": "apr_02",
  "approval_url": "https://gpu.example.com/approve/example-only",
  "expires_in_s": 600,
  "poll_after_s": 30
}
```

创建会话时以 `session_id` 代替 `job_id`，使用 `list_sessions` 查看状态。发起 Bot 仅在本人私聊中转发。链接不出现在其他 Bot 的查询、审计记录或共享日志。服务器仅存随机票据的摘要，重复请求返回原对象和审批 ID，不重发明文票据。原链接丢失时由本人撤销旧申请或等其过期，再用新请求提交。

| 浏览器路由 | 约束 |
| --- | --- |
| `GET /approve/{ticket}` | 仅展示登录入口，禁止缓存，无副作用，不消耗票据。 |
| `POST /owner/passkey/options`、`POST /owner/passkey/verify` | 用有效票据换取绑定此次申请的一次性挑战，验证本人 Passkey，建立短时且限于此申请的会话。 |
| `POST /owner/approvals/{id}/decision` | 必须同时具备有效浏览器会话、CSRF 保护和匹配的申请摘要。只接受 `approve` 或 `reject`，事务内消费票据。 |

这些路由不注册为 MCP 工具。审批通过只进入排队状态，客户端继续轮询，不能再提交一份相同的计算。本人拒绝或超时后不自动重试。

### 云端连接器的文件上传

首版 OpenClaw 用固定 Key 直接 POST 文件。三端联调时增加 `create_upload_ticket(workspace_id, path, size, sha256, request_id)`，要求 `file:write`。服务预留文件 ID 并签发默认 10 分钟的单用途 `POST /u/{ticket}` 地址。只接收绑定大小和摘要的原始字节，复查授权后校验并原子发布。票据不得更换目标路径。成功后不可再次写入，断线先用 `list_files` 查询预留 ID 是否已发布，未发布且票据已失效才重新申请。首版不承诺大文件上传断点续传。

### 训练作业与 Google Drive

`submit_job` 默认 `storage_backend=local`，现有调用不变。训练作业指定 `google_drive`。以下示例使用本地小脚本和 Drive 数据集。`drive_file_id` 由官方 Drive 连接器取得，示例 ID 为占位符。示例脚本必须实现 [Checkpoint 契约](DESIGN.md) 并能在训练安全点保存。

```json
{
  "request_id": "train-001",
  "workspace_id": "ws_demo",
  "accelerator": "T4",
  "storage_backend": "google_drive",
  "inputs": [
    {"file_id": "file_script", "path": "train.py"},
    {"drive_file_id": "drv_dataset", "revision_id": "rev_12", "path": "data/train.bin"}
  ],
  "entrypoint": "train.py",
  "output_folder_id": "drv_job_root",
  "outputs": ["model.safetensors", "metrics.json"],
  "checkpoint": {"enabled": true, "interval_minutes": 10, "keep_verified": 3},
  "timeout_s": 7200
}
```

- 每个输入恰选 `file_id` 或 `drive_file_id`。Drive 输入须固定 `revision_id` 或 `sha256`，预检核对权限、目录、真实版本和可下载性。`output_folder_id` 必须是本项目预绑定的目标目录，省略时使用项目默认值。服务创建独立作业目录，禁止按文件名覆盖他人产物。
- `checkpoint.enabled` 显式启用。频率和保留数默认取 [配置](config.example.toml)，仅允许服务端策略接受的值，客户端不能降低保护要求。输入版本、输出目标、保存策略与恢复来源都纳入请求摘要与审批。
- 恢复训练时沿用兼容脚本、依赖、训练配置及输入版本，改用新 `request_id`，并在同一请求中增加 `"resume_from": {"job_id":"job_prior","checkpoint_id":"latest_verified"}`。也可指定具体 `checkpoint_id`。首次提交先按请求标识去重，再将选择结果与不可变快照 ID 一起持久化。重试返回原作业，不重新选取版本。
- `get_job` 追加 `storage_backend`、`drive_auth_state`、`last_verified_checkpoint`、`resumed_from` 和 `checkpoint_lag_s`。`get_artifacts` 仅为已授权对象返回下列信息。Drive 文件不签发本地下载票据，调用方通过自己的 Drive 授权读取。不得返回 OAuth 凭据、授权回调链接或可恢复上传会话 URI。

```json
{
  "job_id": "job_train_01",
  "storage_backend": "google_drive",
  "artifact_state": "VERIFIED",
  "artifacts": [
    {
      "path": "metrics.json",
      "drive_file_id": "drv_metrics",
      "revision_id": "rev_01",
      "size": 2048,
      "sha256": "0000000000000000000000000000000000000000000000000000000000000000",
      "verified": true
    }
  ],
  "last_verified_checkpoint": {"checkpoint_id":"ckpt_003","step":3000,"manifest_file_id":"drv_manifest_003"}
}
```

此清单节选只展示一项产物，摘要为示例占位值。输出没有可用修订 ID 时，使用文件 ID 和实际校验摘要固定内容。`collection.protected` 在两种后端含义相同，Drive 上传和核验期间均有效。

## 3. 一次完整调用

先用 `write_file` 写入 `main.py`，或通过 HTTP 上传文件。示例脚本在任务工作目录生成一个可校验的小文件。

```python
from pathlib import Path

Path("result.txt").write_text("42\n", encoding="utf-8")
print("done", flush=True)
```

假设返回 `file_01`，调用 `submit_job`。以下是工具参数与结果，省略 JSON-RPC 外层。

```json
{
  "workspace_id": "ws_demo",
  "request_id": "smoke-001",
  "accelerator": "CPU",
  "inputs": [{"file_id": "file_01", "path": "main.py"}],
  "entrypoint": "main.py",
  "args": [],
  "dependencies": [],
  "outputs": ["result.txt"],
  "timeout_s": 300
}
```

```json
{"job_id":"job_01","state":"QUEUED","poll_after_s":5}
```

按 `poll_after_s` 轮询 `get_job`，期间可用 `get_logs` 增量查看日志。即使收到客户端超时，也先用相同请求标识取回原作业。示例最终结果如下。

```json
{
  "job_id": "job_01",
  "state": "SUCCEEDED",
  "execution_state": "SUCCEEDED",
  "exit_code": 0,
  "artifact_state": "VERIFIED",
  "cleanup_state": "RELEASED",
  "actual_accelerator": "CPU",
  "artifact_count": 1,
  "error": null
}
```

随后用 `get_artifacts` 获取 `file_id`、大小、SHA-256 和按需签发的链接。下载、验证摘要并检查文件内容为 `42` 加换行。客户端不应把链接写进长期对话记录。

### 回收期间的状态

`get_job` 在计算结束和释放确认之间返回 `collection` 与 `cleanup_state`。以下示例为首个宽限期已过、仍有进度的任务。未知字节数和最近进度用 `null`，不能填零冒充停滞。

```json
{
  "job_id": "job_01",
  "state": "COLLECTING",
  "execution_state": "SUCCEEDED",
  "artifact_state": "PENDING",
  "cleanup_state": "PENDING",
  "collection": {
    "protected": true,
    "started_at": "2026-12-19T10:00:00Z",
    "grace_until": "2026-12-19T10:03:00Z",
    "deadline": "2026-12-19T10:10:00Z",
    "last_progress_at": "2026-12-19T10:04:18Z",
    "verified_files": 1,
    "expected_files": 2,
    "received_bytes": 12582912,
    "missing": []
  }
}
```

- `stop_session` 和 `cancel_job` 遇到受保护传输，返回 `cleanup_state=PENDING`、`deferred_reason=COLLECTION_PROTECTED` 及截止时间。记录停止意图，保护期结束后完成停机。重复调用不会绕过保护。
- 收齐后立即确认停机，交互会话无停止意图时重新开始空闲计时。`get_job` 返回 `release_confirmed_at`，未证实时为 `null`。`get_artifacts` 仅列已验证文件，另列缺失路径、失败原因及是否还能从 VPS 下载。
- 结果已发布到 VPS 后可随时在保留期内下载。HTTP 中断时使用同一文件版本和 `Range` 恢复，票据过期则重新签发，不能因此触发新 GPU 分配。该能力只覆盖 VPS 到客户端这一段。

## 4. HTTP 文件接口

| 方法和路径 | 行为 |
| --- | --- |
| `POST /api/v1/files` | multipart 提交 `workspace_id, path, file`，携带 `Idempotency-Key`。流式写临时文件，校验大小、摘要、磁盘余量和权限后原子落盘，201 返回文件元数据。 |
| `GET /api/v1/files/{id}` | 按文件读取权限返回版本、大小、摘要、到期时间。 |
| `GET /api/v1/files/{id}/download` | 校验读取权限后流式返回，支持 `Range`、206、416、`ETag`，默认附件下载。 |
| `DELETE /api/v1/files/{id}` | 要求文件删除权限和 `Idempotency-Key`。被活跃作业引用时返回 409，否则撤销链接并进入回收队列。 |
| `GET /api/v1/jobs/{id}/logs` | 按作业读取权限返回脱敏日志，与 MCP 共用游标语义。 |
| `GET /api/v1/jobs/{id}/artifacts` | 检查作业与文件读取权限，返回清单，默认不附链接。 |
| `GET /d/{ticket}` | 凭随机短期票据读取单个文件版本。支持断点续传，同一票据允许在有效期内重用。 |
| `POST /u/{ticket}` | 凭 `create_upload_ticket` 签发的 10 分钟单次票据上传原始字节，严格校验大小与 SHA-256 后原子发布。 |
| `GET /skill.md` | 匿名只读 Bot 接入指南（工具列表、工作流、参数约束与安全提醒）。 |
| `GET /health` | 仅返回进程存活状态，隐藏主机、版本、账户、余额和任务信息。 |

文件接口不接受 Bot 所在主机的本地路径。下载票据默认 15 分钟过期，仅存摘要，绑定签发身份、凭据、工作空间、文件版本和读操作。每次请求检查权限变化、撤销与到期。链接一旦泄露，在撤销前持有者即可下载，因此默认 `issue_links=false`，响应加 `Cache-Control: no-store`。不给模型返回 Google 或 VPS 的凭据。

## 5. 错误与客户端行为

HTTP 层负责鉴权与传输错误。JSON-RPC 结构错误交给 MCP SDK。已识别工具的业务失败使用 `isError: true`，在 `structuredContent` 返回稳定对象并提供简短文本。查询一个运行失败的作业本身仍是成功查询。下例表示申请结果尚未确定。

```json
{
  "ok": false,
  "error": {
    "code": "ALLOCATION_UNKNOWN",
    "message": "分配请求超时，正在核对远端实例。",
    "retryable": false,
    "job_id": "job_01",
    "trace_id": "tr_01"
  }
}
```

| 错误码 | 客户端处理 |
| --- | --- |
| `INVALID_INPUT`、`IDEMPOTENCY_CONFLICT` | 修正参数，只有新意图才换请求标识。 |
| `AUTH_REQUIRED`、`FORBIDDEN` | 按当前认证模式更新凭据或联系管理员，不切换到匿名模式。 |
| `DRIVE_AUTH_REQUIRED`、`DRIVE_SCOPE_DENIED` | 由本人恢复 Drive 离线授权或核对命令权限，不复用 Colab 凭据。 |
| `DRIVE_UNAVAILABLE`、`DRIVE_QUOTA_EXCEEDED` | 直传未就绪或容量受限，禁止自动改走 VPS 或开启新 VM 等待。 |
| `DRIVE_VERSION_CHANGED`、`DRIVE_VERIFICATION_FAILED` | 核对固定版本和摘要，不发布未验证文件，保留最近完整快照。 |
| `CHECKPOINT_UNAVAILABLE`、`CHECKPOINT_INCOMPATIBLE` | 选择可读、已核验且与脚本兼容的快照。不得自动从零开始。 |
| `GOOGLE_AUTH_REQUIRED` | 由所有者在 VPS 重新授权，Bot 不接收授权码。 |
| `DAILY_BUDGET_EXCEEDED` | 返回剩余、所需估算、重置时间和是否允许申请追加。客户端不得循环提交。 |
| `COLLECTION_TIMEOUT`、`RESERVE_PROTECTION` | 已到 10 分钟回收上限或账户保护线，查询已验证产物和缺失清单，禁止自动重跑。 |
| `POLICY_DENIED`、`BUDGET_LOW`、`USAGE_UNAVAILABLE` | 查询策略和余额，阻止新增消耗，保留查询、取消和释放能力。 |
| `QUEUE_FULL`、`RATE_LIMITED`、`RESOURCE_UNAVAILABLE` | 尊重重试间隔，有限退避，避免重复占用。 |
| `ALLOCATION_UNKNOWN`、`RUNTIME_LOST`、`CLEANUP_FAILED` | 查询已有任务与清理状态，不盲目重跑或释放陌生实例。 |
| `OUTPUT_MISSING`、`TRANSFER_FAILED`、`STORAGE_FULL` | 查看已保存的部分结果与剩余补救时间，必要时通知所有者。 |
| `CLI_INCOMPATIBLE`、`EXECUTION_TIMEOUT` | 查看版本或超时类型，确认回收结果后再决定是否重试。 |
