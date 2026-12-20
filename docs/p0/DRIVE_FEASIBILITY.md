# P0 专项评估报告：Google Drive（`colab drivemount`）用于大文件与训练场景的可行性

- **评估时间（UTC）**：`2026-12-19T18:40:00Z` – `2026-12-19T18:42:00Z`
- **测试基线**：`google-colab-cli 0.8.1` / Python `3.12.3` / 个人 VPS（无桌面环境 `env -i HOME=/root </dev/null`）
- **关联文档**：[P0 总报告](REPORT.md) · [项目设计](../../DESIGN.md) · [开发计划](../../DEVELOPMENT_PLAN.md)

---

## 1. 结论先行（供整体设计调整）

**不推荐将 `colab drivemount` 作为 GPU Agent MCP 训练与大文件存储的主方案。**

| 评估维度 | 实测结论 | 对系统的影响 |
| --- | --- | --- |
| **无人值守可用性** | **不可用（阻断）** | 实测在无桌面环境下直接触发交互式 Google 浏览器授权提示（`REQUIRED: Google Drive Authorization needed`），随后因无人工点击而挂载失败（`ValueError: mount failed`）。官方 `colab_cli/SKILL.md` 亦明确标注 `drivemount` 为交互式命令、**不适合 Agent 自动调用**。 |
| **失败信号可靠性** | **存在假成功风险** | 远端内核抛出 `ValueError: mount failed` 且 `/content/drive` 未挂载，但 `colab drivemount` 子进程退出码仍返回 **`0`**，若仅靠进程退出码会误判挂载成功。 |
| **安全与隔离边界** | **权限面过大** | 即使由所有者在浏览器手动点通 DriveFS 授权，挂载结果也是整个个人 `MyDrive/` 根目录；在 AI 生成的训练代码所在的 VM 内暴露个人全部 Drive 文件，违背最小权限原则。 |
| **推荐替代架构** | **对象存储（R2 / OSS / S3）直传**（或私有 HF Hub） | 100% 无头自动化、按项目/作业前缀严格隔离、Colab 机房直连绕过 VPS 10M 带宽、天然支持 checkpoint 续训与精确 SHA-256 校验。 |

---

## 2. 源码与实测证据

### 2.1 官方声明（`google-colab-cli 0.8.1` 内置文档）
在已安装包的 `colab_cli/SKILL.md` 中明确写明：
- 第 55 行：`Never run colab repl, colab ssh without -- CMD, colab auth, or colab drivemount interactively from an agent — auth/drivemount genuinely require a human at the terminal.`
- 第 66 行：`colab drivemount -s <name> [PATH] — mounts Drive at /content/drive by default (interactive; not agent-runnable).`

### 2.2 认证传播机制（`colab_cli/commands/automation.py:133-233`）
1. `colab drivemount` 在远端内核运行 `from google.colab import drive; drive.mount('/content/drive')`。
2. 远端 VM 通过 WebSocket 向本地 CLI 发起 `authType="dfs_ephemeral"` 请求。
3. 本地 CLI 向 `https://colab.research.google.com/tun/m/credentials-propagation/{endpoint}` 发起 `dryrun=true, propagate=true, record=false` 检查。
4. 当后端返回 `unauthorized_redirect_uri` 时，CLI 打印 Google 浏览器授权链接并阻塞等待终端输入（优先读取 `/dev/tty`，失败时退回 `sys.stdin.readline()`）。
5. 随后 CLI 发送 `dryrun=false` 尝试传播凭据。

### 2.3 VPS 实机无桌面实测结果（CPU 会话 `p0-drive-test`）
在完全无桌面环境（`env -i HOME=/root </dev/null`）下执行 `colab --config <tmp>/sessions.json drivemount -s p0-drive-test /content/drive`：
- **现象**：
  1. 输出 `[colab] REQUIRED: Google Drive Authorization needed. Please visit: <OAUTH_REDIRECT_URL_REDACTED>`。
  2. 因无 `/dev/tty` 且 `stdin` 为 `/dev/null`，`Press Enter after you have granted access...` 立刻读到 EOF 并继续执行 `dryrun=false`。
  3. 远端内核抛出 `ValueError: mount failed`，`/content/drive` 与 `/content/drive/MyDrive` 均不存在。
  4. **异常现象**：CLI 进程退出码为 `0`（未将远端内核 `ValueError` 映射为非零退出码）。
- **清理核对**：测试结束后已执行 `colab stop -s p0-drive-test`，复查 `colab sessions` 返回 `No active sessions found on server.`，无残留实例。

> **补充说明**：本次未由所有者在浏览器中交互点击授权链接，因此未进一步验证“一次性手动点通后，Google 侧是否会在后续新 VM 上缓存 `dfs_ephemeral` 免交互传播”。即便某段时间内可缓存，其凭据有效期、跨地域/跨 VM 失效时的不可预测中断，以及“挂载整个 `MyDrive/`”的安全暴露面，仍使其不适合作为无人值守服务的基础存储层。

---

## 3. 训练与大文件存储方案对比（供设计调整决策）

结合 VPS 实测约束（**1.9 GiB 内存、下行 10 Mbps / 上行 ~3.5 Mbps、`colab upload/download` 约 5× RSS 膨胀且 32 MiB 上传超时**），三种大文件方案对比如下：

| 方案 | 带宽路径 | VPS 内存占用 | 无头自动化 | 权限隔离 | 续训 / Checkpoint | 额外成本与复杂度 |
| --- | --- | --- | --- | --- | --- | --- |
| **当前 VPS 中转（`colab upload/download`）** | Client ↔ VPS ↔ Colab | 高（`74 + 5×文件大小` MiB） | 完整支持 | 强（VPS 控权） | 不适合大文件 | 零；**仅适合 ≤ 12–16 MiB 的代码、日志、指标、小产物** |
| **方案 B：`colab drivemount`（Google Drive）** | Colab ↔ Google Drive | 极低 | **受阻（需人工浏览器 OAuth）** | **弱（暴露整个 MyDrive）** | FUSE 异步刷盘有延迟风险 | 零额外服务，但运维与安全风险高 |
| **方案 A：外部对象存储（Cloudflare R2 / 阿里云 OSS / S3）直传** | Client / Colab ↔ 对象存储（VPS 仅签发预签名 URL） | 极低（几乎为 0） | **100% 无头支持** | **极强（单对象/单前缀预签名，限时限动作）** | **极佳**（定时直传 checkpoint，换 VM 秒级拉回续训） | 极低（R2 免费 10 GB + 0 出口流量费）；需在架构中增加轻量的 `External Artifact / Dataset` 能力 |
| **方案 C：私有 HuggingFace Hub（或 ModelScope）** | Colab ↔ HF Hub | 极低 | **100% 无头支持** | 强（按 Repo 细粒度 Token） | 较好（适合模型/LoRA/数据集） | 零；仅覆盖 ML 模型/数据集，不如对象存储通用 |

---

## 4. 给整体设计的具体调整建议

若项目明确包含**模型训练（数据集 > 16 MiB、训练 checkpoint 持久化、大权重回收）**，建议对 [DESIGN.md](../../DESIGN.md) 和 [API.md](../../API.md) 做“**控制面与数据面分层**”的微调，而不是强行放大 VPS 中转：

1. **明确定位“双通道文件策略”**
   - **内联/小文件通道（走 VPS，v0.1 必做）**：代码脚本、配置文件、日志、评估指标（JSON/CSV/图表）、小产物。单文件硬上限按 P0.4 实测收敛到 **`12–16 MiB`**，单路串行传输。
   - **大文件/训练通道（绕过 VPS，对象存储直传）**：数据集、预训练底座、周期 checkpoint、最终权重。Colab VM 与外部存储（优先 S3/R2 预签名 URL，或按需支持私有 HF Repo）直连，**字节流绝不经过 10M VPS**。
2. **预签名直传的最小接口设计（不破坏现有安全模型）**
   - **安全不退化**：不把长期 S3 AK/SK 注入到 Colab VM！改为由 VPS 根据本次 `job_id` 和 `workspace_id` 生成**限时、限前缀或单对象的预签名 GET（输入）/ PUT（输出/checkpoint）URL**，以结构化清单传入本次任务目录。
   - **产物仍可校验与跨 Bot 共享**：训练脚本上传大权重后，将小体积 `manifest.json`（含对象键、大小、SHA-256、指标、checkpoint 步数）作为常规小产物回传 VPS；其他授权 Bot 调用 `get_artifacts` 时，VPS 鉴权后动态签发短期下载链接（直接指向对象存储），本机/客户端满速下载，撤权后不再签发新链接。
   - **支持 120 分钟上限下的断点续训**：训练脚本每 epoch/每 15 分钟将最新 checkpoint 直传对象存储并刷新 `latest_checkpoint.json`；即便 VM 被 Colab 回收或触发 120 分钟硬截止，下一次作业直接从上次 checkpoint 续训。
3. **版本排期建议**
   - **v0.1（OpenClaw 闭环）**：按实测将 VPS 中转单文件上限调为 `12–16 MiB`；在作业输入/产物元模型中预留 `storage_backend`（`local` | `s3_presigned`）字段，避免后续改表结构。
   - **训练增强包（可在 v0.1 之后、v1.0 之前独立交付，预计 2–3 人日）**：接入 Cloudflare R2 / S3 兼容存储的预签名上传下载与 checkpoint 清单回收，正式解锁 GB 级训练与续训能力。
   - **明确弃用 `colab drivemount` 作为后端存储依赖**（保留说明：仅限所有者本人交互式手工实验，不进入 GPU Agent MCP 自动调度路径）。
