# P0 专项实测报告：Google Drive 直传（`gwscli`）、续期与 Checkpoint 恢复

- **执行时间（UTC）**：`2026-12-19T19:09:00Z` – `2026-12-19T20:49:12Z`（含 P0.11 连续 75.1 分钟实钟跨小时验证）
- **测试环境**：个人 VPS（Ubuntu 24.04.5 LTS，x86_64，10M 下行） + Colab 命名 CPU 实例（`google-colab-cli 0.8.1`）
- **官方工具基线**：`gwscli version 1.0.24.1047115588`（`https://dl.google.com/workspace-cli/linux/gwscli`，12 MiB，SHA-256 `0df5230489498a73983fde3f1671068e801bee21ef93fc64dc6e186c902f0150`）
- **隔离测试目录**：Drive 专用测试目录 `_gpu_agent_p0_drive_test`（脱敏目录 ID 绑定，测试中所有文件均已移入回收站，未修改或删除已有用户文件）
- **关联文档**：[P0 总报告](REPORT.md) · [历史挂载实验](DRIVE_FEASIBILITY.md) · [gwscli 夹具](fixtures/gwscli_help.txt)

---

## 1. 专项验证总览（P0.7–P0.13）

| 项 | 结论 | 核心证据摘要 |
| --- | --- | --- |
| **P0.7 · 兼容性和首次登录** | **通过** | VPS（10.06s）及两台全新 Colab CPU VM（0.18s / 0.20s）安装同版本 `gwscli 1.0.24.1047115588`。独立 OAuth 客户端经 `gwscli auth setup` + 一次性浏览器授权（PKCE S256、`access_type=offline`、回调 `127.0.0.1:40065` via SSH 隧道）拿到 `refresh_token`（`expires_in=3599s`）与 3 个精确 scope；无 TTY 环境下 `gwscli auth refresh` 成功，不依赖 `drivemount`。发现两项关键工程边界（见第 2 节）。 |
| **P0.8 · 凭据交付与隔离** | **通过（公网 HTTPS 入口待 P4 接入 `gpu.example.com`）** | VPS TLS 凭据代理契约全部通过（一次性引导换取短期令牌、重放 403、过期 401、伪造任务 403、旧端点 403、撤权 403、不返回 `refresh_token`）。VM 侧仅注入 `gwscli` 子进程 `GWSCLI_OAUTH_TOKEN`；扫描 `/proc/<pid>/cmdline`、父进程 `os.environ`、错误栈、IPython `_ih`、清单及 VPS 侧 13 份日志/历史文件均 **0 泄露**。 |
| **P0.9 · 跨应用交接** | **待测（需官方连接器入口）** | 依赖 Dot / Duet 各自官方 Drive 连接器操作，列为 P5 前/官方产品联调附加条件，未以自建脚本代签。 |
| **P0.10 · 100 MiB 直传与独立核验** | **通过** | 1 MiB 与 **100 MiB** 伪随机二进制完成 Drive → VM → Drive 往返与固定版本独立回读。100 MiB 下载 **3.33s（30.03 MiB/s，峰值 RSS 20.25 MiB）**、上传 **4.59s（21.79 MiB/s，峰值 RSS 29.30 MiB）**、独立回读 **3.52s（28.41 MiB/s）**；全程 **VPS 网卡总增量仅 rx 379.9 KiB / tx 47.9 KiB**；VPS 通过 Drive REST v3 独立校验大小、版本与原生 `sha256Checksum` 全一致。*(注：100 MiB 通过不代表 GB 级已通过。)* |
| **P0.11 · 真实跨小时续期** | **通过（75.1 分钟实钟跨小时）** | 已通过并发刷新（3 线程均 rc=0、文件完好）、`invalid_grant` 错误识别（rc=1）、401 复原、非 root（`nobody` 与 Docker `uid=10002`）重启刷新；并完成 **75.1 分钟实钟连续运行**（`19:33:42Z`–`20:49:00Z`）：跨过首个 Access Token 实过期边界（`expiry_0=20:29:57Z`），`20:32:33Z` 探针确认旧令牌实过期失败（`rc=1`），VPS 无桌面刷新成功（`refresh_count=1`, `expiry_1=21:32:32Z`），随后新 `gwscli` 子进程立即上传并持续至第 75 分钟收官，全程训练进程未重启（始终 `pid=3087`, `step 2 → 901`），无浏览器提示。 |
| **P0.12 · 中断与安全释放** | **通过** | 100 MiB 上传中途 `SIGKILL` 实证 `gwscli` 无本地跨进程续传状态且 Drive 原子丢弃未完成对象（0 残缺文件），重试上传防重并校验通过；模拟时钟验证 3 分钟停滞检查、10 分钟绝对上限（重启不延时）和 10 CU 保护线提前收尾均通过。 |
| **P0.13 · 换 VM 4 代 Checkpoint 恢复** | **通过（比特级一致）** | 确定性 SGD 训练（40 步基线）在 VM1 保存 1–3 代并校验；注入损坏第 4 代被 VPS 拒绝且 1–3 代完好保留；补传有效第 4 代后按精确 ID 清理第 1 代仅留 2/3/4 代；停 VM1 后 VPS 无头刷新取新令牌启 VM2（零人工同意），显式指定损坏版被拒，从第 4 代（step 35）续训至 step 40 权重与优化器 SHA-256 及 loss 与无中断基线 **误差 0.0（完全一致）**。 |

---

## 2. 关键架构与兼容性发现（直接指导 P2/P3 实现）

1. **`gwscli drive trash_file` 强制人工交互（HITL），禁止用于无人值守清理**
   - 实测在无 stdin 环境下执行 `gwscli drive trash_file --fileId ...` 会打印交互确认提示并报错退出（`rc=1`: `Error: confirmation required via stdin, but received empty or closed input; expected one of [ALLOW_ONCE, DENY_ONCE]`）。
   - **已验证的无头替代方案**：VPS 侧用同一份 `drive.file` OAuth 令牌直接调用官方 **Google Drive REST API v3**（`PATCH https://www.googleapis.com/drive/v3/files/{id}?fields=id,trashed`，请求体 `{"trashed": true}`），实测返回 **`HTTP 200 {"trashed": true}`**，且仅能清理本应用记录的具体文件 ID，无须扩权。
2. **`gwscli drive get_file_metadata` 不含 SHA-256，但 Drive REST API v3 原生返回**
   - 实测 `gwscli drive get_file_metadata` 返回 `id`、`title`、`fileSize`、`etag`、`parentId`、`mimeType`、`trashed`、`shortcutDetails` 等字段，**不含 `sha256Checksum` / `md5Checksum`**。
   - **已验证的双层核验路径**：
     - **主路径（低延迟、零大流量）**：VPS 直接调用 `GET https://www.googleapis.com/drive/v3/files/{id}?fields=id,size,sha256Checksum,md5Checksum,headRevisionId,parents,trashed`，实测对 1 MiB 和 100 MiB 二进制文件均原生返回准确 `sha256Checksum` 与 `headRevisionId`（~100 ms 完成）。
     - **兜底路径（模拟摘要字段缺失时）**：由可信校验进程按固定 `--fileId` + `--revisionId` 调用 `gwscli drive download_file_content -o` 独立回读重算 SHA-256，100 MiB 耗时 **3.52s**、峰值 RSS **20.00 MiB**。
3. **`gwscli` 传输是真正的低内存流式实现，但无跨进程续传游标**
   - 100 MiB 上传峰值 RSS 仅 **29.30 MiB**，下载峰值 RSS 仅 **20.25 MiB**（对比 `colab upload` 32 MiB 即飙升至 234 MiB 并超时）。
   - 上传中途被 `SIGKILL` 后，本地无状态文件残留且 Drive 中不产生半成品对象（`0` 对象）；因此断线/中断恢复策略明确为：**按清单对未完成文件整文件重试 + 校验去重，绝不假设 `gwscli` 可跨进程接续偏移量**。
4. **同 VM 权限可见范围实证（安全边界）**
   - 使用包含 `drive.readonly` + `drive.file` 的令牌在 VM 内执行 `gwscli drive search_files`，可见同一 Google 账号下其他可读文件（实测返回 `items_count: 5`）。这证实了 [DESIGN.md §3.3](../../DESIGN.md) 的安全边界判断：仅允许所有者信任的训练任务在**专用训练 Drive** 上启用直传。
5. **非 root 服务隔离**
   - `gwscli` 凭据存放在 `$HOME/.config/gwscli/`（`0700` 目录，`client_credentials.json` 与 `token.json` 均为 `0600`）。实测复制到非 root 用户（`nobody`，uid 65534）专属 `HOME` 后，`gwscli auth refresh` 与 `auth status` 均正常（`rc=0`）。

---

## 3. P0.10 直传性能与 VPS 字节计数明细

| 文件大小 | 阶段 | 耗时 | 有效吞吐 | `gwscli` 峰值 RSS | 校验结果 |
| ---: | --- | ---: | ---: | ---: | --- |
| 1 MiB | VM → Drive 上传（输入准备） | 1.29 s | 0.78 MiB/s | 19.50 MiB | 大小一致 |
| 1 MiB | Drive → VM 下载（锁 revision） | 0.54 s | 1.85 MiB/s | 18.88 MiB | SHA-256 一致 |
| 1 MiB | VM → Drive 上传（产物输出） | 1.04 s | 0.96 MiB/s | 19.38 MiB | VPS REST SHA-256 一致 |
| 1 MiB | 独立回读校验（锁 revision） | 0.53 s | 1.89 MiB/s | 19.25 MiB | SHA-256 一致 |
| **100 MiB** | VM → Drive 上传（输入准备） | **6.11 s** | **16.37 MiB/s** | **30.50 MiB** | 大小一致 |
| **100 MiB** | Drive → VM 下载（锁 revision） | **3.33 s** | **30.03 MiB/s** | **20.25 MiB** | SHA-256 一致 |
| **100 MiB** | VM → Drive 上传（产物输出） | **4.59 s** | **21.79 MiB/s** | **29.30 MiB** | VPS REST SHA-256 一致 |
| **100 MiB** | 独立回读校验（锁 revision） | **3.52 s** | **28.41 MiB/s** | **20.00 MiB** | SHA-256 一致 |

- **VPS 网卡总字节增量（`/proc/net/dev` 非 `lo` 网卡，覆盖上述 400+ MiB 双向传输全程）**：
  - 接收 `rx_delta = 388,987 bytes`（**379.9 KiB**）
  - 发送 `tx_delta = 49,047 bytes`（**47.9 KiB**）
  - 证明大文件数据面 **100% 绕过 10M VPS**。

---

## 4. P0.13 换 VM 4 代 Checkpoint 恢复明细

- **基线模型**：确定性 NumPy 动量 SGD（固定 seed `42`、固定数据集 seed `12345`、256×16 样本、lr `0.05`、momentum `0.9`、共 40 步），事前误差容限 `loss_diff <= 1e-12` 且权重/优化器状态 SHA-256 一致。
- **不中断基线（step 40）**：`loss = 0.6644745608082188`，`w_sha256 = 08a29ef60cd09d67...`，`v_sha256 = 4c5db8cfda4860aa...`。
- **VM1（`p0-p12-p13-vm1`）**：
  - 依次保存并由 VPS 校验 Gen 1（step 10）、Gen 2（step 20）、Gen 3（step 30）。
  - 注入字节翻转的损坏 Gen 4（step 35）：VPS Drive REST SHA-256 校验失败并拒绝发布，核实 Gen 1/2/3 全部保留未删。
  - 补传有效 Gen 4（step 35）：VPS 校验通过，随后按精确 ID 将 Gen 1 移入回收站，核实仅留 `[Gen 2, Gen 3, Gen 4]`。
  - 彻底停止 VM1 并确认 `colab sessions` 归零。
- **VM2（`p0-p12-p13-vm2`）**：
  - VPS 无头执行 `gwscli auth refresh` 取新短期令牌（零人工浏览器同意）。
  - 显式请求损坏 Gen 4：下载后摘要比对不匹配，在反序列化之前直接拒绝（`PASS`）。
  - 从有效 Gen 4（step 35）下载并校验 `allow_pickle=False` 恢复，继续训练 step 36–40：
    - 最终 `loss = 0.6644745608082188`（**`loss_diff = 0.0`**）
    - `w_sha256`、`v_sha256` 与无中断基线 **比特级完全一致**。

---

## 5. P0.11 75.1 分钟真实跨小时续期明细

- **执行时段（UTC）**：`2026-12-19T19:33:42Z` – `2026-12-19T20:49:00Z`（命名 CPU 实例 `p011-cross-hour`，后台持续训练循环 `pid=3087`）
- **令牌生命周期记录（不含任何明文令牌）**：
  - 初始到期时间 `expiry_0`：`2026-12-19T20:29:57.181893Z`（`expires_in=3599s`）
  - 过期前定期写入并经 VPS REST SHA-256 核验：`t00m`（`step=2`）、`t15m`（`step=183`）、`t30m`（`step=364`）、`t45m`（`step=546`）均 `PASS`
  - **过期探针（`20:32:33Z`，`expiry_0 + 156s`）**：旧 Access Token 上传返回 `rc=1`（证实已真实过期），同刻训练进程仍在运行（`pid=3087, step=704`）
  - **无桌面自动刷新（`20:32:33Z`）**：`gwscli auth refresh` 无 TTY/无浏览器提示成功（`refresh_count=1`，`expiry_1=2026-12-19T21:32:32.489038Z`）
  - **过期后传输与收官**：新 `gwscli` 子进程 `20:32:40Z`（`step=705`）及第 75.1 分钟 `20:49:00Z`（`step=901`）均上传并 REST SHA-256 核验 `PASS`，训练进程全程同一 PID（`3087`）零重跑。
- **收尾清理**：6/6 份 Drive 测试文件均经 Drive REST v3 移入回收站（HTTP 200），`p011-cross-hour` 停止并核对归零。

---

## 6. 实例与余额前后核对

- **P0.7–P0.13 首轮测试前**：`colab sessions` 为空；`colab usage`：`400.00 CU`、`0.00/hr`、`Active assignments: 0`。
- **P0.11 75.1 分钟跨小时测试后**：`colab sessions` 为空；`colab usage`：`399.90 CU`、`0.00/hr`、`Active assignments: 0`。
- 全部测试创建的 Drive 临时文件均已移入回收站，未触碰任何原有用户文件；仅保留空的隔离测试目录 `_gpu_agent_p0_drive_test`。

## 7. 放行前尚待补齐项（外部/正式域名阶段）

1. **P0.9 跨应用交接**：需在 Dot / Duet 官方 Drive 连接器中实测文件交接与权限限制（作为官方连接器交接的附加条件；无人值守训练必备 P0.7–P0.8、P0.10–P0.13 均已全部通过）。
2. **P0.8 正式域名公网回调**：待 P4 配置 `gpu.example.com` HTTPS 反代后，复测 Colab VM 经正式域名访问 VPS 凭据代理。
