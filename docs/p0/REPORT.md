# P0 可行性验证报告

- **执行时间（UTC）**：`2026-12-19T18:26:00Z` – `2026-12-19T18:37:00Z`
- **目标环境**：个人 VPS（Ubuntu 24.04.5 LTS，Linux 6.8.0-155-generic x86_64，2 vCPU，1967 MiB RAM / ~1270 MiB 可用，1451 MiB Swap，40 GiB 根盘 / ~28 GiB 可用）
- **脱敏夹具**：[cli_help.txt](fixtures/cli_help.txt) · [cli_outputs.json](fixtures/cli_outputs.json)
- **专项评估**：[Google Drive 直传（`gwscli`）实测报告](DRIVE_DIRECT_REPORT.md) · [历史挂载实验](DRIVE_FEASIBILITY.md)

## 1. 阶段状态总览

| 子项 | 状态 | 结论摘要 |
| --- | --- | --- |
| **P0.1** CLI 版本、帮助与输出样本 | **通过** | 锁定 `google-colab-cli==0.8.1` + Python `3.12.3`；已采集全部子命令帮助、正常/错误/空列表/多会话输出及 `sessions.json` 脱敏结构。发现 `--config` 必须传**文件路径**而非目录。 |
| **P0.2** 无桌面认证、余额与续期 | **部分通过** | 当前以 `root` 的默认 `oauth2` + `keyrings.alt.file.PlaintextKeyring` 登录；完全无桌面环境（`env -i HOME=/root </dev/null`，无 DBUS/TTY）下 `sessions`、`usage` 与 OAuth `refresh_token` 自动刷新均成功；实测余额 **400.00 CU**。待补项：独立非 root Worker 容器内重启与持久化验证（以及若切换 ADC 的验证）。 |
| **P0.3** CPU 最小作业与生命周期 | **通过** | 5 秒建实例，`main.py` -> `result.txt`（`b'42\n'`，SHA-256 校验通过），`sys.exit(7)` 退出码精确透传，异常返回 `1`，`--timeout 0` 通过 35 秒静默，`uv` 依赖安装与跨 `exec` 变量复用正常，停止后归零。 |
| **P0.4** 二进制往返与内存峰值 | **通过（需下调上限）** | 1 / 8 / 16 MiB 往返 SHA-256 一致；**32 MiB 上传超时失败**且单次 CLI 峰值 RSS 达 **233.92 MiB**（线性规律 ≈ `74 MiB + 5 × 文件大小`）。建议首版单文件上限由 32 MiB 下调至 **12–16 MiB**。宿主服务全程无影响。 |
| **P0.5** 真实 T4/L4 短时分配与释放 | **通过** | 5 秒申请到真实 `Tesla T4`（15360 MiB，驱动 `580.82.07`，PyTorch `2.14.1+cu130` CUDA 可用），实测速率 **`1.32 CU/hr`**，全程 30 秒内完成并立刻停止释放，复查活跃会话归零、余额仍 `400.00 CU`。 |
| **P0.6** ChatGPT / Claude 官方连接器核对 | **待人工核对** | 需所有者在 ChatGPT / Claude 官方产品界面确认自定义 MCP、写工具、独立下载与私聊展示审批链接能力（可在 P4/P5 前核验）。 |

## 2. 兼容矩阵与关键发现（P0.1 / P0.2）

### 2.1 实测依赖版本

| 组件 | 实测版本 | 安装位置 / 说明 |
| --- | --- | --- |
| Python | `3.12.3` | `/root/.local/share/uv/tools/google-colab-cli/bin/python` |
| `google-colab-cli` | `0.8.1` | `/root/.local/bin/colab`（`uv tool` 安装） |
| `keyring` / `keyrings.alt` | `25.7.0` / `5.0.2` | 后端 `keyrings.alt.file.PlaintextKeyring`，凭据存于 `~/.local/share/python_keyring/keyring_pass.cfg`（`0600`） |
| `google-auth` / `google-auth-oauthlib` | `2.63.7` / `1.6.0` | `colab_cli/auth.py` 在 `creds.expired and creds.refresh_token` 时自动刷新并回写 keyring |
| `typer` / `click` / `pydantic` / `requests` / `rich` | `0.29.5` / `8.5.1` / `2.14.4` / `2.34.2` / `15.0.0` | `colab` 工具独立虚拟环境内 |

### 2.2 对架构与适配器（P2）的直接约束

1. **`--config` 语义修正**：`colab --config <path>` 接受的是**会话状态 JSON 文件路径**（如 `/var/lib/gpu-agent-worker/sessions/sess_01.json`），传入目录会抛 `IsADirectoryError`。CLI 会在同目录自动生成 `<path>.lock`。
2. **`sessions.json` 含敏感凭据**：状态文件包含 `token`（远端 proxy token）、`url`（proxy URL）与 `token_expires_at`，同时包含用于恢复核对的 `endpoint`（如 `m-s-xxx`）、`accelerator`、`machine_shape`、`variant`。该文件必须仅限 Worker 访问，禁止进入日志或返回给 Bot。
3. **历史日志目录仍落在 `HOME`**：`colab_cli` 的 `state.history` 和 `colab.log` 仍位于 `~/.config/colab-cli/`，凭据位于 `~/.local/share/python_keyring/keyring_pass.cfg`。因此 Worker 进程必须拥有**独占的 `HOME`**（按设计为 `/var/lib/gpu-agent-worker/`），以完整隔离凭据、历史与日志。
4. **认证路径现状**：目标 VPS 未安装 `gcloud`，但 CLI 默认 `oauth2` + `PlaintextKeyring` 已在无 DBUS、无 TTY、关闭 stdin 的最小环境中通过 `sessions`、`usage` 与 `creds.refresh(Request())` 实测（含 `refresh_token` 与 `colaboratory` 等 6 个 scope）。容器化部署时需验证以专用非 root Worker 用户挂载独立 `HOME` 后的容器重启持久化。
5. **CLI 命令行为细节**：
   - `colab new` 支持 `--gpu T4|L4|G4|H100|A100`、`--tpu V5E1|V6E1`、`--high-mem`，省略硬件参数默认创建 CPU 实例。
   - `colab stop -s` 同时支持按**会话名或端点 ID**停止；严禁调用 `--all`。
   - `colab exec` 在未捕获 Python 异常时退出码为 `1`，`sys.exit(N)` 精确透传退出码 `N`。
   - `colab exec --timeout <float>` 为静默超时（默认 `30.0` 秒），超时仅中断客户端等待，远端内核中正在执行的 cell 仍会继续运行直到结束；`--timeout 0` 允许超过 30 秒静默，Worker 必须用自己的硬截止看门狗兜底。
   - `colab install` 在远端优先通过 `uv` 安装包，速度较快。
   - CPU 实例也会计入 `Active assignments`（单 CPU 速率实测 `0.08/hr`，双 CPU 速率实测 `0.16/hr`）。

## 3. CPU 生命周期验证记录（P0.3）

| 测试项 | 输入 / 操作 | 实测结果 |
| --- | --- | --- |
| 基线核对 | `colab sessions` / `colab usage` | 0 个活跃会话；余额 `400.00 CU`，速率 `0.00/hr` |
| 创建 CPU 实例 | `colab --config <tmp>/sessions.json new -s p0-smoke-cpu` | 5 秒达到 `Session READY.` |
| 最小样例（API.md） | 执行 `main.py` 写 `result.txt` 并下载 | 输出 `done`（rc=0），内容 `b'42\n'`，SHA-256 `084c799cd551dd1d8d5c5f9a5d593b2e931f5e36122ee5c793c1d08a19839cc0` |
| 远端环境识别 | 执行 `hw.py` | `Linux-6.6.159+-x86_64-with-glibc2.39`，`cwd=/content`，`cpu_count=2`，`nvidia-smi` 不存在 |
| 跨调用变量复用 | 两次 `exec` 读写 `p0_shared_var` | 第二次准确读出 `hello-kernel-42` |
| 非零退出 | `raise ValueError` 与 `sys.exit(7)` | 分别返回退出码 `1` 和 `7` |
| 静默超时与 `--timeout 0` | `--timeout 3` 跑 `sleep(8)`；`--timeout 0` 跑 `sleep(35)` | 前者报 `TimeoutError`（rc=1），后者返回 `woke-35s`（rc=0） |
| 依赖安装 | `colab install -s p0-smoke-cpu humanize` | 通过 `uv` 安装成功，后续 `import humanize` 正常 |
| 释放与复查 | `colab stop -s p0-smoke-cpu` + `colab sessions` | `Session terminated.`；活跃会话归零 |

## 4. 二进制往返与资源峰值记录（P0.4）

在隔离 CPU 会话上，使用 `dd if=/dev/urandom` 生成二进制文件，每次传输在独立子进程中测得真实耗时与 Linux `ru_maxrss`：

| 文件大小 | 上传耗时 | 上传峰值 RSS | 下载耗时 | 下载峰值 RSS | SHA-256 校验 | 结论 |
| ---: | ---: | ---: | ---: | ---: | --- | --- |
| 1 MiB | 2.67 s | 79.38 MiB | 3.15 s | 80.17 MiB | 一致 | 通过 |
| 8 MiB | 18.45 s | 113.69 MiB | 10.57 s | 113.69 MiB | 一致 | 通过 |
| 16 MiB | 37.42 s | 153.79 MiB | 20.64 s | 151.52 MiB | 一致 | 通过（接近写入超时边缘） |
| 32 MiB | 31.50 s | 233.92 MiB | 未执行 | 未执行 | — | **失败**：`TimeoutError('The write operation timed out')` |

### 4.1 宿主影响与容量参数调整建议

- **宿主健康前后对照**：
  - 内存：基线可用 `1274 MiB`（Swap 使用 `0 MiB`）-> 测试后可用 `1214 MiB`（Swap 使用 `0 MiB`）。
  - 磁盘：根盘 `28 GiB` 可用（测试临时文件全部清理）。
  - 已有服务：宿主机原有容器服务与 `nginx (active)` 全程正常，无重启或异常。
- **参数调整建议（直接修正原设计中的 `32 MiB` 初始假设）**：
  - `colab upload/download` 实测内存开销约为 **`74 MiB + 5.0 × 文件大小`**，且 VPS 到 Colab 上行有效速率约 `0.43 MiB/s`，32 MiB 会稳定撞上 CLI 写入超时。
  - 建议 v0.1 将**单文件传输默认上限下调至 `12 MiB`（硬上限 `16 MiB`）**，并在 Worker 侧强制**单路串行传输**，将单次传输峰值内存控制在 `~155 MiB` 以内、上传耗时控制在 ~25–37 秒以内。
  - 若后续需要传输 >16 MiB 的模型或数据集，在后续版本中通过远端分片拼接或 Google Drive / 对象存储方案解决。

## 5. 真实 GPU 短时实测记录（P0.5）

在获得所有者确认且核对基线（0 活跃会话、余额 `400.00 CU`）后，执行了单次短时 T4 分配与立即释放（总时长 30 秒）：

| 检查项 | 实测结果 |
| --- | --- |
| 申请命令与耗时 | `colab --config <tmp>/sessions.json new -s p0-smoke-t4 --gpu T4`，**5 秒**进入 `Session READY.` |
| `colab sessions` 输出 | `[p0-smoke-t4] gpu-t4-s-<region>-<id> \| Hardware: T4 \| Shape: Standard \| Variant: GPU` |
| `colab status` 输出 | `[p0-smoke-t4] gpu-t4-s-<region>-<id> \| Hardware: T4 \| Shape: Standard \| Variant: GPU \| Status: IDLE` |
| `colab usage` 活跃读数 | `Current balance: 400.00 compute units`、`Usage rate: 1.32/hr`、`Active assignments: 1` |
| `sessions.json` 关键字段 | `variant: "GPU"`、`accelerator: "T4"`、`machine_shape: "STANDARD"`，端点前缀 `gpu-t4-s-...` |
| VM 内真实硬件校验 | `nvidia-smi` 返回 `Tesla T4, 15360 MiB, 580.82.07`；PyTorch `2.14.1+cu130` `torch.cuda.is_available() == True`，`cuda_device_0: Tesla T4` |
| 停止与释放核对 | `colab stop -s p0-smoke-t4` 返回 `Session terminated.`；复查 `sessions` 为空，`usage` 回到 `0.00/hr`、`Active assignments: 0`、余额 `400.00 CU` |

## 6. 实例前后对照（收尾核实）

- **P0 开始前**：`colab sessions` -> `No active sessions found on server.`；`colab usage` -> `400.00 CU`，`0.00/hr`，`Active assignments: 0`。
- **P0 结束后**：`colab sessions` -> `No active sessions found on server.`；`colab usage` -> `400.00 CU`，`0.00/hr`，`Active assignments: 0`。
- 无任何残留测试会话，所有 `/tmp/p0-*` 临时目录均已清理。
