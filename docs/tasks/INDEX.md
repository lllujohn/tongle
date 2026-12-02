# 任务总表与派单指南（INDEX）

本目录是总工程师拆好的 **10 张独立任务卡（T01–T10）**。每张卡都限定了**允许修改的文件范围**，不同任务互不踩文件，可以同时派给多个模型并行开发。

## 一键派单提示词模板（直接复制给其他模型）

```text
请先按顺序阅读仓库根目录的 AGENTS.md、docs/ARCHITECTURE.md、docs/STYLE.md、docs/RULES.md，以及参考实现 internal/checks/netinfo/netinfo.go。
然后严格按照 docs/tasks/T05-check-peer.md 完成任务 T05。
注意：
1. 只允许新建或修改任务卡“你负责的文件”里列出的文件，禁止改动契约文件；
2. 所有判断逻辑写在纯函数 Analyze 里并用单元测试覆盖，测试不得联网或依赖本机环境；
3. 完成后运行 make check，确保跨平台编译和全部测试通过，并填写任务卡末尾的“完成记录”。
```

## 任务总览与模型选型建议

| 编号 | 任务名称 | 负责目录 / 文件 | 难度 | 建议分配的模型档位 | 可否并行 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T01** | macOS 平台采集与解析 | `internal/platform/{platform_darwin,parse_macos*}.go` | ★★☆ | 中等编码模型（Sonnet / GPT / Qwen-Coder） | 第 1 批并行 |
| **T02** | Windows 平台采集与解析 | `internal/platform/{platform_windows,parse_win*}.go` | ★★★ | 较强编码模型（注意 PowerShell JSON 细节） | 第 1 批并行 |
| **T03** | 网络基础补全（IPv6 连通性 + 多网卡） | `internal/checks/netinfo/*` | ★☆☆ | 轻量/快速模型即可 | 第 1 批并行 |
| **T04** | STUN NAT 与 UDP 检测 | `internal/checks/nat/*`、`go.mod` | ★★★ | 较强编码模型（涉及 UDP socket 与 STUN 协议） | 第 1 批并行（唯一改 `go.mod`） |
| **T05** | 设备隔离检测（ARP 代答 + TCP 探测） | `internal/checks/peer/*` | ★★☆ | 中等编码模型 | 第 1 批并行 |
| **T06** | 代理 TUN 与组网冲突检测 | `internal/checks/proxy/*` | ★★★ | 较强编码模型（路由劫持与配置生成） | 第 1 批并行 |
| **T07** | Tailscale 直连/中继与 Ping 检测 | `internal/checks/tailscale/*`、`internal/tsapi/ping*.go` | ★★☆ | 中等编码模型 | 第 1 批并行 |
| **T08** | 隐私脱敏增强（主机名/路径/tailnet） | `internal/redact/*` | ★☆☆ | 轻量/快速模型即可 | 第 1 批并行 |
| **T09** | GitHub Actions CI 与跨平台发布 | `.github/workflows/*` | ★☆☆ | 轻量/快速模型即可 | 第 1 批并行 |
| **T10** | CLI 打磨（`--output` 文件导出与端到端测试） | `internal/cli/*` | ★★☆ | 中等编码模型 | 第 2 批（建议 T01–T08 合入后） |

> **为什么 T01–T09 可以同一批并行？**
> 因为检查项（T03–T07）只依赖总工已经写死的 `platform.Platform` 接口契约，单测全部用 `platform.Fake`，**不需要等 T01/T02 写完就能开发并通过单测**。等 T01/T02 和 T03–T07 都合入主分支后，真机一跑就自动接通。

## 真机验证前的一步：采集你自己的命令样本（强烈推荐）

在派 T01、T02、T06、T07 之前，你可以在两台主力机上各跑一次采集脚本，把最真实的校园网输出放进仓库（记得先检查脱敏）：

- **约翰的 MacBook Pro（M1 Pro）**：运行 `bash scripts/collect-macos.sh`
- **戴尔灵越 16 5620（Windows 11）**：在 PowerShell 运行 `powershell -ExecutionPolicy Bypass -File .\scripts\collect-windows.ps1`

采集结果脱敏后拷进 `internal/platform/testdata/darwin/` 和 `internal/platform/testdata/windows/`，执行模型就能直接拿你踩过坑的真实数据（比如 `40:73:4d:1b:0:2`、`64/2 -> utun6`）写单测。

## 多模型并行工作流建议

如果同时开多个 Agent / 模型跑不同任务，建议用 `git worktree` 隔离目录，互不干扰：

```bash
git worktree add ../tongle-T01 -b task/T01-macos
git worktree add ../tongle-T05 -b task/T05-peer
```

每个模型在自己的目录跑通 `make check` 后，由你（或总工程师）逐个 Review 并 `git merge` 回 `main`。
