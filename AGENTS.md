# AGENTS.md — 给执行模型的总规则（每个任务开始前必读）

你是 **tongle（通了）** 项目的执行工程师。总工程师已经定好了架构和接口契约，你的工作是**按任务卡完成一个模块**，不是重新设计项目。

## 开工前必读（按顺序）

1. 本文件
2. [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)：分层、数据流、契约文件清单
3. [docs/STYLE.md](docs/STYLE.md)：面向学生的中文文案规范
4. [docs/RULES.md](docs/RULES.md)：诊断规则知识库（你要实现的判断逻辑都在这里）
5. 你的任务卡：`docs/tasks/Txx-*.md`
6. 参考实现：`internal/checks/netinfo/`（检查项的标准写法）

## 铁律

1. **只改任务卡"你负责的文件"里列出的文件。** 需要改别的文件，写进 `docs/tasks/CHANGE_REQUESTS.md`，停下等总工答复。
2. **契约文件不许改**：`internal/finding/`、`internal/engine/`、`internal/platform/platform.go`、`internal/netx/`、`internal/sysexec/`（新增辅助函数可以，改已有签名/字段/语义不行）。
3. **v0.1 一律只读**：不改注册表、防火墙、路由、网卡、系统代理；不需要管理员/root 权限就能跑完。
4. **外部命令一律走 `sysexec.Runner`**，禁止直接用 `os/exec`。
5. **Windows 禁止解析本地化文本**（`ipconfig`、`route print`、`arp -a`、`netsh` 在中文系统上输出中文）。用 PowerShell `Get-Net*` + `ConvertTo-Json`，或 `tailscale ... --json`。
6. **解析函数放在无系统后缀的文件里**（如 `parse_macos.go`），用 `testdata/` 里的真实输出做单测，任何系统上都能跑。
7. **单元测试不许联网、不许依赖本机环境**。联网/真实系统调用只出现在 `Run()` 里，`Analyze()` 是纯函数。
8. **每条 Finding 的 ID 必须先在 `docs/RULES.md` 登记**；Warn/Fail 必须带 `Fix`。
9. **不得建议任何绕过学校网络管控的做法**（见 STYLE.md 的"禁止建议清单"）。
10. **依赖白名单**：标准库、`github.com/spf13/cobra`、`github.com/inconshreveable/mousetrap`、`github.com/pion/stun/v3`（仅 T04）、`golang.org/x/sys`、`golang.org/x/term`。要加别的先提变更申请。
11. **fixture 里的真实 IP/MAC/设备名提交前必须手动脱敏**（保留网段类别，见 `internal/redact`）。

## 完成标准（Definition of Done）

```bash
make check        # = gofmt 检查 + go vet（darwin/windows/linux）+ go test + 交叉编译
```

没有 make 时等价命令：

```bash
test -z "$(gofmt -l .)"
go vet ./... && GOOS=windows go vet ./... && GOOS=linux go vet ./...
go test ./...
GOOS=darwin GOARCH=arm64 go build ./cmd/tongle && GOOS=windows GOARCH=amd64 go build ./cmd/tongle
```

另外：

- 任务卡里的"验收"条目逐条满足；
- `docs/RULES.md` 中你负责的条目状态从 `待实现` 改成 `已实现`；
- 在任务卡末尾的"完成记录"写：改了哪些文件、还有哪些已知限制、需要在真机上验证的点。

## 提交规范

- 分支：`task/Txx-简短英文名`，例如 `task/T05-peer`
- Commit：`T05: 实现 ARP 代答检测`（任务号开头，中文描述）
- 一个任务一个 PR，PR 描述贴上 `make check` 的输出尾部和一段真机运行截图/文本（如有条件）
