# T10 — CLI 体验打磨与端到端测试（`internal/cli`）

## 目标

作为 v0.1 合入收尾任务，打磨命令行交互细节并补齐 `internal/cli` 的单元测试：
1. 新增 `--output <文件路径>` / `-o` 参数：一键把体检报告（默认自动建议或配合 `--redact`）保存到本地文本/JSON 文件（尤其方便双击运行 `tongle.exe` 的 Windows 同学直接把报告存到桌面）；
2. 支持无色彩/老终端自动识别（尊重 `NO_COLOR` 环境变量与管道重定向）；
3. 为 CLI 各子命令、参数校验和退出码（`0`/`1`/`2`）编写完整的非联网单元测试。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/cli/root.go`
- 修改：`internal/cli/commands.go`
- 新建：`internal/cli/cli_test.go`

## 功能要求

1. **`-o, --output <path>` 全局参数**：
   - 指定后，除了向终端输出报告外，同时把同一份内容（若开了 `--redact` 则是脱敏后的内容）写入 `<path>`（权限 `0600`）；
   - 写入成功后在 `stderr` 打印一行中文提示：`已保存报告到：<path>`（注意打到 `stderr`，这样 `tongle diagnose --json -o a.json` 的 `stdout` 依然是纯 JSON，不污染管道！）。
2. **`peer` 参数友好提示**：
   - 如果用户输入了带端口的地址（如 `tongle peer 10.20.3.88:3389`）或带 `http://`，别只报冷冰冰的解析失败——识别出来并给出友好中文提示，例如：`请只输入 IP 地址，端口请用 --ports 指定，例如：tongle peer 10.20.3.88 --ports 3389`。
   - 如果用户输入了域名（如 `tongle peer my-pc`），提示：`peer 命令需要输入对方的局域网 IP 地址（如 10.x.x.x 或 192.168.x.x）`。
3. **可测试注入**：
   - 将 `Execute()` 内部构造 root command 与依赖（`engine.Env`）的逻辑拆出内部函数 `newRootCmd(envFactory ...)`，使 `cli_test.go` 可以注入 `platform.Fake` + 假检查项，在不访问真实网络和真实命令的情况下测试全部命令行分支！
4. **退出码验证**：
   - 全 OK / Warn / Info / Skip → `ExitOK` (`0`)
   - 含任一 Fail → `ExitProblem` (`1`)
   - 非法参数（如 `tongle peer abc`、`tongle unknown`）→ `ExitError` (`2`)

## 验收清单

- [x] `make check` 全绿
- [x] `cli_test.go` 覆盖：`version`、`--json`、`--redact`、`-o` 写文件、`peer` 非法参数提示、退出码 `0/1/2`
- [x] `tongle diagnose --json` 的 `stdout` 能被 `json.Unmarshal` 直接解析，无额外杂音文本

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/cli/root.go`、`internal/cli/commands.go`、`internal/cli/cli_test.go`
- 已知限制：`NO_COLOR` 自动降级切换为文字图标 (`--ascii`)，若需恢复 emoji 可在终端取消 `NO_COLOR` 并显式传 `--ascii=false`。
- 待真机验证点：在 Windows 资源管理器直接双击 `tongle.exe` 时验证无闪退及 `-o` 写文件交互。
