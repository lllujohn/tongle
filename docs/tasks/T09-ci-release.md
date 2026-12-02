# T09 — CI 矩阵检查与跨平台自动打包（`.github/workflows`）

## 目标

配置 GitHub Actions，实现：
1. **每次 Push / PR 自动门禁（`ci.yml`）**：在 Ubuntu、macOS、Windows 三种真实 Runner 上跑 `gofmt` 检查、`go vet`、`go test -race ./...` 和交叉编译验证；
2. **打 Tag 自动发版（`release.yml`）**：推送 `v*` 标签（如 `v0.1.0`）时，自动用纯静态无 CGO 编译出 **4 个开箱即用的发布包**（macOS Apple Silicon `arm64`、macOS Intel `amd64`、Windows `amd64`、Windows `arm64`），注入版本号/Commit/构建时间，生成 `checksums.txt`（SHA256），自动创建 GitHub Release，并在 Release 说明里写清 macOS Gatekeeper 首次运行提示和 Windows SmartScreen 说明。

## 你负责的文件（只允许改/建这些）

- 新建：`.github/workflows/ci.yml`
- 新建：`.github/workflows/release.yml`
- 新建：`.github/ISSUE_TEMPLATE/campus_report.yml`（方便同学贴 `tongle diagnose --redact` 求助或提交学校数据）

## 实现规范

### 1. `.github/workflows/ci.yml`
- 触发条件：`push`（`main` 分支）和 `pull_request`；
- 矩阵：`os: [ubuntu-latest, macos-latest, windows-latest]`，Go 版本从 `go.mod` 读取（`go-version-file: go.mod`）；
- 步骤：
  1. `actions/checkout@v4`
  2. `actions/setup-go@v5`（开启缓存）
  3. 格式检查（在 Linux Runner 上检查 `gofmt -l .` 输出必须为空）
  4. `go vet ./...`
  5. `go test -v ./...`（Linux/macOS 上开启 `-race`）
  6. 构建 `./cmd/tongle`

### 2. `.github/workflows/release.yml`
- 触发条件：`push: tags: ['v*']`，权限 `permissions: contents: write`；
- 编译参数：
  - `CGO_ENABLED=0`
  - `-trimpath`（去掉编译机器本地路径，保护隐私且可复现）
  - `-ldflags "-s -w -X github.com/lllujohn/tongle/internal/version.Version=${VERSION} -X github.com/lllujohn/tongle/internal/version.Commit=${COMMIT} -X github.com/lllujohn/tongle/internal/version.Date=${DATE}"`
- 产物命名清晰直白（让学生一眼知道下哪个）：
  - `tongle_<version>_macos_arm64.tar.gz`（M1/M2/M3/M4 芯片 Mac）
  - `tongle_<version>_macos_amd64.tar.gz`（Intel 芯片老款 Mac）
  - `tongle_<version>_windows_amd64.zip`（绝大多数 Windows 笔记本/台式机，内含 `tongle.exe` + `README.md` + `LICENSE`）
  - `tongle_<version>_windows_arm64.zip`（骁龙 ARM 版 Windows）
  - `checksums.txt`（SHA256）
- 使用 `softprops/action-gh-release@v2`（或 `gh release create`）上传附件并附带中文下载指引（包括 macOS 未签名二进制如果提示无法打开可执行 `xattr -d com.apple.quarantine ./tongle`）。

### 3. `.github/ISSUE_TEMPLATE/campus_report.yml`
表单字段：
- 学校 / 网络类型（校园 Wi-Fi / 宿舍有线网 / 手机热点，可选匿名的区域如“华东某高校”）
- 遇到的现象（远程桌面连不上 / Tailscale 一直走中继 / 开代理后断连 / 其他）
- `tongle diagnose --redact -v` 输出粘贴框（提醒检查是否已加 `--redact`）

## 验收清单

- [x] YAML 语法合法、缩进规范、Action 版本固定到主流大版本（`@v4`/`@v5`）
- [x] `-ldflags` 变量路径与 `internal/version/version.go`（`github.com/lllujohn/tongle/internal/version.*`）完全一致
- [x] `make check` 保持全绿

## 完成记录（由执行模型填写）

- 修改/新增文件：`.github/workflows/ci.yml`、`.github/workflows/release.yml`、`.github/ISSUE_TEMPLATE/campus_report.yml`
- 已知限制：GitHub Actions 工作流需推送到 GitHub 远程仓库并在 Actions / Tag 发布后在云端实际跑通。
- 待真机验证点：推送 `main` 触发 `ci.yml`，打 `v0.1.0` tag 触发 `release.yml` 并验证四个发布包的 SHA256 与可运行性。
