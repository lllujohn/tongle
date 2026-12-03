# tongle v0.1 精简审阅手册（Opus Round 3 上线前终审版）

> **给审阅模型（Opus）的 Round 3 硬约束**：
> 1. **先只读本文件**，严禁全盘遍历仓库，不要读 `*_test.go`、`testdata/` 或已锁定契约文件，**也不要重审 Round 1 & Round 2 已放行且本轮未改动的文件**（`redact.go`、`cli/*`、`netinfo/*`、`nat/stun.go`、`parse_macos.go`、`platform_darwin.go`、`tsapi/ping.go`、`proxy.go:Analyze`、`peer.go:Analyze`、`.github/workflows/ci.yml`）。
> 2. 只针对「第三节 Round 3 终审热点（仅 3 处，全部来自 `2088c1c`）」按给出的 `文件:行号` 局部抽查（或只看 `git show 2088c1c` 中的非测试代码）。
> 3. 输出要求：① **先给出明确结论：能否正式打 `v0.1.0` tag 上线（Pass / 需再修）**；② 若有剩余问题，严格按 **P0 / P1 / P2** 排序，每条只写 **位置 → 问题本质 → 最小改法**，不做泛泛总结。

---

## 一、全局基线与历次闭环状态

- **仓库与模块**：`https://github.com/lllujohn/tongle`（Private，Go 模块 `github.com/lllujohn/tongle`，`go 1.22` + `cobra`/`mousetrap`，零新增第三方依赖）。
- **提交线**：
  - `91a90d8`：一轮审阅 #1–#7 及 #9 修复（#8 PowerShell `ConstrainedLanguage` / GBK 输出留作已知限制）。
  - `b3b9d7b`：二轮审阅 **1 P1 + 5 P2 全部修复**（`proxy` 全直连降级、`redact` `/≤8` 与 `WithTrustedHostnames` / JSON 键防误伤、Win 网卡仅缓存丰富成功、Proxy ARP 端口可达降级、Go 1.22 三平台 `vet`）；GitHub Actions CI Run `47024454322` **4/4 全绿**。
  - **`2088c1c`（当前代码 HEAD）**：根据 Windows 11 真机实测收到的微瑕与耗时反馈，完成 **3 项优化**。
- **锁定契约零改动**：`internal/finding/`、`internal/engine/`、`internal/platform/platform.go`、`internal/netx/`、`internal/sysexec/`、`internal/tsapi/tsapi.go`。
- **自动化校验**：`2088c1c` 本地已通过 `make check`（三平台 `go vet` + 12 包单测 + 四平台静态编译）、`go test -race -count=1 ./...` 零竞态、`GOOS=windows GOARCH=amd64 go test -c ./internal/platform` 编译通过，且已重编干净 `dist/` 产物。

---

## 二、Windows 11 中文版真机全量验收摘要（基于 `b3b9d7b`）

- 普通非管理员 PowerShell 5.1 下 **6/6 项实测通过**：网卡/路由/邻居表解析正常、JSON 可被 `ConvertFrom-Json` 完整解析且 stdout 无污染、**45 项敏感信息（含登录态多设备与校园网 `/16`）零泄露**。
- **TUN 关**实测通公网 STUN（B 站 `33ms` + CF `147ms` → `nat.easy`）与 `proxy.no_tun`；**TUN 开**准确识别 `Mihomo`、`nat.via_proxy` 跳过且全直连无误报；**`peer` 实测**复现校园网 `peer.proxy_arp`（`fail`）；`ts --ping` 测得 `macOS` 对端 `53ms` 直连且设备名全脱敏。
- **实机暴露出的 3 个小优化点已在本轮 `2088c1c` 全数处理**（详见下节）。

---

## 三、Round 3 终审热点（仅 3 处，全部聚焦 `2088c1c` 非测试改动）

1. **Windows 路由表缓存、默认路由复用与 `RouteTo` 并发缓存（`platform_windows.go:19-35, 68-149`、`parse_win.go:173-200`）**：
   - 核查 `RouteTable` 按地址族分锁（`rt4`/`rt6`）+ 命中返回顶层拷贝、以及 `RouteTo` 短锁查表 → **不持锁执行 `Find-NetRoute`** → 仅成功时加锁回填（允许并发不同目标），是否存在死锁、竞态或错误被缓存的风险（特别核对 `!res.OK() && len(res.Stdout) == 0` 返回错误、`ctx.Err() == nil && res.OK()` 才写入缓存）。
   - 核查 `DefaultRoute` 改调 `w.RouteTable` + `selectWinDefaultRouteFrom` 是否与原 `Get-NetRoute -DestinationPrefix` 结果完全等价，以及故意不缓存 `Neighbor` 以保留 `peer` 重试语义是否稳妥。

2. **`proxy.Run` 有界并发与 `peer.Run` 并发采集（`proxy.go:134-215`、`peer.go:75-158`）**：
   - 核查 `proxy.Run` 使用 `sem := make(chan struct{}, 3)` + `sync.WaitGroup` 并发执行 (A)(B)(C)(D)：goroutine 仅写预分配切片的固定下标 `i` 或独立局部变量、`wg.Wait()` 后再赋回 `Facts`，输出顺序是否 100% 确定、`ctx` 取消时会不会发生信号量阻塞或 goroutine 泄漏。
   - 核查 `peer.Run` 并发采集 `Interfaces` + `DefaultRoute` 以及并发采集目标/网关 `Neighbor` 时，对 `f` 各字段写入是否完全互斥且无依赖顺序问题。

3. **STUN 依据键名去重前缀与 `tailscale.self` 四态文案（`nat.go:253-267`、`tailscale.go:147-186`）**：
   - 核查 `attachSampleEvidence` 对 `host` 忽略大小写检查 `stun.` 前缀，空 `Host` 回退 `IP`，避免 `stun.stun.chat.bilibili.com`。
   - 核查 `tailscale.self` 按 `Self.Online` × `len(Health)` 区分 4 种状态文案（覆盖刚登出时 `!Online && len(Health)>0` 场景）与 `ver == ""` 分支有无自相矛盾。

---

## 四、本次改动文件精确行号索引（`2088c1c`）

- `internal/platform/platform_windows.go`（173 行）：`routeTableCache` L19、`windows` L25、`Interfaces` L41、`DefaultRoute` L68、`RouteTo` L76、`RouteTable` L115、`Neighbor` L151。
- `internal/platform/parse_win.go`（306 行）：`selectWinDefaultRoute` L173、`selectWinDefaultRouteFrom` L181。
- `internal/checks/proxy/proxy.go`（624 行）：`Run` L94（有界并发段 L134-215）。
- `internal/checks/peer/peer.go`（465 行）：`Run` L75（并发采集段 L78-94, L120-143）。
- `internal/checks/nat/nat.go`（310 行）：`attachSampleEvidence` L253-267。
- `internal/checks/tailscale/tailscale.go`（424 行）：`Analyze` L119（`tailscale.self` 四态文案 L147-186）。
- *其余模块 Round 1 & Round 2 已放行且本轮未改动，无需重读*。
