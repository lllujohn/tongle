# tongle v0.1 精简审阅手册（Opus Round 2 增量复审版）

> **给审阅模型（Opus）的 Round 2 硬约束**：
> 1. **先只读本文件**，不要全盘扫描仓库，不要阅读 `*_test.go`、`testdata/`、已锁定契约文件，**也不要重审一轮已放行且本次未改动的模块**（`parse_macos.go`、`platform_darwin.go`、`parse_win.go`、`nat/stun.go`、`nat/nat.go`、`netinfo/netinfo.go`、`peer/probe.go`、`tsapi/ping.go`、`cli/commands.go`）。
> 2. 只针对「第三节 Round 2 增量复审热点（仅 5 处，全部来自 `91a90d8`）」按给出的 `文件:行号` 做精确局部抽查（或只看 `git show 91a90d8` 中对应的非测试代码块），并复核「第二节闭环表」中的修复是否严谨。
> 3. 输出要求：① **先给出明确结论：当前代码能否打 `v0.1.0` tag（Pass / 需再修）**；② 若有剩余问题，严格按 **P0 / P1 / P2** 排序，每条只写 **位置 → 问题本质 → 最小改法**，不做泛泛总结。

---

## 一、全局基线与当前状态

- **仓库与模块**：`https://github.com/lllujohn/tongle`（Private），Go 模块路径 `github.com/lllujohn/tongle`，本地路径 `/Users/yuehan/Desktop/开源项目/tongle`。
- **语言与依赖**：`go.mod` 为 `go 1.22`，仅依赖 `cobra` + `mousetrap`，未引入任何新第三方依赖（STUN 仍为纯标准库实现）。
- **提交线**：`4dce863` → `f463e96`（v0.1 首版）→ `2c5eec7`（首版审阅手册）→ `b77f3e8`（模块路径迁至 `lllujohn/tongle`）→ `cf0b214`（CI/Release 切 `go-version: stable` 修复 macOS Go 1.22 `-race` dyld 报错）→ **`91a90d8`（一轮 Opus 审阅修复，当前 HEAD）**。
- **锁定契约零逻辑改动**（除 `b77f3e8` 机械替换模块导入路径外无任何签名/逻辑修改）：`internal/finding/`、`internal/engine/`、`internal/platform/platform.go`、`internal/netx/`、`internal/sysexec/`、`internal/tsapi/tsapi.go`。
- **自动化验证**：
  - 本地 `make check` 全绿（`gofmt`、三平台 `go vet`、12 个包单测、`CGO_ENABLED=0` 四平台静态编译）。
  - GitHub Actions CI Run `47019090126` **4/4 全绿**：`ubuntu-latest`、`macos-latest`、`windows-latest`（均使用 `go-version: stable`）+ `Go 1.22 Compatibility`（`ubuntu-latest` + `go-version: '1.22'`）。

---

## 二、一轮审阅问题处置闭环表（#1–#9）

| 编号 | 级别 | 一轮审阅问题 | 当前状态 | 修复落点（Commit `91a90d8`） |
| --- | --- | --- | --- | --- |
| #1 | P0 | `--redact` 未隐藏 Tailscale 自身与 peer 设备名 | **已修复** | `tailscale.go:160-171, 193-201, 279-313`；`cli/root.go:60-87, 175-214` |
| #2 | P1 | Clash TUN 拆分路由命中时 `proxy.endpoint_via_tun` 过严误报 `Warn` | **已修复** | `proxy.go:59-76, 100-152, 334-377, 449-479`；`docs/RULES.md` 标为 `Warn / Info` |
| #3 | P1 | 主机名脱敏缺整词边界、短词/常见词易误伤正文与 JSON 键 | **已修复** | `redact.go:67-110, 125-186` |
| #4 | P1 | Windows 单次诊断重复拉起 PowerShell `Get-NetAdapter` 且默认 10s 偏紧 | **已修复** | `platform_windows.go:19-54`；`cli/root.go:216-222` |
| #5 | P1 | `peer.proxy_arp` 标题易被误读为“已确认目标在线” | **已修复** | `peer.go:251-269` |
| #6 | P2 | `redact` 把 Clash 公网拆分汇总网段（如 `112.0.0.0/5`）脱敏成 `<公网IPv4>/5` | **已修复** | `redact.go:37-65, 263-307` |
| #7 | P2 | Windows 带空格用户名路径（如 `C:\Users\John Liu\...`）脱敏漏杀 | **已修复** | `redact.go:29-35, 197-248` |
| #8 | P2 | PowerShell `ConstrainedLanguage` / 中文系统 GBK 编码输出兼容 | **有意暂缓（已知限制）** | 涉及锁定契约 `sysexec.PowerShellArgs` 或引入 GBK 解码，留待真机实测后再定 |
| #9 | P2 | CI 切至 `stable` 后缺少 Go 1.22 语法兼容守卫 | **已修复** | `.github/workflows/ci.yml:60-77` |

---

## 三、Round 2 增量复审热点（仅 5 处，全部聚焦 `91a90d8` 改动）

1. **设备名收集与整词脱敏链路（`tailscale.go:160-171, 193-201, 279-313`、`cli/root.go:60-87, 175-214`、`redact.go:67-110, 125-186`）**：
   - 核查 `collectReportHostnames` 收集 `peer`/`self_name`/`self_host`/`idle_peer`/`offline_peer` 是否覆盖所有会展示设备名的 finding（包括 Detail 文本与 Evidence）。
   - 核查 `WithHostnames` 的边界正则 `(?i)(^|[^A-Za-z0-9-])<h>($|[^A-Za-z0-9-])` + 最多 2 轮替换：对中文设备名、含连字符/空格设备名、相邻重复名（`my-pc,my-pc`）、以及 JSON 键名边界下是否既不漏脱敏又不破坏 JSON 结构；`< 4` 纯 ASCII 字母过滤 + `commonIgnoreHosts` 词表是否恰当。

2. **公网汇总 CIDR 放行阈值 & 带空格 Windows 路径（`redact.go:29-35, 197-248, 263-307`）**：
   - 核查公网对齐前缀放行条件 `prefix.Addr() == prefix.Masked().Addr() && prefix.Bits() <= 16`：高校往往拥有完整 `/16` 独立公网段（如 `202.195.0.0/16`），`<= 16` 会不会放行过多、是否应收紧到 `<= 12` 或 `<= 8`（同时确认 `10.20.0.0/16` 私网和 `/24` 公网仍被正确脱敏）。
   - 核查 `reWinUserPathSlash` / `reWinFwdPathSlash` 在单/双反斜杠、正斜杠、同行多路径、引号内空格路径及非用户目录（`Public`/`Default User`）下的匹配精度，防止跨字段过匹配。

3. **`proxy.endpoint_via_tun` 分级降级与 `AllOnlineDirect` 语义（`proxy.go:59-76, 100-152, 334-377, 449-479`）**：
   - 核查默认路由走物理网卡但拆分路由命中的情况降为 `Info`、以及 `AllOnlineDirect && !defaultViaProxy` 时静默跳过误报的逻辑。
   - 重点审视 `Default4Err != nil`、`onlineCount == 0`（仅有离线设备或仅空闲已连/未测设备），以及 `pickPublicEndpoints` 跳过已直连 peer 后对混合场景的判定边界。

4. **Windows `Interfaces` 互斥缓存与 20s 默认超时（`platform_windows.go:19-54`、`cli/root.go:216-222`）**：
   - 核查 `w.ifMu` 锁粒度、仅在 `ctx.Err() == nil` 时写入 `ifCached` 并返回顶层切片拷贝（`append([]Interface(nil), ...)`）是否存在并发竞争或首次错误被缓存的风险（PowerShell 失败时若已得 `listInterfaces()` 会把非丰富列表缓存下来，是否可接受）。
   - 核查 `defaultTimeout()` 对 `windows` 返回 `20s` 其余 `10s` 是否只在 `--timeout` 未传时生效。

5. **`peer.proxy_arp` 文案与 `go122-compat` CI（`peer.go:251-269`、`.github/workflows/ci.yml:60-77`）**：
   - 确认修订后的 `peer.proxy_arp` 标题（“设备隔离”）和 Detail 明确提示“网关会替同网段所有地址应答，无法据此确认对方在线”，消除误解。
   - 确认 `go122-compat` Job 使用 `go-version: '1.22'` 执行 `go vet ./...` + `go test -count=1 ./...` 足以守卫 `go.mod` 声明的 1.22 兼容基线。

---

## 四、本次改动文件精确行号索引（`91a90d8`）

- `internal/redact/redact.go`（358 行）：正则 `var (` L17、`preserveExact` L37、`commonIgnoreHosts` L67、`New` L119、`WithHostnames` L125、`isPureASCIILetters` L158、`String` L169、`isIgnoredWinUser` L197、`redactPaths` L206、`mac` L250、`ipv4` L263、`ipv6` L309。
- `internal/checks/tailscale/tailscale.go`（411 行）：`Run` L56、`Analyze` L119（`self_name`/`self_host` L160-171、离线收集 L193-201、`idle_peer`/`offline_peer` L279-313）、`notRunningFinding` L317、`formatPeerName` L345、`findSameCampusLANAddr` L383。
- `internal/checks/proxy/proxy.go`（576 行）：`Facts` L59、`splitRoutePrefixes` L78、`Run` L93（`AllOnlineDirect` L115-129）、`Analyze` L180（`endpoint_via_tun` L334-377）、`pickTSTargets` L406、`pickPublicEndpoints` L449、`pickLANProbeAddr` L481、`detectProxyTUNs` L509。
- `internal/checks/peer/peer.go`（440 行）：`Run` L74、`Analyze` L139（`peer.proxy_arp` L251-269）、`analyzePorts` L282、`isProxyTunnelRoute` L370、`findSameSubnetPrefix` L382。
- `internal/cli/root.go`（238 行）：`runtimeDeps` L48、`defaultDeps` L59、`execute` L102、`newRootCmd` L117、`run` L159、`collectReportHostnames` L199、`defaultTimeout` L216、`defaultASCII` L224、`pauseIfDoubleClicked` L232。
- `internal/platform/platform_windows.go`（129 行）：`windows` 结构体 L19、`Interfaces` L31、`DefaultRoute` L56、`RouteTo` L72、`RouteTable` L91、`Neighbor` L107、`TailscaleCLI` L123。
- `.github/workflows/ci.yml`（77 行）：三平台矩阵（`go-version: stable`）L1-59、`go122-compat`（`ubuntu-latest` + `'1.22'`）L60-77。
- *一轮已审、本次零逻辑改动（无需重读）*：`parse_macos.go`、`platform_darwin.go`、`parse_win.go`、`nat/stun.go`、`nat/nat.go`、`netinfo/netinfo.go`、`peer/probe.go`、`tsapi/ping.go`、`cli/commands.go`。

---

## 五、最新实测情况与待真机验证清单

- **已完成自动化与 Mac 基线验证**：
  - `91a90d8` 后本机 `make check` 全绿，GitHub Actions CI Run `47019090126` 四任务全绿，`dist/` 4 平台二进制已重编。
  - MacBook Pro（`darwin/arm64`）先前真机实测覆盖 `Wi-Fi`、IPv6 443 连通、`nat.via_proxy`、`proxy`、`tailscale` IPv6 直连、`--json --redact -o` 与 `peer.proxy_arp`（本次 `91a90d8` 后本机复跑时 Tailscale 处于 `Stopped` 状态，设备名脱敏目前仅由单测 `TestRedactTailscaleDeviceNames` 覆盖）。
- **尚待真机补测（4 项）**：
  1. 戴尔灵越 16（Windows 11 中文版）实跑 `dist/tongle-windows-amd64.exe`。
  2. Tailscale 处于 **Running** 状态时实跑 `diagnose --redact -v`，真机核验设备名脱敏与无误伤。
  3. 关闭本机 Clash TUN 后跑一次 `diagnose --redact -v`，实测公网 STUN 报文与 NAT 判定。
  4. Clash TUN 开启 vs 关闭对比 `tailscale ping`，实测 `proxy.endpoint_via_tun` 分级行为（对应 `docs/RULES.md` 的 `已实现·需真机验证`）。
