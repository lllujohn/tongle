# tongle v0.1 精简审阅手册（Opus 省 Token 专用版）

> **给审阅模型（Opus）的硬约束**：
> 1. **先只读本文件**，不要全盘扫描仓库，不要阅读 `*_test.go`、`testdata/` 或未改动的契约文件。
> 2. 仅针对下文「Top 10 高风险热点」中你怀疑存在漏洞、误报或跨平台缺陷的条目，按给出的 `文件:行号` 精确局部抽查。
> 3. 输出严格按 **P0（必改 Bug/安全/跨平台崩溃） / P1（逻辑误报或边界缺陷） / P2（文案或体验优化）** 排序，每条只写：**位置 → 问题本质 → 最小改法**，不做泛泛总结。

### 可选分 3 批超省 Token 抽查指令
- **批次 A（平台与隐私）**：只查 `parse_win.go`、`platform_windows.go`、`parse_macos.go`、`redact.go`。
- **批次 B（五大检查项）**：只查 `stun.go`、`nat.go`、`peer.go`、`proxy.go`、`tailscale.go` 的 `Run` 与 `Analyze`。
- **批次 C（交付与工程）**：只查 `cli/root.go`、`cli/commands.go`、`.github/workflows/ci.yml`、`release.yml`。

---

## 一、全局基线与契约核验

- **仓库**：`/Users/yuehan/Desktop/开源项目/tongle`（Go `1.22`，`cobra` + `mousetrap`，**未新增任何第三方依赖**，STUN 采用纯标准库实现）。
- **提交线**：基线 `4dce863` → 当前 `f463e96`（共 5 次实现 Commit：`4a60686` 平台层、`fa4400d` 脱敏、`4a66919` 五大检查、`a54fe30` IPv6 443 修正、`f463e96` CLI+CI）。
- **契约零改动（经 `git diff --name-only` 确认，Opus 无需重读）**：
  `internal/finding/`、`internal/engine/`、`internal/platform/platform.go`、`internal/netx/`、`internal/sysexec/`、`internal/tsapi/tsapi.go`。
- **全量验证结果**：`make check` 通过（`gofmt`、`go vet` 覆盖 `darwin`/`windows`/`linux`、12 个包单测、`CGO_ENABLED=0` 四平台静态编译全部成功），`docs/RULES.md` 全部 v0.1 规则状态已标记 `已实现`。

---

## 二、模块摘要与精确行号索引

### 1. T01 — macOS 平台层（369 行实际变更）
- `internal/platform/platform_darwin.go`：`Interfaces` L20、`DefaultRoute` L32、`RouteTo` L47、`RouteTable` L68、`Neighbor` L80、`TailscaleCLI` L99。
- `internal/platform/parse_macos.go`（无 build tag，全平台单测）：
  - `parseHardwarePorts` L16、`mergeMacHardwarePorts` L37、`classifyMacPort` L59：用 `networksetup -listallhardwareports` 区分 Wi-Fi / 有线 / Thunderbolt 虚拟网桥；失败降级 `listInterfaces()`。
  - `parseRouteGet` L76、`buildRouteGetPrefix` L137、`parseRouteMask` L172：支持无 `gateway`/`mask` 的隧道主机路由，剥离 IPv6 `%scope`。
  - `parseBSDPrefix` L206、`parseNetstatTable` L266：兼容 macOS 有类短写 `1`（`/8`）、`64/2`、`10.20/22`、`192.168.1`（`/24`）、`fe80::%en0/64`。
  - `parseARP` L312、`parseNDP` L380：解析单数字 MAC（如 `40:73:4d:1b:0:2`）与 `(incomplete)`。

### 2. T02 — Windows 平台层（未真机实测，重点审）
- `internal/platform/platform_windows.go`：全程 `sysexec.PowerShell` 调 `Get-NetAdapter` (L25)、`Get-NetRoute` (L42/L77)、`Find-NetRoute` (L58)、`Get-NetNeighbor` (L93)，禁止解析中文系统本地化文本。
- `internal/platform/parse_win.go`（无 build tag，Mac 上已过单测）：
  - `decodePSJSON[T]` L39：去 UTF-8 BOM，兼容 PowerShell 5.1 空串 / 单对象 `{...}` / 数组 `[{...}]`。
  - `classifyWinAdapter` L103、`parseWinRoutes` L135、`selectWinDefaultRoute` L173（`RouteMetric + InterfaceMetric` 最小）、`selectWinRouteTo` L198（过滤 `Find-NetRoute` 的 `MSFT_NetIPAddress` 空前缀噪声项）。
  - `parseWinNeighbors` L225、`mapWinNeighborState` L271：全零 MAC `00-00-00-00-00-00` 及 `Unreachable`/`Incomplete` 均置 `MAC = nil, State = NeighIncomplete`。

### 3. T08 — 隐私脱敏增强
- `internal/redact/redact.go`：
  - 正则 L17-L31：`reMAC`、`reIPv4`（含可选 CIDR）、`reIPv6`（含 `(?:x|[0-9a-f]{0,4})` 保证 `::x` 幂等）、`reMagicDNS2`/`1`、Unix/Windows 用户路径（保留单/双反斜杠避免破坏 JSON）。
  - `preserveExact` 白名单 L35-L72：保留 `100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`64.0.0.0/2`、`198.18.0.0/15`、`1.1.1.1`、测试用 IPv6 等。
  - `Redactor` (`New` L97、`WithHostnames` L103、`String` L134、`redactPaths` L156、`ipv4` L208、`ipv6` L246)。

### 4. 五大核心检查项（`Run` 采集 + 纯函数 `Analyze`）
- **T03 `netinfo`** — `internal/checks/netinfo/netinfo.go`：
  - `v6ProbeTargets` L22、`Run` L51、`defaultProbeV6` L72、`Analyze` L110。仅存在公网 IPv6 时并发 `tcp6` 握手 `[2400:3200::1]:443`、`[2400:3200:baba::1]:443`、`[2402:f000:1:400::2]:443`（`a54fe30` 从 53 改 443 避免教育网拦截 53 误报）；多网卡触发 `netinfo.multi_uplink`。
- **T04 `nat`（纯标准库 RFC 5389 STUN）** — `internal/checks/nat/`：
  - `stun.go`：`Probe` L45 单 `net.ListenUDP("udp4")` 复用源端口并发向不同服务器发包、超时过半重发 1 次；`buildBindingRequest` L177、`parseBindingResponse` L187、`decodeMappedAttr` L244（优先 `0x0020` 回退 `0x0001`）。
  - `nat.go`：`Run` L75（DNS 解析 + `FakeIP`/`RouteTo` 代理污染预检命中即跳过发包）、`Analyze` L163（覆盖 `via_proxy`/`dns_failed`/`udp_blocked`/`no_nat`/`single_server`/`easy`/`hard`）。
- **T05 `peer`** — `internal/checks/peer/`：
  - `probe.go`：`defaultPokeUDP` L31（向 `:9` 发 1 字节触发无特权 ARP）、`defaultProbeTCPPorts` L53、`isConnRefused` L85（含 Windows `10061`）。
  - `peer.go`：`Run` L74、`Analyze` L139、`analyzePorts` L282。命中代理 TUN 时跳过 ARP/TCP；同网段且目标 MAC == 网关 MAC 判 `peer.proxy_arp`，跨网段不误报。
- **T06 `proxy`** — `internal/checks/proxy/`：
  - `proxy.go`：`splitRoutePrefixes` L75、`Run` L90、`Analyze` L164、`pickTSTargets` L371、`pickPublicEndpoints` L414（无 peer `Addrs` 时回退 `RouteTo(1.1.1.1)`）、`pickLANProbeAddr` L450、`detectProxyTUNs` L478。
  - `snippets.go` L4-L37：Clash Verge Rev / Mihomo / sing-box 排除配置与进程规则。
- **T07 `tailscale` + `tsapi`** — `internal/tsapi/ping.go` & `internal/checks/tailscale/tailscale.go`：
  - `ping.go`：`DERPRegionName` L34、`ParsePing` L89（以最后一次 `pong` 为准，识别 `DERP(...)` / `peer-relay(...)` / 打洞转直连）、`RunPing` L162。
  - `tailscale.go`：`Run` L56（`--ping` 并发限 `MaxPeers=8`）、`Analyze` L119、`findSameCampusLANAddr` L368（同校园网段走中继触发 `tailscale.peer_relay_lan` 并推荐 `tongle peer <IP>`）；空闲与离线设备各自归并。

### 5. T10 CLI 与 T09 CI/Release
- `internal/cli/root.go`：`defaultDeps` L58（用 `os.Hostname()` 构造脱敏器）、`execute` L100、`run` L157（`-o` 以 `0600` 写文件，成功提示打到 `stderr` 不污染 `stdout` JSON）、`defaultASCII` L196（支持 `NO_COLOR`）。
- `internal/cli/commands.go`：`parsePeerTarget` L55（拦截 `ip:port` / `http://` / 域名给出中文指引）。
- `.github/workflows/ci.yml`（三平台矩阵）、`release.yml`（`v*` 标签打 4 平台包 + `checksums.txt`）、`.github/ISSUE_TEMPLATE/campus_report.yml`。

---

## 三、Top 10 最值得 Opus 核查的高风险热点

1. **Windows PowerShell 实机兼容性（`platform_windows.go:25-108`、`parse_win.go:39-299`）**：未在 Windows 11 真机跑过；重点审 `Find-NetRoute -RemoteIPAddress` 报错处理（无路由时退出码 vs `$ErrorActionPreference='Stop'`）、单元素 JSON 及中文字段别名匹配。
2. **macOS `parseBSDPrefix` 与 `parseNDP` 边界（`parse_macos.go:206-310, 380-447`）**：检查 `netstat -rn -f inet6` 带 `%iface` 与 `Expire` 列为空时 `parseNDP` 列索引偏移是否会错读。
3. **`redact.go` 脱敏边界与漏杀/误伤（`redact.go:17-72, 134-284`）**：
   - 真机实测中，Clash 匹配某公网 IP 的非白名单拆分路由（如 `112.0.0.0/5`）在 `nat.via_proxy` 文案里显示为 `匹配网段 <公网IPv4>/5`——是否可接受或需特判保留这类公网汇总路由？
   - 检查 `reWinUserPath` 在 JSON 双反斜杠场景与带空格用户名下的稳定性。
4. **自研 RFC 5389 STUN 单 Socket 批量探测（`stun.go:45-175, 187-284`）**：核查同 socket 并发发 4 个不同服务器 + 过半重发在阻塞/丢包/部分响应场景下有无 deadline、字节序或 IPv4/IPv6 属性解析 bug。
5. **`peer` 遇代理 TUN 早退 & Windows 错误码（`peer.go:91-96`、`probe.go:85-97`）**：命中代理 TUN 时直接返回 `peer.route_via_tunnel` 不再发 ARP/TCP（防 TUN gVisor 栈假阳性），是否会漏掉特定排查场景？`WSAECONNREFUSED (10061)` 检测是否可靠？
6. **`proxy` 回退用 `RouteTo(1.1.1.1)` 判外层打洞（`proxy.go:123-134, 414-448`）**：空闲 peer 无 `Addrs` 时查 `1.1.1.1`（仅查本地路由表）；如果用户把 `1.1.1.1` 配成直连但把香港 DERP 走代理，或反之，是否存在误差？
7. **`netinfo` IPv6 443 探测（`netinfo.go:22-26, 72-107`）**：改连 `[2400:3200::1]:443` 等 3 个目标，确认并发 cancel 与超时处理是否无 goroutine 泄漏。
8. **`tsapi.ParsePing` 容错性（`ping.go:89-160`）**：核查 `via peer-relay(...)`、`[IPv6]:port`、`in 450µs` 及异常提示行（如 `ping failed`）的解析。
9. **`cli` 主机名脱敏与错误流（`root.go:58-88, 160-189`）**：`defaultDeps` 自动把 `os.Hostname()` 传入 `redact.New`；如果学生机器名刚好是常见英文单词（如 `work`、`home` ≥3 字符），是否有误脱敏风险？
10. **`go.mod` (`go 1.22`) 与 CI 兼容性（`ci.yml:19-48`、`release.yml`）**：核查全代码是否意外使用了 Go 1.23+ 独有语法/标准库导致 CI 装 Go 1.22 编译失败。

---

## 四、本机 macOS 实测实录 & 未验证清单

- **已真机跑通（MacBook Pro `darwin/arm64`，校园 Wi-Fi + Clash TUN `utun1024` + Tailscale `utun6`）**：
  - `diagnose --redact -v`（exit `0`）：识别 `Wi-Fi（en0）` 与网关；IPv6 外网连通 `OK`；`nat.via_proxy` 识别 `utun1024` 并安全跳过 STUN；`proxy` 确认 `100.64/10` 走 `utun6` 且标出外层公网路由走 `utun1024`；`tailscale` 识别 Windows 设备 `IPv6 直连`。
  - `diagnose --json --redact -o /tmp/tongle_verify.json`：stdout 与输出文件均通过 `json.tool` 校验。
  - `peer 10.0.53.55 --redact -v`（exit `1`）：精准命中网关 ARP 代答（`peer.proxy_arp`）。
- **尚未真机验证（需用户配合）**：
  1. 戴尔灵越 Windows 11 实跑 [tongle-windows-amd64.exe](file:///Users/yuehan/Desktop/开源项目/tongle/dist/tongle-windows-amd64.exe)。
  2. 关闭本机 Clash TUN 后跑一次 `diagnose --redact -v` 验证真实公网 STUN 报文与 NAT 判定。
