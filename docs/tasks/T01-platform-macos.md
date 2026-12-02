# T01 — macOS 平台层实现（`platform_darwin`）

## 目标

在 macOS 上实现 `platform.Platform` 接口的全部未实现方法：网卡硬件类型补全（区分 Wi-Fi 与有线）、默认路由、目标路由查询（`RouteTo`）、完整路由表、ARP/NDP 邻居表查询，并用真实命令输出样本完成跨平台可运行的解析单测。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/platform/platform_darwin.go`
- 新建：`internal/platform/parse_macos.go`（**禁止加 `//go:build darwin`**，保证在 Windows/Linux 上也能编译跑单测）
- 新建：`internal/platform/parse_macos_test.go`（同上，无编译条件）
- 新建：`internal/platform/testdata/darwin/*.txt`（脱敏后的真实命令输出 fixture）

## 接口与命令规范

所有外部命令必须通过 `d.exec.Run(ctx, ...)` 调用（`sysexec.OS` 已自动注入 `LC_ALL=C`）：

### 1. `Interfaces(ctx)`
在 `listInterfaces()` 结果基础上，调用：
```text
networksetup -listallhardwareports
```
输出格式示例：
```text
Hardware Port: Wi-Fi
Device: en0
Ethernet Address: a4:83:e7:xx:xx:xx

Hardware Port: Thunderbolt 1
Device: en1
Ethernet Address: 36:c9:86:xx:xx:xx
```
- 建立 `Device -> Hardware Port` 映射：
  - `DisplayName` 设为中文友好名或原名（例如 `Wi-Fi` 保持 `"Wi-Fi"`，含 `Ethernet` / `LAN` 的可设为 `"以太网"` 或保留原名，但 `Kind` 必须准确）：
  - `Hardware Port` 含 `"Wi-Fi"` 或 `"AirPort"` → `KindWiFi`
  - 含 `"Thunderbolt Bridge"` → `KindVirtual`（这是雷雳网桥，不是普通有线网口！）
  - 含 `"Ethernet"` / `"LAN"` / `"USB 10/100/1000"` → `KindEthernet`
- 如果 `networksetup` 执行失败，降级返回 `listInterfaces()` 的结果，不要让整个 `Interfaces` 报错。

### 2. `DefaultRoute(ctx, fam)` 与 `RouteTo(ctx, dst)`
调用命令：
- IPv4 默认路由：`route -n get -inet default`
- IPv6 默认路由：`route -n get -inet6 default`
- 指定 IPv4：`route -n get -inet <ip>`
- 指定 IPv6：`route -n get -inet6 <ip>`

典型输出（注意直连路由可能**没有 `gateway:` 行**！）：
```text
   route to: 100.101.1.3
destination: 64.0.0.0
       mask: 192.0.0.0
  interface: utun6
      flags: <UP,DONE,CLONING,STATIC>
```
以及有网关的情况：
```text
   route to: default
destination: default
       mask: default
    gateway: 10.20.0.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
```
解析要点：
- 提取 `interface:` → `Route.Iface`；
- 提取 `gateway:`（若有；IPv6 可能带 `%en0` 作用域后缀，解析 `netip.Addr` 前先去掉 `%...`；若是 `link#...` 则视为直连，`Gateway` 保持零值）；
- 提取 `destination:` + `mask:` 组装 `Route.Dst`（`default` 对应 `0.0.0.0/0` 或 `::/0`；`mask` 在 macOS 里是点分十进制如 `192.0.0.0` 或十六进制，解析不到时 `Dst` 可留零值，但能解析出 `64.0.0.0/2` 最好，方便 `proxy` 展示证据！）；
- `Route.Raw` 存去除首尾空白的完整输出（或关键行摘要）；
- 若命令退出码非 0 或输出含 `not in table` / 无 `interface:` → 返回 `ErrNoRoute`。

### 3. `RouteTable(ctx, fam)`
调用命令：
- IPv4：`netstat -rn -f inet`
- IPv6：`netstat -rn -f inet6`

解析 `Internet:` / `Internet6:` 表头之后的行：
- `Destination` 列支持：`default`、`100.64/10`、`64/2`、`10.20/22`、`192.168.1`（BSD 缩写前缀！注意：`64/2` 表示 `64.0.0.0/2`，`10.20/22` 表示 `10.20.0.0/22`，单 IP 如 `100.100.100.100` 表示 `/32`！这是 macOS `netstat -rn` 最大的坑，务必专门写 `parseBSDPrefix` 并做充分单测！）；
- `Gateway` 列如果是合法 IP（去掉 `%scope`）填入 `Gateway`，如果是 `link#4` 或 MAC 地址则 `Gateway` 为零值；
- `Netif` 列填入 `Iface`。

### 4. `Neighbor(ctx, ip)`
- IPv4：调用 `arp -n <ip>`
  - 正常/代答示例：`? (10.20.3.88) at 40:73:4d:1b:0:2 on en0 ifscope [ethernet]`
    → 用 `netx.ParseMAC("40:73:4d:1b:0:2")`（注意单数字 `0` 和 `2`！），`State = NeighReachable`，`Iface = "en0"`；若含 `permanent` 则 `NeighPermanent`。
  - 未完成示例：`? (10.20.3.99) at (incomplete) on en0 ifscope [ethernet]`
    → `MAC = nil`，`State = NeighIncomplete`，`Iface = "en0"`。
  - 无记录（`no entry` 或退出码非 0 且无 `(incomplete)`）→ 返回 `ErrNotFound`。
- IPv6：调用 `ndp -n <ip>`（或解析表头后该行），提取 MAC、网口、状态（`R`→Reachable、`S`→Stale、`I`→Incomplete），无记录返回 `ErrNotFound`。

## 单元测试要求（`parse_macos_test.go`）

至少准备以下 fixture 并测试：
1. `route_get_default.txt`：校园网 `en0` 默认网关 `10.20.0.1`
2. `route_get_clash_hijack.txt`：查询 `100.101.1.3` 命中 `64.0.0.0` mask `192.0.0.0` → `utun6`（无 `gateway` 行）
3. `route_get_not_found.txt`：未联网报错输出 → `ErrNoRoute`
4. `netstat_rn_inet.txt`：含 `default`、`64/2 -> utun6`、`100.64/10 -> utun4`、`10.20/16 -> link#14` 等 BSD 缩写前缀
5. `arp_proxy_gateway.txt`：`? (10.20.3.88) at 40:73:4d:1b:0:2 on en0 ifscope [ethernet]`
6. `arp_incomplete.txt`：`? (10.20.3.99) at (incomplete) on en0 ifscope [ethernet]`
7. `hardwareports.txt`：含 `Wi-Fi (en0)`、`Thunderbolt Bridge (bridge0)`、`USB 10/100/1000 LAN (en5)`

## 验收清单

- [x] `make check` 全绿（特别确认 `GOOS=windows go test ./internal/platform/...` 也能跑通 `parse_macos_test.go`）
- [x] BSD 缩写网段（`0/1`、`128/1`、`64/2`、`10.20/22`、`198.18/15`）全部正确解析为 `netip.Prefix`
- [x] 在 macOS 真机运行 `go run ./cmd/tongle diagnose --redact -v`，「网络基础」不再出现 `网关检测：尚未实现`，能看到 `en0` 显示为 `Wi-Fi（en0）`

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/platform/platform_darwin.go`、`internal/platform/parse_macos.go`、`internal/platform/parse_macos_test.go`、`internal/platform/testdata/darwin/*.txt`
- 已知限制：IPv6 `ndp -n` 若跨多行或存在非常规 Expire 列为空时默认退回 `NeighReachable`。
- 待真机验证点：在双网卡（Wi-Fi + USB 有线网卡同时连接）环境下验证 `networksetup` 合并与 `netinfo` 展示。
