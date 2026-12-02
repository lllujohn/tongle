# T02 — Windows 平台层实现（`platform_windows`）

## 目标

在 Windows 10/11（特别是**中文版 Windows 11**）上实现 `platform.Platform` 的全部未实现方法，完全基于 PowerShell 结构化 JSON 输出，不依赖英文控制台文本，所有解析逻辑在任意操作系统可跑单元测试。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/platform/platform_windows.go`
- 新建：`internal/platform/parse_win.go`（**禁止加 `//go:build windows`**）
- 新建：`internal/platform/parse_win_test.go`（**禁止加 `//go:build windows`**）
- 新建：`internal/platform/testdata/windows/*.json`

## 必避大坑（写代码前先读三遍！）

1. **禁止解析 `ipconfig` / `route print` / `arp -a`**：中文版 Windows 输出 `"跃点数"`、`"接口"`、`"动态"`、`"物理地址"`，不同版本编码（GBK/UTF-8）还不一样。一律用 `sysexec.PowerShell(ctx, w.exec, script)`。
2. **PowerShell 单元素 JSON 陷阱**：`ConvertTo-Json` 在结果只有 **1 条**记录时输出的是 JSON 对象 `{...}`，有多条时才是数组 `[{...}, {...}]`，0 条时输出为空字符串！
   - 解决办法 A：脚本侧统一包 `@( ... ) | ConvertTo-Json -Compress`（注意 Windows PowerShell 5.1 下 `@(oneItem) | ConvertTo-Json` 仍然会展开成单个 `{...}`！只有 `ConvertTo-Json -InputObject @(...)` 或在 Go 侧兼容才稳妥）；
   - **强制要求（Go 侧兼容）**：写一个通用泛型解析辅助函数 `decodePSJSON[T any](b []byte) ([]T, error)`：空白字节返回 `nil, nil`；首非空字符为 `[` 按 `[]T` 解析；首非空字符为 `{` 按单个 `T` 解析并返回 `[]T{v}`。这样无论是 PowerShell 5.1 还是 7 都永不翻车！
3. **枚举值陷阱**：PowerShell 5.1 的 `ConvertTo-Json` 会把枚举（如 `State`、`NdisPhysicalMedium`）序列化成整数（如 `2`、`9`）而不是字符串！脚本里必须显式 `.ToString()`（例如 `@{N='State';E={$_.State.ToString()}}`）。
4. **普通用户权限**：所有 `Get-Net*` / `Find-NetRoute` 命令在非管理员权限下均可运行，禁止加需要管理员权限的参数。

## 各方法 PowerShell 脚本与解析规范

### 1. `Interfaces(ctx)`
在 `listInterfaces()` 基础上调用 `Get-NetAdapter` 补全 `Kind` 和 `DisplayName`：
```powershell
Get-NetAdapter -IncludeHidden | Select-Object InterfaceIndex, Name, InterfaceDescription, @{N='MediaType';E={$_.MediaType.ToString()}}, @{N='PhysicalMediaType';E={$_.PhysicalMediaType.ToString()}} | ConvertTo-Json -Compress
```
按 `InterfaceIndex`（匹配 `Interface.Index`）修正：
- `InterfaceDescription` 含 `Tailscale` / `WireGuard` / `Wintun` / `Mihomo` / `Clash` / `sing-box` / `TAP-Windows` → `KindTunnel`
- `InterfaceDescription` 含 `Hyper-V` / `VMware` / `VirtualBox` / `Bluetooth` → `KindVirtual`
- `PhysicalMediaType` 含 `802.11` 或 `Wireless` 或 `Native 802.11` → `KindWiFi`
- `PhysicalMediaType` 含 `802.3` 或 `MediaType` 为 `802.3`（且非上述隧道/虚拟网卡）→ `KindEthernet`
- `DisplayName` 可设为 `InterfaceDescription` 的简短说明或保持为空（Windows 下 `Name` 本身就是 `"WLAN"`、`"以太网"`、`"Tailscale"`，已经很直观）。
- PowerShell 失败时降级返回 `listInterfaces()`。

### 2. `DefaultRoute(ctx, fam)`
查询 `DestinationPrefix` 为 `'0.0.0.0/0'`（IPv4）或 `'::/0'`（IPv6）的路由：
```powershell
Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress
```
- 计算有效跃点数 `effectiveMetric = RouteMetric + InterfaceMetric`，取**最小**的一条作为当前生效默认路由；
- `NextHop` 为 `'0.0.0.0'` 或 `'::'` 时表示在链路上（直连/隧道），`Route.Gateway` 置零值，否则解析为 `netip.Addr`；
- 空结果返回 `ErrNoRoute`。

### 3. `RouteTo(ctx, dst)`
使用系统的最长前缀 + 策略路由查询命令 `Find-NetRoute`：
```powershell
Find-NetRoute -RemoteIPAddress '<ip>' | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress
```
> 注意：`Find-NetRoute` 有时会返回一个包含本地 IP 信息与路由对象的数组（前一个对象 `DestinationPrefix` 为空，后一个才有路由字段），或者多条候选路由。过滤掉 `InterfaceAlias` 和 `DestinationPrefix` 都为空的项，再选前缀最长、metric 最小的一条；若找不到有效路由返回 `ErrNoRoute`。
> 安全校验：把 `<ip>` 拼进脚本前，`dst.IsValid()` 必须为真，且直接用 `dst.String()`（不含单引号，防止命令注入）。

### 4. `RouteTable(ctx, fam)`
`AddressFamily` 传 `IPv4` 或 `IPv6`：
```powershell
Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress
```

### 5. `Neighbor(ctx, ip)`
```powershell
Get-NetNeighbor -IPAddress '<ip>' -ErrorAction SilentlyContinue | Select-Object IPAddress, LinkLayerAddress, InterfaceIndex, InterfaceAlias, @{N='State';E={$_.State.ToString()}} | ConvertTo-Json -Compress
```
- 空结果 → `ErrNotFound`；
- 多条结果（不同网卡）→ 优先选 `State` 为 `Reachable` / `Stale` / `Permanent` 且 `netx.IsUsableMAC` 为真的条目；
- 状态映射：
  - `Reachable` → `NeighReachable`
  - `Stale` / `Delay` / `Probe` → `NeighStale`
  - `Permanent` → `NeighPermanent`
  - `Incomplete` / `Unreachable`（或 MAC 为 `00-00-00-00-00-00` / 空）→ `NeighIncomplete`，且 `MAC = nil`！

## 单元测试要求（`parse_win_test.go`）

覆盖以下场景：
1. `decodePSJSON`：空串、单个 `{...}` 对象、`[{...}, {...}]` 数组三种情况；
2. `DefaultRoute`：同时存在 WLAN（metric 35）和有线网（metric 25）两条 `0.0.0.0/0` 时选有线网；
3. `Find-NetRoute`：包含空对象噪声项 + Clash `Mihomo` 隧道劫持 `64.0.0.0/2` 的输出；
4. `Get-NetNeighbor`：网关代答 MAC（`40-73-4D-1B-00-02`）、`Unreachable` 全零 MAC `00-00-00-00-00-00`（必须识别为 `NeighIncomplete` 且 `MAC == nil`）；
5. `Get-NetAdapter`：识别 Intel Wi-Fi 6 AX201（`Native 802.11` → `KindWiFi`）、Tailscale Tunnel（`KindTunnel`）、Mihomo Tunnel（`KindTunnel`）、Hyper-V Virtual Ethernet（`KindVirtual`）。

## 验收清单

- [x] `make check` 全绿（在 macOS 上跑 `go test ./internal/platform/...` 覆盖全部 Windows JSON 解析测试）
- [x] `GOOS=windows GOARCH=amd64 go build ./cmd/tongle` 无任何警告或错误
- [x] 全零 MAC `00-00-00-00-00-00` 绝不会被当成有效 MAC

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/platform/platform_windows.go`、`internal/platform/parse_win.go`、`internal/platform/parse_win_test.go`、`internal/platform/testdata/windows/*.json`
- 已知限制：在无网络或 PowerShell 被组策略禁用的机器上，路由与邻居表查询会失败或降级。
- 待真机验证点：在中文版 Windows 11 实机运行 `tongle diagnose` 与 `tongle peer`，验证 PowerShell `Find-NetRoute` 与 `Get-NetNeighbor` 返回字段在各种网卡状态下的兼容性。
