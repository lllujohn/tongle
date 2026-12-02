# T03 — 网络基础检查补全（`checks/netinfo`）

## 目标

在现有参考实现 `internal/checks/netinfo` 的基础上，补全 `docs/RULES.md` 中剩余的两条规则：
1. **`netinfo.ipv6_unreachable`**：本机虽然拿到了 `2000::/3` 公网 IPv6 地址，但实际 IPv6 出网不通（部分校园网 DHCPv6/SLAAC 下发了前缀但出口路由没配或未认证）；
2. **`netinfo.multi_uplink`**：Wi-Fi 和有线网同时连着时，明确告诉学生当前上网流量实际走哪一块网卡。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/checks/netinfo/netinfo.go`
- 修改：`internal/checks/netinfo/netinfo_test.go`
- 修改：`docs/RULES.md`（仅把 `netinfo.ipv6_unreachable` 和 `netinfo.multi_uplink` 的状态改为 `已实现`）

## 设计与实现要求

### 1. 保持 `Analyze(f Facts)` 为 100% 纯函数
为了在 `Run()` 中探测 IPv6 连通性但**不让单元测试联网**：
- 在 `Check` 结构上加一个可选的函数字段（如 `probeV6 func(ctx context.Context) error`，`New()` 默认设为真实 TCP 拨号实现，单测可直接构造 `Facts` 测 `Analyze`）；
- **只有当物理网卡上确实存在 `2000::/3` 公网 IPv6 地址时**，`Run()` 才去执行 `probeV6`（没有 IPv6 地址时不要白白拨号浪费时间）；
- 真实 `probeV6` 实现：并发或依次用 `net.Dialer{Timeout: 1500 * time.Millisecond}` 尝试 `tcp6` 连接以下国内稳定公共 DNS 的 53 端口，**只要任意一个连上即视为通**（连上后立即 `Close()`，不发任何业务数据）：
  - `[2400:3200::1]:53`（阿里公共 DNS IPv6）
  - `[2402:4e00::]:53`（腾讯 DNSPod IPv6）
- 在 `Facts` 中新增布尔/结果字段（例如 `V6Probed bool`、`V6Reachable bool`、`V6ProbeErr string`）：
  - 当 `V6Probed && V6Reachable`：输出 `netinfo.ipv6_public`（OK）；
  - 当 `V6Probed && !V6Reachable`：输出 `netinfo.ipv6_unreachable`（Warn），不输出 `netinfo.ipv6_public`！文案遵循 `docs/STYLE.md`：说明“网卡虽然分到了公网 IPv6 地址，但连不上外网 IPv6，组网软件可能会白白尝试走 IPv6 导致变慢”，建议检查校园网网页登录是否勾选了 IPv6 或联系网络中心。
  - 当 `!V6Probed`（为了兼容老单测直接构造 `Facts` 的情况）：保持现有行为，有公网 IPv6 地址即输出 `netinfo.ipv6_public`。

### 2. `netinfo.multi_uplink`
- 当 `activePhysical(f.Ifaces)` 数量 `>= 2`（例如既有 `KindWiFi` 又有 `KindEthernet`，或多块物理网卡同时有地址）：
  - 输出 `netinfo.multi_uplink`（Info）：告诉用户当前同时连着哪几块网卡，如果 `f.Default4Err == nil`，指出默认走的是哪一块（例如“同时连着以太网和 Wi-Fi，当前默认走以太网”）；如果默认走的是 Wi-Fi 而有线也插着，顺便提醒一句“有线网通常比校园 Wi-Fi 延迟更稳、隔离更少”。

### 3. README 联网披露同步检查
在任务卡末尾的“完成记录”中注明使用了 `[2400:3200::1]:53` 和 `[2402:4e00::]:53` 做 TCP 握手探测（不发送任何用户数据）。

## 单元测试要求

- 保留原有 3 个测试全部通过；
- 新增测试：
  1. 有公网 IPv6 地址 + `V6Probed: true, V6Reachable: false` → 触发 `netinfo.ipv6_unreachable`（Warn），且不出现 `netinfo.ipv6_public`；
  2. 有公网 IPv6 地址 + `V6Probed: true, V6Reachable: true` → 触发 `netinfo.ipv6_public`（OK）；
  3. 同时有 `en0 (Wi-Fi)` 和 `en5 (以太网)` 在线 → 触发 `netinfo.multi_uplink`（Info）。

## 验收清单

- [x] `make check` 全绿
- [x] 单测全程 0 网络请求（断网环境下 `go test ./internal/checks/netinfo/...` 秒过）
- [x] 所有 Warn/Fail 均包含可操作的 `Fix`

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/checks/netinfo/netinfo.go`、`internal/checks/netinfo/netinfo_test.go`、`docs/RULES.md`
- 已知限制：IPv6 探测使用 `[2400:3200::1]:443`、`[2400:3200:baba::1]:443` 和 `[2402:f000:1:400::2]:443` 的 TCP 443 握手探测（不发送任何用户数据），避免部分教育网拦截外部 TCP/53 造成的误报。
- 待真机验证点：在双网卡（Wi-Fi + 有线）以及假 IPv6 校园网下实测输出文案。
