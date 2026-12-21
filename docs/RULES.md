# 诊断规则知识库（RULES）

> 这是项目最核心的资产：**每条结论的判定条件、级别、要给学生的建议**。
> 代码必须与本表一致；新增/修改规则先改本表，再改代码。
> 判据来自作者在校园网的实测，新学校的实测数据（v0.3 起）会继续补充到这里。

状态：`已实现` / `待实现(Txx)` / `需真机验证`

---

## netinfo — 网络基础

| ID | 级别 | 触发条件 | 给学生的要点 / 怎么办 | 状态 |
|---|---|---|---|---|
| `netinfo.iface_error` | Fail | 读不到网卡列表 | 贴报错到 Issue | 已实现 |
| `netinfo.online` | OK | 拿到 IPv4 默认路由 | 显示出口网卡、网关 | 已实现（依赖 T01/T02） |
| `netinfo.default_via_tunnel` | Info | 默认路由的出口是隧道网卡 | 多半开着代理 TUN/全局 VPN，见"代理冲突" | 已实现 |
| `netinfo.gateway` | Skip | 平台层未实现 | — | 占位，T01/T02 完成后自然消失 |
| `netinfo.no_default_route` | Fail | `ErrNoRoute` | 连 Wi-Fi/插网线、完成校园网认证 | 已实现 |
| `netinfo.gateway_error` | Warn | 其他错误 | 附错误原文 | 已实现 |
| `netinfo.offline` | Fail | 没有已启用且有地址的物理网卡 | 打开 Wi-Fi / 插网线 | 已实现 |
| `netinfo.ifaces` | Info | 列出物理网卡及地址 | — | 已实现 |
| `netinfo.cgnat_conflict` | Warn | **物理网卡**拿到 `100.64.0.0/10` 地址 | 学校地址段与 Tailscale 重叠：用 MagicDNS 名字；防火墙规则要同时限定 Tailscale 网卡 | 已实现 |
| `netinfo.ipv6_public` | OK | 物理网卡有 `2000::/3` 地址 | 双方都有 IPv6 时通常能直连 | 已实现 |
| `netinfo.ipv6_none` | Info | 没有公网 IPv6 | 可插网线对比 | 已实现 |
| `netinfo.ipv6_unreachable` | Warn | 有公网 IPv6 地址，但 TCP 连 `[2400:3200::1]:443`、`[2400:3200:baba::1]:443`、`[2402:f000:1:400::2]:443` 都失败 | 地址是假的/被防火墙挡了，组网工具会白白尝试 IPv6 | 已实现 |
| `netinfo.multi_uplink` | Info | Wi-Fi 和有线同时连着 | 说明实际走的是哪块（以默认路由为准） | 已实现 |

## nat — NAT 与 UDP（STUN）

**算法**：同一个 UDP socket 依次向 ≥2 个**不同 IP** 的 STUN 服务器发 Binding Request，记录 XOR-MAPPED-ADDRESS。

| ID | 级别 | 触发条件 | 给学生的要点 / 怎么办 | 状态 |
|---|---|---|---|---|
| `nat.via_proxy` | Warn | STUN 服务器 IP 的 `RouteTo` 出口是代理 TUN，或域名解析到 `198.18.0.0/15` | **测量结果无效**（测到的是代理出口），不再给 NAT 结论；建议关掉 TUN 再测一次，或看"代理冲突" | 已实现 |
| `nat.dns_failed` | Warn | 所有 STUN 域名都解析失败 | 检查 DNS / 是否已完成校园网认证 | 已实现 |
| `nat.udp_blocked` | Fail | 能解析但所有服务器都没回应 | UDP 被挡：组网工具只能走中继（TCP/HTTPS），延迟高；属于学校策略，tongle 不提供绕过方法 | 已实现 |
| `nat.no_nat` | OK | 映射地址 == 本机网卡地址 | 你有公网 IPv4，非常好连 | 已实现 |
| `nat.easy` | OK | ≥2 个服务器返回的映射**IP 和端口都相同** | 好打洞：和大多数设备都能直连 | 已实现 |
| `nat.hard` | Warn | 映射端口（或 IP）随服务器变化 | 难打洞（对称型 NAT）：和另一台同样难打洞的设备之间大概率走中继；有 IPv6 时问题不大 | 已实现 |
| `nat.single_server` | Info | 只有 1 个服务器回应 | UDP 是通的，但无法判断好不好打洞 | 已实现 |

## peer — 设备隔离（`tongle peer <IP>`）

**流程**：①判断目标类别 → ②`RouteTo(目标)` 看出口 → ③向 `目标:9/udp` 发 1 个包触发 ARP（不需要管理员权限）→ 等 300ms 读 `Neighbor` → ④与网关 MAC 比较 → ⑤TCP 探测端口。

| ID | 级别 | 触发条件 | 给学生的要点 / 怎么办 | 状态 |
|---|---|---|---|---|
| `peer.target_invalid` | Fail | 目标是本机、回环、组播、广播地址 | 提示输入对方设备的 IP 及查看方法 | 已实现 |
| `peer.target_is_tailscale` | Info | 目标在 `100.64/10` 且本机有 Tailscale 网卡 | 这是 Tailscale 地址，ARP 不适用，改用 `tongle tailscale`；仍做 TCP 探测 | 已实现 |
| `peer.target_is_mesh` | Info | `RouteTo(目标)` 出口是 ZeroTier / EasyTier / WireGuard 等非 Tailscale 组网虚拟网卡 | 目标在加密组网里，跳过局域网 ARP 隔离判断，继续探测常用端口 | 已实现 |
| `peer.target_is_gateway` | Info | 目标就是网关 | 提示输入的是路由器地址 | 已实现 |
| `peer.not_same_subnet` | Info | 目标不在任何物理网卡的网段内 | 跨网段（学校可能按楼/按 Wi-Fi 分了网段），ARP 判断不适用，只做 TCP | 已实现 |
| `peer.route_via_tunnel` | Warn | `RouteTo(目标)` 出口是代理 TUN | 发往对方的流量被代理软件接管了：在代理软件里开启"绕过局域网"或把校园网段加入排除列表 | 已实现 |
| `peer.proxy_arp` | **Fail** / Warn | 邻居表中目标 MAC == 网关 MAC，且目标 ≠ 网关（若端口仍可达则降级为 Warn） | **网关在代答 ARP，二层被隔离**（实测案例：`40:73:4d:1b:0:2`）。端口全被拦时局域网直连不可行，建议用 Tailscale；部分端口可达时提示三层仍放行 | 已实现 |
| `peer.arp_incomplete` | Fail | 邻居表无条目或 incomplete | 对方不在线、不在同一网络，或 AP 隔离直接丢弃了 ARP；请确认对方开机且连的是同一个 Wi-Fi，再从对方设备反向测一次 | 已实现 |
| `peer.l2_ok` | OK | 拿到与网关不同的有效 MAC | 局域网里能找到对方 | 已实现 |
| `peer.port_open` | OK | TCP 握手成功 | 列出开放端口及对应服务（3389 远程桌面…） | 已实现 |
| `peer.port_closed` | Info | 收到 RST（connection refused） | 能到达对方，只是服务没开；说明如何在对方开启 | 已实现 |
| `peer.port_filtered` | Warn | 二层正常但所有端口超时 | 多半是对方防火墙（Windows 在"公用网络"下默认全挡）；**不建议**在校园网对所有人开放 3389，推荐 Tailscale + `rdp harden`（v0.2） | 已实现 |
| `peer.stream_partial` | Warn | Sunshine 配对 / Web 端口（47984/47989/47990）至少一个开放，但串流会话端口 48010 超时或拒绝 | 典型的"能配对、一开串流就黑屏"：请完整放行 TCP 48010 与 UDP 47998–48000、48002、48010，并检查组网隧道 MTU / 码率 | 已实现 |
| `peer.neighbor_unsupported` | Skip | 平台未实现 Neighbor | — | 已实现 |

## stream — 远控与串流宿主

**流程**：只读探测本机回环端口（`3389`、Sunshine `47984/47989/47990/48010`、RustDesk `21118`、VNC `5900`、SSH `22`），再结合已启用的组网虚拟网卡判断暴露面。**不监听任何端口**，避免触发 Windows 防火墙授权弹窗。

| ID | 级别 | 触发条件 | 给学生的要点 / 怎么办 | 状态 |
|---|---|---|---|---|
| `stream.iface_error` | Warn | 读不到本机网卡列表 | 端口探测仍可用，但无法判断组网保护状态；建议重跑 `tongle diagnose`，仍失败则附报错提 Issue | 已实现 |
| `stream.sunshine_ready` | OK | Sunshine 核心端口（47989/47984）与串流会话端口 48010 均开放 | 已启动 Sunshine / Apollo；异地串流需放行 UDP 47998–48000，并留意组网隧道 MTU 与码率 | 已实现 |
| `stream.sunshine_partial` | Warn | 检测到 Sunshine 端口，但核心 Web/发现端口（47984/47989）与 48010 会话端口没有同时就绪 | 服务未完全启动、虚拟显示器异常或被防火墙拦截；重启 Sunshine，并只对组网网卡放行完整端口组 | 已实现 |
| `stream.rdp_ready` | OK | 本机 TCP 3389 开放 | 已开启远程桌面；建议保持 UDP 3389（RDP Shortpath）畅通并开启 NLA | 已实现 |
| `stream.other_host` | Info | 本机 SSH 22 / VNC 5900 / RustDesk 21118 任一开放 | 列出已就绪服务；确认只对回环或组网虚拟网卡开放 | 已实现 |
| `stream.mesh_protected` | OK | 存在高敏感宿主（Sunshine / RDP / VNC），且本机有已启用组网虚拟地址 | 给出可填写的 Tailscale / ZeroTier / EasyTier / WireGuard 虚拟地址；防火墙入站规则应只绑定组网网卡 | 已实现 |
| `stream.exposure_notice` | Warn | 存在高敏感宿主，但没有组网虚拟网卡，且本机有已启用的物理网卡 | 校园网 / 合租网 / 公共 Wi-Fi 下直接暴露 3389、Sunshine 端口容易被同网设备扫描；建议先用组网并限定防火墙网卡 | 已实现 |
| `stream.client_mode` | Info | 上述宿主端口全部未开放 | 作为控制端无需开启宿主服务，状态正常；若要被控再启动 Sunshine 或开启远程桌面 | 已实现 |

## proxy — 代理 TUN 与组网冲突

**识别代理 TUN**：隧道网卡且（带 `198.18.0.0/15` 地址，或承载拆分默认路由 `0/1`+`128/1`、`1/8`…`64/2`、`128/1`），且不是 Tailscale 网卡。

| ID | 级别 | 触发条件 | 给学生的要点 / 怎么办 | 状态 |
|---|---|---|---|---|
| `proxy.no_tun` | OK | 没发现代理 TUN | 不存在此类冲突 | 已实现 |
| `proxy.tun_detected` | Info | 发现代理 TUN | 列出网卡名和判据 | 已实现 |
| `proxy.ts_route_ok` | OK | 所有 Tailscale 目标的 `RouteTo` 出口都是 Tailscale 网卡 | — | 已实现 |
| `proxy.ts_route_hijacked` | **Fail** | 某个 Tailscale 目标的出口是代理 TUN | 发往 Tailscale 设备的流量被代理吃掉了（实测：Mac 上 `64/2 → utun6`）。给出排除 `100.64.0.0/10`、`fd7a:115c:a1e0::/48` 的配置片段（见下） | 已实现 |
| `proxy.mesh_route_hijacked` | **Fail** | 某个 ZeroTier / EasyTier / WireGuard 组网子网目标的出口是代理 TUN | 发往组网设备的流量被代理接管，和 Tailscale 一样需要把这些虚拟网段加入代理排除列表 | 已实现 |
| `proxy.mesh_route_ok` | OK | 组网子网目标的 `RouteTo` 出口是对应的组网虚拟网卡 | 组网流量没有进入代理 TUN，分流正常 | 已实现 |
| `proxy.endpoint_via_tun` | Warn / Info | 默认路由指向代理 TUN 且存在未直连设备时为 **Warn**；默认路由指向代理 TUN 但所有在线设备均已直连，或仅拆分路由导向代理 TUN 且未全部直连时为 **Info** | 默认路由走 TUN 时外层打洞包会被代理转手；拆分路由下 Tailscale 通常会直接绑定物理网卡绕过，若 `tailscale --ping` 仍走中继再排查 | 已实现·需真机验证 |
| `proxy.magicdns_fakeip` | Warn | 解析某个 `*.ts.net` 名字得到 `198.18.x.x` | 代理的 fake-ip 劫持了 MagicDNS：在 `fake-ip-filter` 里加 `+.ts.net` | 已实现 |
| `proxy.lan_captured` | Warn | `RouteTo(本网段内任意地址)` 出口是代理 TUN | 访问同网段设备的流量被代理接管：开启"绕过局域网" | 已实现 |
| `proxy.tailscale_absent` | Skip | 没有 Tailscale 网卡且没指定目标 | 只报告 TUN 检测结果 | 已实现 |

**配置片段（mihomo / Clash Verge Rev，T06 需逐条真机验证后再写进代码）**：

```yaml
tun:
  route-exclude-address:        # 让系统直接把这些网段交给 Tailscale，不进代理
    - 100.64.0.0/10
    - fd7a:115c:a1e0::/48
dns:
  fake-ip-filter:
    - "+.ts.net"
rules:
  - IP-CIDR,100.64.0.0/10,DIRECT,no-resolve
  - IP-CIDR6,fd7a:115c:a1e0::/48,DIRECT,no-resolve
  - PROCESS-NAME,tailscaled,DIRECT        # Windows 为 tailscaled.exe；macOS GUI 版进程名待验证
```

## tailscale — 直连 / 中继

**数据**：`tailscale status --json`（`internal/tsapi`）。状态判定：

| 条件 | 结论 |
|---|---|
| `Online == false` | 离线 |
| `CurAddr != ""` | 直连（地址 = CurAddr） |
| `Active && CurAddr == "" && (Relay != "" \|\| PeerRelay != "")` | 走中继 |
| `!Active` | 空闲：status 里显示的中继**不代表真实情况**，需 `--ping` |

| ID | 级别 | 触发条件 | 给学生的要点 / 怎么办 | 状态 |
|---|---|---|---|---|
| `tailscale.not_installed` | Skip | 找不到 CLI | 没用 Tailscale 可忽略 | 已实现 |
| `tailscale.cli_error` | Warn | 执行/解析失败 | 附 stderr | 已实现 |
| `tailscale.not_running` | Warn | `BackendState != "Running"` | `NeedsLogin`→去登录；`Stopped`→打开开关 | 已实现 |
| `tailscale.self` | Info | — | 本机名字、Tailscale IP、版本 | 已实现 |
| `tailscale.health` | Warn | `Health` 非空 | 原样列出 Tailscale 的健康警告 | 已实现 |
| `tailscale.no_peers` | Info | 没有其他设备 | 在另一台设备上登录同一账号 | 已实现 |
| `tailscale.peer_direct` | OK | 直连 | 每台一行：名字、系统、直连地址类别（局域网/公网/IPv6）、延迟 | 已实现 |
| `tailscale.peer_relay` | Warn | 走中继 | 显示中继节点（`hkg`→香港）；原因提示：本机 `nat.hard`/`nat.udp_blocked`/代理 TUN | 已实现 |
| `tailscale.peer_relay_lan` | Warn | 走中继，但对方的某个 `Addrs` 和本机在同一内网网段 | 明明在同一个局域网却走中继 ⇒ 高度怀疑 AP 隔离，建议 `tongle peer <对方内网IP>` | 已实现 |
| `tailscale.peer_idle` | Info | 空闲 | 加 `--ping` 获取真实状态 | 已实现 |
| `tailscale.peer_offline` | Info | 离线 | 汇总成一条，列出名字 | 已实现 |
