# T05 — 设备隔离检测（`checks/peer`）

## 目标

实现 `tongle peer <对方IP>` 的完整逻辑：结合路由出口检查、UDP 触发无特权 ARP、**网关 MAC 代答比对（Proxy ARP）** 与 TCP 常用端口探测，用大白话告诉学生“你和另一台设备为什么局域网连不上：是被学校路由器拦了、被代理劫持了、对方防火墙挡了，还是服务根本没开”。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/checks/peer/peer.go`
- 新建：`internal/checks/peer/probe.go`（UDP 触发 ARP 与 TCP 端口拨号封装）
- 新建：`internal/checks/peer/peer_test.go`
- 修改：`docs/RULES.md`（把 `peer.*` 状态更新为 `已实现`）

## 核心判定流程（来自作者校园网实测）

### 第 1 步：校验目标 IP（`Facts` 预判）
1. 目标无效、回环（`127.0.0.1`/`::1`）、链路本地未指定网口、组播/广播，或**等于本机任意网卡的自身 IP** → 输出 `peer.target_invalid`（Fail），提示输入**另一台设备**的局域网 IP（顺便教一句怎么看：Windows 在设置→网络属性看 IPv4，iPad 在 Wi-Fi 详情看 IP 地址），直接返回，不做后续探测。
2. 若目标在 `100.64.0.0/10` 或 `fd7a:115c:a1e0::/48` **且**本机存在 Tailscale 网卡（`platform.IsTailscale`）：
   - 输出 `peer.target_is_tailscale`（Info）：说明这是 Tailscale 虚拟网地址，跳过局域网 ARP 隔离判断（推荐用 `tongle tailscale --ping` 看直连/中继），但**继续执行第 4 步 TCP 端口探测**（帮学生看远程桌面 3389 / SSH 22 通不通）！
3. 若目标等于本机默认路由的网关 `DefaultRoute.Gateway` → 输出 `peer.target_is_gateway`（Info），说明输入的是校园网路由器/网关本身的 IP，结束返回。

### 第 2 步：检查路由出口与是否同网段
1. 调用 `env.Platform.RouteTo(ctx, target)`：
   - 若出口网卡 `Iface` 在 `Ifaces` 中是隧道网卡（`Kind == KindTunnel` 且非 Tailscale，例如 Clash `utun6` / `Mihomo`）→ 输出 `peer.route_via_tunnel`（Warn）：发往对方的流量被本机代理软件截走了！`Fix`：在代理软件开启「绕过局域网 / Bypass LAN」或把校园网网段加入 `route-exclude-address`。
2. 用物理网卡的 `Addrs` 配合 `netx.SameSubnet(prefix, target)` 判断是否同网段：
   - **不同网段**：输出 `peer.not_same_subnet`（Info）：“你的 IP 是 `x.x.x.x/mask`，对方是 `y.y.y.y`，不在同一个子网（很多学校按宿舍楼或 AP 划分了不同网段）”。跨网段时二层 ARP 只会解析网关，**禁止把跨网段正常走网关误判成 `peer.proxy_arp`！** 跳过第 3 步 ARP 比对，直接进第 4 步做三层 TCP 探测。

### 第 3 步：同网段二层隔离检测（ARP 代答 vs AP 隔离丢包）
仅当**同网段**且目标为 IPv4（或 IPv6 同前缀）时执行：
1. **无特权触发 ARP**：向 `target:9`（UDP discard 端口）发送 1 字节空负载 UDP 包并立即关闭（不需要 root/管理员权限，内核会自动先发 ARP Request！），等待约 `250ms`（做成可注入函数，测试时 0 等待）。
2. 读取目标邻居表 `targetNeigh, err := env.Platform.Neighbor(ctx, target)`：
   - 若返回 `platform.ErrNotImplemented` 或 `ErrUnsupported` → 输出 `peer.neighbor_unsupported`（Skip），继续第 4 步；
   - 若返回 `ErrNotFound` 或 `targetNeigh.State == NeighIncomplete` 或 `!netx.IsUsableMAC(targetNeigh.MAC)` → 输出 `peer.arp_incomplete`（Fail）：ARP 没人回。大白话解释三种可能：①对方没开机/没连同一个校园网；②Wi-Fi 开了彻底的 **AP 隔离**（路由器直接丢弃设备间的广播询问）；③IP 填错了。给出排查步骤与 Tailscale 方案。
3. 读取网关邻居表 `gwNeigh, _ := env.Platform.Neighbor(ctx, defaultRoute.Gateway)`（若没读到也对 `gateway:9/udp` 发一包再读一次）：
   - **核心实测判据**：若 `netx.IsUsableMAC(targetNeigh.MAC)` 且 `netx.IsUsableMAC(gwNeigh.MAC)` 且 **`netx.SameMAC(targetNeigh.MAC, gwNeigh.MAC)`**（且第 1 步已确认 `target != gateway`）：
     → 输出 **`peer.proxy_arp`（Fail）**！
     - `Title`：`对方设备被校园网网关拦截了（ARP 代答隔离），局域网没法直连`
     - `Detail`：解释“虽然同在一个网段，但回答‘对方在哪’的其实是学校的网关路由器（两者的硬件地址一模一样，都是 `<MAC>`）。你发给对方的所有数据包都会被网关收走并按隔离策略拦下，不走组网工具是连不上的。”
     - `Evidence`：`target_mac`、`gateway_mac`、`gateway_ip`
     - `Fix`：1) 两台设备都装 Tailscale 组网连接；2) 如果宿舍有墙上网线口，有线网有时不开启无线 AP 隔离，可插网线再试（注意：即使检测到 `proxy_arp`，仍然跑一下第 4 步验证网关是否真的放行三层转发——极少数学校开启 Proxy ARP + 三层互通，若第 4 步居然有端口通或 RST，可在文案中补充说明！）。
   - 若目标 MAC 有效且与网关 MAC **不同** → 输出 `peer.l2_ok`（OK）：局域网二层互通，能直接看到对方网卡。

### 第 4 步：TCP 常用端口并发探测
并发用 `net.Dialer{Timeout: c.cfg.DialTimeout}` 探测 `c.cfg.Ports`（默认 `3389, 22, 445, 5900`），区分三种状态：
- **`PortOpen`**：连接成功（立即 `conn.Close()`）
- **`PortClosed`（收到 RST）**：连接被对方系统明确拒绝！跨平台判断方法：
  - `errors.Is(err, syscall.ECONNREFUSED)`，**且**兼容 Windows 错误码 `10061`（检查 `var errno syscall.Errno; errors.As(err, &errno) && uintptr(errno) == 10061` 或错误文本小写含 `"refused"`）。
  - **重要诊断意义**：哪怕没有端口开放，只要收到哪怕 1 个 `RST`，就铁证证明**网络包已经穿透校园网到达了对方电脑**！如果前面误以为不通，收到 RST 说明网络本身是通的！
- **`PortTimeout`**：超时或其他网络不可达错误。

端口服务名映射：`3389 -> 远程桌面(RDP)`、`22 -> SSH`、`445 -> 文件共享(SMB)`、`5900 -> 屏幕共享(VNC)`。
- 有开放端口 → `peer.port_open`（OK），列出开放的端口和服务名；
- 全无开放，但有 `PortClosed (RST)` → `peer.port_closed`（Info）：好消息是网络能通到对方电脑，只是这几个服务没开（教学生如果要远程桌面需要在 Windows 开启远程桌面）；
- 全部 `PortTimeout`：
  - 若前面已经是 `peer.proxy_arp` 或 `peer.arp_incomplete`，在对应证据里记一下端口全超时即可，避免重复报一堆 Fail 让用户困惑；
  - 若前面二层是 `peer.l2_ok`（或跨网段未报错）但端口全超时 → 输出 `peer.port_filtered`（Warn）：局域网能找到对方，但连接全石沉大海，最常见原因是 **Windows 把校园网设成了「公用网络」，防火墙默认拦掉了所有入站连接**。**安全红线提醒**：千万不要为了图省事把校园网改成专用网络或对所有人放行 3389（同校任何扫端口的人都能撞你的密码），推荐用 Tailscale 组网并只对组网网卡放行（预告 v0.2 `tongle rdp harden`）。

## 单元测试要求（`peer_test.go`）

必须覆盖以下纯函数 + 本地回环测试：
1. **实测复现用例**：本机 `10.20.3.4/22`，网关 `10.20.0.1`（MAC `40:73:4d:1b:0:2`），目标 `10.20.1.88`（ARP 返回 `40:73:4d:1b:0:2`），端口全超时 → 准确命中 `peer.proxy_arp`（Fail）；
2. **跨网段防误报用例**：本机 `10.20.3.4/22`，目标 `10.30.1.88` → 输出 `peer.not_same_subnet`，**绝不触发** `peer.proxy_arp`；
3. **二层互通 + Windows 防火墙拦截**：目标 MAC `a4:83:e7:11:22:33` ≠ 网关 MAC，端口全超时 → `peer.l2_ok` + `peer.port_filtered`；
4. **二层互通 + 收到 RST**：端口返回 `Closed` → `peer.l2_ok` + `peer.port_closed`；
5. **代理 TUN 劫持局域网**：`RouteTo(10.20.1.88)` 返回 `utun6` → `peer.route_via_tunnel`；
6. **输入 Tailscale IP `100.101.1.3`** → `peer.target_is_tailscale` + 仍输出端口结果；
7. **输入本机自身 IP 或 `127.0.0.1`** → `peer.target_invalid`；
8. 启动一个 `127.0.0.1:0` 的 `net.Listen` 测试真实 TCP 探针能区分 `PortOpen`（监听中）和 `PortClosed`（刚关掉的端口返回 RST）。

## 验收清单

- [x] `make check` 全绿（含 Windows 交叉编译）
- [x] `40:73:4d:1b:0:2` 与 `40-73-4D-1B-00-02` 比对一致触发 `peer.proxy_arp`
- [x] 跨网段目标不会误报 Proxy ARP
- [x] 防火墙建议严格遵守安全原则，不诱导学生在校园网裸开 3389

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/checks/peer/peer.go`、`internal/checks/peer/probe.go`、`internal/checks/peer/peer_test.go`、`docs/RULES.md`
- 已知限制：若校园网把 `peer` 流量劫持进代理 TUN，因为 TUN 的本地 TCP 栈会代答 SYN 造成假阳性，已安全跳过后续 ARP 与 TCP 探测并仅报告 `peer.route_via_tunnel`。
- 待真机验证点：在 macOS 上用 `tongle peer <同网段其他校园网设备IP>` 验证真实 `peer.proxy_arp` 命中，并在 Windows 上测试防火墙拦截。
