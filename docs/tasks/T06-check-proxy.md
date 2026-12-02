# T06 — 代理 TUN 与组网冲突检测（`checks/proxy`）

## 目标

实现 `tongle proxy-check`（以及 `diagnose` 中的「代理冲突」一节）：精准查出 Clash Verge / Mihomo / sing-box 等代理软件的 TUN 模式有没有抢走 Tailscale 的虚拟网流量、MagicDNS 查询、局域网流量或打洞用的公网端点流量，并在检测到冲突时直接输出**可复制粘贴**的排除配置。

## 你负责的文件（只允许改/建这些）

- 修改：`internal/checks/proxy/proxy.go`
- 新建：`internal/checks/proxy/snippets.go`（针对 Mihomo/Clash 与 sing-box 的修复配置模板）
- 新建：`internal/checks/proxy/proxy_test.go`
- 修改：`docs/RULES.md`（把 `proxy.*` 状态更新为 `已实现`）

> 只读依赖：可以直接 import `internal/tsapi`（总工已实现 `GetStatus`、`Status`、`PeerStatus`），**禁止修改 `internal/tsapi` 下的文件**（T07 在用）。

## 核心检测逻辑（来自作者 Mac 实测 `64/2 -> utun6`）

### 1. 怎么识别本机的“代理 TUN 网卡”与“Tailscale 网卡”？
结合 `Ifaces` 和 `RouteTable(IPv4)`：
- **Tailscale 网卡**：`platform.IsTailscale(iface)` 为真（带 `100.64/10` 或 `fd7a:115c:a1e0::/48`，或名字含 `tailscale`）。
- **代理 TUN 网卡**（满足任一条件，且**不是** Tailscale 网卡）：
  1. `platform.IsFakeIPTUN(iface)` 为真（网卡绑定了 `198.18.0.0/15` 段地址，如 `198.18.0.1/16` 或 `198.18.0.1/30`）；
  2. 网卡名小写含 `clash`、`mihomo`、`meta`、`sing-box`、`singbox`、`nekoray`、`v2ray`、`xray`；
  3. 该 `KindTunnel` 网卡在 IPv4 `RouteTable` 中承载了典型的 **TUN 劫持拆分路由**！什么是拆分路由？代理 TUN 为了不直接改默认路由，会插入 `0.0.0.0/1` + `128.0.0.0/1`，或 Mihomo/sing-box 默认的 8 条：`1.0.0.0/8`、`2.0.0.0/7`、`4.0.0.0/6`、`8.0.0.0/5`、`16.0.0.0/4`、`32.0.0.0/3`、**`64.0.0.0/2`**、`128.0.0.0/1`（其中 `64.0.0.0/2` 刚好把 `64.0.0.0 ~ 127.255.255.255` 全盖住，所以 `100.64.0.0/10` 会被它一把吃掉！）。
- 如果既没有发现代理 TUN 网卡，且下述 `RouteTo` 检查也全都没有落到非 Tailscale 的 `KindTunnel` 上：
  → 输出 `proxy.no_tun`（OK）：“没有检测到开启 TUN 模式的代理软件，不会抢占组网路由。”

### 2. 检查 4 类关键路由是否被代理 TUN 吃掉

收集好事实后在 `Analyze(f Facts)` 中逐项判断：

#### (A) Tailscale 虚拟网流量是否被劫持（`proxy.ts_route_hijacked` vs `proxy.ts_route_ok`）
要测哪些目标 IP？
1. 如果 `c.cfg.Targets` 非空，测用户指定的 IP；
2. 否则如果能通过 `TailscaleCLI` + `tsapi.GetStatus` 拿到在线 Peer 的 `IPs()`，取前 3 台在线设备的 IPv4（及 IPv6）+ MagicDNS `100.100.100.100`；
3. 如果没装 Tailscale 或没在线 Peer，但本机有 Tailscale 网卡，测 `100.100.100.100`；
4. 如果既没装 Tailscale 也没 Tailscale 网卡且用户没传 `--target`：
   - 若检测到代理 TUN，仍可预判 `RouteTo(100.100.100.100)`：如果落进了代理 TUN（例如 `64.0.0.0/2 -> utun6`），输出 `proxy.tailscale_absent`（Skip）的同时给出提醒（或直接报 Warn）：“当前虽未运行 Tailscale，但你的代理 TUN 正在接管 `100.64.0.0/10` 网段，以后打开 Tailscale 可能会冲突”。

对每个目标 `ip` 调 `RouteTo(ctx, ip)`：
- 如果 `Route.Iface` 是**代理 TUN 网卡**（或任何非 Tailscale 的 `KindTunnel`），或者在本机有 Tailscale 网卡时 `Route.Iface` 居然走了物理网卡 `en0`/`WLAN`（没走 Tailscale 网卡！）：
  → 输出 **`proxy.ts_route_hijacked`（Fail）**！
  - 大白话解释：发往 Tailscale 设备 `<ip>` 的包本来该进 Tailscale 网卡，结果被 `<代理网卡名>`（匹配网段如 `64.0.0.0/2`）截胡送去代理服务器了，代理服务器根本不认识你的私人组网地址，所以必定连不上或超时。
  - `Fix`：附上 Mihomo / Clash Verge Rev（以及 sing-box 简要说明）的 `route-exclude-address` 配置片段！
- 如果全部目标的 `Route.Iface` 都是 Tailscale 网卡 → 输出 `proxy.ts_route_ok`（OK）。

#### (B) 对端打洞公网地址 / STUN 是否走代理 TUN（`proxy.endpoint_via_tun`）
为什么很多人配了 `route-exclude-address: [100.64.0.0/10]` 之后能 ping 通了，但**死活走中继（DERP），延迟 100ms+**？
因为 `100.64/10` 只是内层虚拟包；Tailscale 底层打洞发的加密 UDP 包目的地是**对方设备的真实公网 IP**（`PeerStatus.CurAddr` 或 `PeerStatus.Addrs` 里的公网 IP），这个公网 IP 不在 `100.64/10` 里，照样被代理 TUN 劫持！
- 从 `tsapi.Status` 中取最多 2 个在线 Peer 的公网 IPv4 候选端点（若无 Peer，可取 1 个解析后的 STUN 公网 IP），调 `RouteTo`：
- 若出口是代理 TUN → 输出 `proxy.endpoint_via_tun`（Warn）：
  - 解释：“虽然 `100.x` 虚拟网段没被抢，但外层打洞流量仍会经过代理 TUN，容易导致无法局域网/P2P 直连而退化走慢速中继。”
  - `Fix`：在代理规则中将 Tailscale 核心进程（Windows: `PROCESS-NAME,tailscaled.exe,DIRECT`；macOS 命令行/系统扩展版可按进程名分流，Mac App Store 版受限于沙盒建议需要低延迟远程桌面时临时关闭 TUN 改用系统代理模式）。

#### (C) MagicDNS 被 Fake-IP 劫持（`proxy.magicdns_fakeip`）
- 如果 `tsapi.Status` 在运行且 `Self.DNSName` 非空（例如 `yuehan-mbp.tail0000.ts.net.`），去掉末尾的点后用可注入的 DNS 解析函数查 IPv4：
- 若返回结果落在 `198.18.0.0/15`（`netx.ClassFakeIP`）→ 输出 `proxy.magicdns_fakeip`（Warn）：用设备名连接时拿到了假的代理地址，`Fix` 给出 `dns.fake-ip-filter` 添加 `"+.ts.net"`。

#### (D) 局域网同网段被代理 TUN 劫持（`proxy.lan_captured`）
- 取本机主物理网卡同网段内的网关地址（或网段内一个相邻地址），调 `RouteTo`：
- 若出口是代理 TUN → 输出 `proxy.lan_captured`（Warn），提示开启「绕过局域网」。

### 3. 平台未实现兜底
当 `RouteTo` 返回 `platform.ErrNotImplemented` 时，输出一条清晰的 `Skip`（等待 T01/T02 合入），绝不报假 OK。

## 单元测试要求（`proxy_test.go`）

1. **Mac 实测复现用例**：`utun6`（`198.18.0.1/16`）+ `utun4`（`100.101.1.2/32`），`RouteTo(100.101.1.3)` 返回 `Iface: "utun6", Dst: 64.0.0.0/2` → 命中 `proxy.tun_detected` + `proxy.ts_route_hijacked`（Fail），且 `Fix` 中包含 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48`；
2. **已排除 `100.64/10` 但外层打洞仍走 TUN**：`RouteTo(100.101.1.3)` 走 `utun4`，但 Peer 候选公网地址 `114.214.0.10` 的 `RouteTo` 走 `utun6` → `proxy.ts_route_ok`（OK）+ `proxy.endpoint_via_tun`（Warn）；
3. **MagicDNS 返回 `198.18.0.55`** → 命中 `proxy.magicdns_fakeip`（Warn）；
4. **未开代理 TUN，纯 Tailscale 正常运行** → `proxy.no_tun`（OK）+ `proxy.ts_route_ok`（OK）；
5. **`RouteTo` 返回 `ErrNotImplemented`** → 输出 `Skip`。

## 验收清单

- [x] `make check` 全绿
- [x] 配置片段排版整洁、语法正确，区分 Clash Verge Rev (Mihomo) GUI 操作路径与 YAML 写法
- [x] 单测无真实 DNS / 网络调用

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/checks/proxy/proxy.go`、`internal/checks/proxy/snippets.go`、`internal/checks/proxy/proxy_test.go`、`docs/RULES.md`
- 已知限制：当在线 Tailscale peer 处于空闲态且 `Addrs` 为空时，外层打洞探测回退使用 `RouteTo(1.1.1.1)` 检查公网出站是否走代理 TUN（仅查内核路由表，不发包）。
- 待真机验证点：在 macOS 上同时开启 Clash TUN (`utun1024`) 与 Tailscale (`utun6`) 实测 `tongle proxy-check --redact -v`。
