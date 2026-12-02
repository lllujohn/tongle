# T04 — STUN NAT 类型与 UDP 检测（`checks/nat`）

## 目标

实现 `internal/checks/nat`：通过向多个不同公网 IP 的 STUN 服务器用**同一个本地 UDP socket** 发送 Binding Request，判断：
1. STUN 流量有没有被本机代理 TUN 劫持（避免测出假结论）；
2. 校园网是否封禁了 UDP 出站；
3. 本机是公网 IPv4、容易打洞（Endpoint-Independent Mapping），还是难打洞（Symmetric / MappingVariesByDestIP）。

## 你负责的文件（只允许改/建这些）

- 修改：`go.mod`、`go.sum`（允许引入白名单依赖 `github.com/pion/stun/v3`；如果你愿意只用 60 行标准库直接构造/解析 20 字节 RFC 5389 Binding Request + `XOR-MAPPED-ADDRESS` `0x0020` / `MAPPED-ADDRESS` `0x0001`，**零第三方依赖更佳**！两种方案任选其一，零依赖优先）
- 修改：`internal/checks/nat/nat.go`
- 新建：`internal/checks/nat/stun.go`（STUN 报文收发或接口封装）
- 新建：`internal/checks/nat/nat_test.go`
- 修改：`docs/RULES.md`（把 `nat.*` 状态更新为 `已实现`）

## 核心算法与细节（必读！）

### 1. 先做“代理污染预检”（`nat.via_proxy`）
很多同学常年开着 Clash TUN。此时发往公网 STUN 服务器的 UDP 包会被 TUN 截走并从香港/日本节点发出，测出来“公网 IP 是香港、NAT 好打洞”——**完全是假象**！
所以在结果判读前：
1. 解析每个 STUN 服务器域名得到 IPv4 地址：
   - 如果解析出来的 IP 落在 `netx.FakeIP`（`198.18.0.0/15`）→ 直接判定 `nat.via_proxy`（Warn）并结束，不再发 STUN 包！
2. 对解析出的服务器 IP 调用 `env.Platform.RouteTo(ctx, serverIP)`：
   - 用 `env.Platform.Interfaces(ctx)` 查出口网卡 `Iface`：如果该网卡 `Kind == platform.KindTunnel` 且不是 Tailscale（即代理 TUN / 全局 VPN）→ 输出 `nat.via_proxy`（Warn），明确告诉学生：“当前 STUN 测试流量走的是代理网卡 `<名>`，测出来的会是代理服务器而不是校园网，已跳过 NAT 判断”，`Fix` 建议暂时关闭代理软件的 TUN 模式再测，或查看「代理冲突」一节。
   - 如果 `RouteTo` 返回 `ErrNotImplemented` 或 `ErrUnsupported`（例如 T01/T02 尚未合入），不阻塞，继续正常发 STUN 包。

### 2. 同一个 UDP Socket 测映射一致性
**关键**：必须只调用**一次** `net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})`，用这**同一个 `PacketConn`** 向多个不同公网 IP 的 STUN 服务器收发包！
- 为什么？因为只有同一个本地源端口 `(localIP, localPort)` 发往不同目的 `(stunIP1:3478)` 和 `(stunIP2:3478)` 时，比较校园网 NAT 分配的公网 `(mappedIP1:mappedPort1)` 与 `(mappedIP2:mappedPort2)`，才能判断 NAT 是否按目的地重新分配端口！如果每个服务器各开一个新 socket，本地源端口本来就不一样，永远测不准。
- 注意过滤掉解析到**相同公网 IP** 的两个 STUN 域名（不同域名若指向同一 CDN IP，不能算 2 个独立样本）。
- 单次请求超时使用 `c.cfg.Timeout`（默认 2s），同时遵守上层 `ctx`。

### 3. 判定矩阵（严格对应 `docs/RULES.md`）
收集所有成功返回的 `(Server, ServerIP, MappedAddr netip.AddrPort, RTT)` 放进 `Facts`，交给纯函数 `Analyze(f Facts)`：

| 情况 | Finding ID | 级别 | 说明要点 |
| :--- | :--- | :--- | :--- |
| 命中代理 TUN / FakeIP | `nat.via_proxy` | Warn | 见上文 |
| 所有 STUN 域名均 DNS 解析失败 | `nat.dns_failed` | Warn | 可能是没连上网或还没完成校园网网页登录认证 |
| 至少解析出 1 个 IP，但全部超时无响应 | `nat.udp_blocked` | Fail | UDP 出站不通：打洞直连无法工作，Tailscale 会退化走 HTTPS 中继（DERP）。合规提示：这是学校网络策略，tongle 不做绕过；建议试有线网或接受中继 |
| 某次 `MappedAddr.Addr()` 等于本机某块物理网卡的 IPv4 | `nat.no_nat` | OK | 本机直接拥有公网 IPv4，直连条件极佳 |
| `>= 2` 个不同服务器 IP 返回的 `MappedAddr` 完全相同（IP 与 Port 均一致） | `nat.easy` | OK | NAT 映射固定（好打洞）：只要对方不是对称型 NAT，大概率能直连 |
| `>= 2` 个不同服务器 IP 返回的 `MappedAddr` 不同（端口变了或出口 IP 变了） | `nat.hard` | Warn | 对称型 / 多出口 NAT（难打洞）：校园网常见（多出口公网 IP 池或每次换端口）。如果对方也是难打洞的校园网/手机热点，极大概率走中继。`Fix`：1) 若双方有公网 IPv6 仍可直连；2) 插网线试试；3) 若走官方中继太慢，可了解自建合规 DERP |
| 只有 1 个服务器成功返回 | `nat.single_server` | Info | UDP 是通的，但只有 1 个样本无法判断映射是否变化；可用 `--stun` 多指定几个服务器重试 |

所有成功样本在 `Evidence` 中记录 `stun.<host> = <mappedIP>:<port> (<rtt> ms)`（`--redact` 会自动把 `<mappedIP>` 脱敏为 `<公网IPv4>:端口`，保留端口号对比价值！）。

## 可测试性设计

抽一个小型探针接口（例如 `type Prober interface { Probe(ctx context.Context, servers []ServerTarget) ([]Sample, error) }`），而且支持在单测里启动两个本地 `127.0.0.1:0` 的假 UDP STUN 响应协程来验证你真实的 UDP 收发与 STUN 报文编解码！本地回环 UDP 不算联网，快且稳。

## 验收清单

- [x] `make check` 全绿
- [x] 本地回环假 STUN Server 测试验证了真实的二进制报文请求与 `XOR-MAPPED-ADDRESS` 解析
- [x] `Analyze` 单元测试完整覆盖上述 7 个 Finding 分支（包括校园网多出口公网 IP 池导致 IP 不同、端口不同的真实场景）

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/checks/nat/nat.go`、`internal/checks/nat/stun.go`、`internal/checks/nat/nat_test.go`、`docs/RULES.md`
- 已知限制：采用零第三方依赖的纯标准库 RFC 5389 实现，未改动 `go.mod`；目前仅探测 IPv4 UDP NAT（IPv6 无 NAT 概念，由 `netinfo` 探测）。
- 待真机验证点：在关闭代理 TUN 的校园网 Wi-Fi 与有线网下实测 `tongle diagnose --redact -v`，确认 `DefaultServers` 国内 STUN 服务器均可达。
