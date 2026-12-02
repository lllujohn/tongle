# T07 — Tailscale 直连/中继与延迟检测（`checks/tailscale`）

## 目标

实现 `tongle tailscale`（别名 `tongle ts`，以及 `diagnose` 中的「Tailscale 连接」一节）：读取 `tailscale status --json`，在用户加 `--ping` 时调用 `tailscale ping`，用大白话展示每台设备是**直连**（局域网直连 / IPv6 直连 / 公网打洞直连）还是**绕行中继（DERP）**、中继服务器在哪、延迟多少，并能敏锐发现“**两台设备明明在同一个校园网段却绕去香港中继**”的反常现象。

## 你负责的文件（只允许改/建这些）

- 新建：`internal/tsapi/ping.go`（`tailscale ping` 调用、输出解析与 DERP 区域中文名表；**注意：不要改 `tsapi.go` 已有函数签名**，以免影响 T06）
- 新建：`internal/tsapi/ping_test.go`
- 修改：`internal/checks/tailscale/tailscale.go`
- 新建：`internal/checks/tailscale/tailscale_test.go`
- 修改：`docs/RULES.md`（把 `tailscale.*` 状态更新为 `已实现`）

## 关键实现细节

### 1. `internal/tsapi/ping.go`
1. **DERP 区域代码转中文**：提供 `DERPRegionName(code string) string`，内置常见节点映射（未知代码原样返回 `code`）：
   - `hkg`→中国香港、`tok`→东京、`sin`→新加坡、`seo`→首尔、`lax`→洛杉矶、`sjc`→圣何塞、`sea`→西雅图、`fra`→法兰克福、`lon`→伦敦、`syd`→悉尼、`nue`→纽伦堡、`ord`→芝加哥；若为数字或自建节点如 `derp901` 显示 `自建中继(code)`。
2. **`RunPing(ctx, r, cli, targetIP string, timeout time.Duration)`**：
   - 调用：`<cli> ping --c 3 --timeout 2s <targetIP>`（注意 Tailscale 的 `ping` 一旦打通直连就会提前成功退出！）；
   - 解析 `ParsePing(stdout string) PingResult`（用真实输出写单测）：
     - 直连样本：`pong from desktop-463i93p (100.101.1.3) via 10.20.5.6:41641 in 2ms` 或 `via [2001:da8::9]:41641 in 4ms`
     - 中继样本：`pong from desktop-463i93p (100.101.1.3) via DERP(hkg) in 68ms`
     - Peer Relay 样本：`pong from ... via peer-relay(...) in 25ms`
     - 超时样本：`timed out`
   - 如果 3 次里前 1~2 次是 `via DERP(hkg)`，最后 1 次变成了 `via 10.20.5.6:41641 in 2ms`（非常典型！Tailscale 边转发边打洞成功），**以最后一次成功样本为准**，并可记录“第 N 包打洞成功转为直连”！

### 2. `checks/tailscale` 规则实现（对照 `docs/RULES.md`）
`Run()` 采集：
- `TailscaleCLI` → `tsapi.GetStatus`；
- 同时拿一下 `env.Platform.Interfaces(ctx)`（用于判断对方候选内网 IP 是否与本机同网段，失败不影响主流程）；
- 若 `c.cfg.Ping == true` 且 `BackendState == "Running"`，并发（限制最多 `c.cfg.MaxPeers` 台）对 `Online == true` 的设备跑 `tsapi.RunPing`，用 Ping 结果覆盖静态 `status` 的直连/中继状态并附带延迟 `ms`！

`Analyze(f Facts)` 纯函数输出：
1. CLI 调用/解析出错 → `tailscale.cli_error`（Warn），附错误详情；
2. `BackendState != "Running"` → `tailscale.not_running`（Warn）：
   - `Stopped`：Tailscale 当前是关闭状态 → 去菜单栏/托盘打开开关；
   - `NeedsLogin` / `NeedsMachineAuth`：还没登录账号或等待管理员审批 → 打开客户端完成登录；
3. `tailscale.self`（Info）：本机设备名、Tailscale IPv4、客户端版本；
4. 若 `len(status.Health) > 0` → `tailscale.health`（Warn）：列出 Tailscale 自身上报的健康告警（附上原文，必要时简要解释常见条目的意思）；
5. 没有其他 Peer → `tailscale.no_peers`（Info）；
6. 遍历排序后的 `status.Peers()`：
   - **直连**（`CurAddr != ""` 或 Ping 返回直连）：输出 `tailscale.peer_direct`（OK）。根据直连地址类型（用 `netx.Classify` 判断去掉端口后的 IP）用大白话写清楚是**局域网直连**、**IPv6 直连**还是**公网 IPv4 打洞直连**（如果有 Ping 延迟，写上 `延迟 3 ms`）！
   - **走中继**（`ConnRelay` 或 Ping 最终仍是 `DERP`）：
     - 先检查对方的 `Addrs` 里有没有任何一个 IPv4 与本机物理网卡 `Addrs` 满足 `netx.SameSubnet`！
     - **如果同网段却走中继** → 输出 **`tailscale.peer_relay_lan`（Warn）**！这是校园网极具含金量的联动诊断：“`<设备名>` 明明和你在同一个校园网段（`<对方内网IP>`），却绕了 `<香港(hkg)>` 中继！这极可能是校园 Wi-Fi 开启了 AP 隔离或网关拦截。” `Fix` 直接给出具体命令：`运行 tongle peer <对方内网IP> 确认是否被校园网隔离`。
     - **否则普通走中继** → 输出 `tailscale.peer_relay`（Warn）：显示经由 `<香港(hkg)>` 中继及延迟，解释常见原因（双方 NAT 难打洞、UDP 被封、或开了代理 TUN 抢了打洞流量），提示可看「NAT 与 UDP」和「代理冲突」两节。
   - **空闲**（`ConnIdle` 且未开启 `--ping`）：输出 `tailscale.peer_idle`（Info）（如果多台空闲可合并为一条，避免刷屏！），说明“这几台设备在线但刚才没传数据，静态状态看不出能不能直连”，`Fix` 提示运行 `tongle tailscale --ping`。
   - **离线**（`ConnOffline`）：全部离线设备合并成**一条** `tailscale.peer_offline`（Info），列出名字即可。

## 单元测试要求

1. `ParsePing`：覆盖“先 1 次 DERP(hkg) 后转为局域网直连 2ms”、“纯 DERP(tok) 85ms”、“IPv6 直连”、“超时”四种文本；
2. `Analyze`：基于 `tsapi/testdata/status_running.json` 验证：
   - 本机 `10.20.3.4/16` 时，`desktop-463i93p`（候选 `10.20.5.6:41641` 且 `Relay: hkg`）精准触发 `tailscale.peer_relay_lan` 并推荐 `tongle peer 10.20.5.6`！
   - `ipad`（`CurAddr: [2001:da8:1:2::9]:41641`）触发 `tailscale.peer_direct` 并注明 IPv6 直连；
   - `iphone-15-pro-max` 触发 `tailscale.peer_idle`；
   - `azure-pacific` 归入 `tailscale.peer_offline`；
3. `BackendState == "Stopped"` 和 `"NeedsLogin"` 的提示验证。

## 验收清单

- [x] `make check` 全绿
- [x] 离线/空闲设备做了合理归并，不会因为账号下有 10 台旧设备刷屏
- [x] 同网段走中继时能准确提取对方内网 IP 给出 `tongle peer <IP>` 命令建议

## 完成记录（由执行模型填写）

- 修改/新增文件：`internal/tsapi/ping.go`、`internal/tsapi/ping_test.go`、`internal/checks/tailscale/tailscale.go`、`internal/checks/tailscale/tailscale_test.go`、`docs/RULES.md`
- 已知限制：对端设备处于空闲且无近期流量时，Tailscale 不会主动上报 `Addrs` 列表，需通过 `--ping` 实测真实直连/中继状态。
- 待真机验证点：在 Mac 上运行 `tongle tailscale --ping --redact -v` 验证对在线 Windows 设备的真实 ping 输出解析。
