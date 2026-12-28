# 路线图

> **tongle（通了）的定位：多设备远控与串流直连的跨层冲突裁判。**
>
> 覆盖校园网、合租内网、办公 / 酒店 Wi-Fi、掌机 / 平板异地串流等真实场景，
> 原生支持 **Windows + macOS + Linux**，从物理网卡、网关、代理 TUN、组网虚拟网卡一路判到本机远控 / 串流宿主。

```mermaid
flowchart LR
    A["v0.2 已落地<br/>多组网 × 多串流跨层冲突裁判<br/>Windows + macOS + Linux"] --> B["v0.3 已落地<br/>双端 90s 临时 UDP 探针<br/>实测 DF-MTU / 60fps 抖动"]
    B --> C["v1.0 已发布（最新 v1.0.2）<br/>物理网卡绕过 STUN / 双向 UDP 探针<br/>DERP 雷达 / 无损 Script.js 覆写与加固回滚"]
```

## v0.2 — 已发布：多组网 × 多串流跨层冲突裁判 + Linux 原生支持 + 一键脱敏求助摘要

**已交付能力**

| 能力 | 落地形式 |
|---|---|
| 多组网冲突裁判 | Tailscale / EasyTier / ZeroTier / WireGuard 动态识别；`proxy-check` 判断组网子网是否被 Clash / Mihomo / sing-box 的 TUN 抢走，并给出可复制的排除处方 |
| 多串流协议预设 | `tongle peer <IP> --profile moonlight\|rdp\|rustdesk\|parsec\|ssh` 与 Web UI 一键预设，自动换算端口组 |
| 本机串流宿主自检 | `tongle stream`：只读探测 Sunshine / Apollo、RDP、VNC、RustDesk、SSH 就绪度，提示暴露面与组网隔离建议 |
| 跨层隔离判定 | 同网段 ARP 代答 / AP 隔离、跨网段、Tailscale 与组网虚拟网目标分别走对应判据，并继续探测端口 |
| Linux 原生支持 | `ip -j` 平台层实现；Linux amd64 / arm64 静态编译；macOS / Linux 共用一键安装脚本 |
| 一键脱敏求助摘要 | 默认 `--redact` 隐藏 IP / MAC / 主机名，单文件 HTML 或 JSON 直接发 Issue / 论坛 |

**发布门槛**：Windows、macOS、Linux 三端均可无管理员权限完成只读体检；
`tongle diagnose`、`tongle stream`、`tongle peer --profile ...`、`tongle ui` 在实验室服务器 / 飞牛 NAS / SteamOS 真机上无 `not_implemented`；
所有 Fail / Warn 与实际网络状态一致。

## v0.3 — 已发布：双端 90s 带认证 UDP 串流探针

目标是回答"这条组网隧道到底能不能稳定串流"：

- `internal/probe` 实现带 HMAC-SHA256 认证、严格防放大的临时 UDP 回声协议（默认 90 秒自动退出，不做常驻服务）；
- `tongle listen` / `tongle bench <IP:端口#口令>`（以及本地 Web UI 的 `/api/probe/listen`、`/api/probe/bench`）已完成接入；
- 实测组网隧道上的 **DF-MTU 分片黑洞**与 **60fps 视频突发帧 UDP 抖动/丢包/乱序**；
- 根据 MTU、抖动和丢包换算**最佳串流处方**（推荐分辨率 / 帧率 / 码率、Sunshine Packet Size、RDP Shortpath 状态）；
- 探针结果与配对码展示均支持 `--redact` 脱敏与 JSON / HTML 导出（配对口令自动脱敏为 `<口令>`）。

## v1.0（v1.0.0 – v1.0.2）— 已发布：穿透实测增强、DERP 雷达、零隐私覆写与事务式加固

- **物理网卡绕过代理 TUN 的真实 STUN 与只读认证检测**：在代理 TUN / fake-ip 开启时通过 `IP_BOUND_IF` / `IP_UNICAST_IF` / `SO_BINDTODEVICE` 绑定物理默认网卡并直连发起 DNS `A` 查询实测真实 NAT；在无法解析或全无回应时执行只读 Captive Portal 检测（`nat.bypassed_proxy_tun`、`nat.captive_portal`）；
- **双向 60fps UDP 串流探针**：`internal/probe` 升级为 4MB socket 缓冲与 Cookie 校验防放大下行推流，`tongle bench --direction downlink|uplink`（默认 `downlink`）与 Web UI 同步支持上下行实测；
- **Tailscale DERP 延迟雷达与双层隧道告警**：`tongle tailscale --netcheck`（及 Web UI）输出最近 DERP 节点雷达摘要，并在代理 TUN 开启且对端走中继时发出 `tailscale.derp_via_proxy` 告警；
- **零隐私读取代理配置审计与一键覆写导出**：新增 `internal/proxycfg`，仅结构化审计 Clash Verge Rev / mihomo / sing-box 的排除与过滤字段（绝不读取节点、订阅或密钥），支持自定义 `fake-ip-range`（如 `28.0.0.0/8`）劫持识别，并可通过 `tongle proxy-check --print-override [--override-format clash-script|clash-verge|sing-box]` 与 Web UI `/api/proxy/override` 一键导出最小覆写配置；其中无损追加式 `Script.js` 含国内 DoH `nameserver-policy`（防 fake-ip 回流）与 macOS `IPNExtension` 直连规则；
- **Web UI 零 IO 脱敏/原值瞬时切换**：新增内存态 `/api/report/view` 端点与前端双槽位缓存，切换脱敏与原值视图无需重新发起网络探测；
- 新增 `internal/checks/firewall`（`tongle firewall`）与 `internal/checks/mesh`（`tongle mesh`），并纳入 `tongle diagnose` 默认体检流水线；
- 新增 `internal/meshapi` 只读封装 `easytier-cli` / `zerotier-cli`，以及 `proxy.dns_fakeip_hijack` 主动 fake-ip 劫持探针；
- 新增 `internal/change`：覆盖 Windows 组网网卡类别/防火墙规则、Linux `ufw` 组网放行与 macOS 手动指引，提供 `tongle fix preview | apply | snapshots | restore`；
- 执行变更前先 `PreviewAll` 生成 dry-run 预览，`apply` 前原子落盘 JSON 快照并在中途失败时自动回滚；
- 新增 `internal/diff`（`tongle diff <before.json> <after.json>`），支持终端文本、`--md` Markdown 与 `--json` 差异对比；
- **Web UI 永久保持只读 dry-run 预览**（仅暴露 `/api/fix/preview`，无 `apply` / `restore` 接口），所有写操作仅允许在 CLI 显式确认后执行；
- 继续遵守"不碰校园网管控"原则：只做本机合规配置，不提供任何绕过校园认证或计费的能力。