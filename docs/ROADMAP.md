# 路线图

> **tongle（通了）的定位：多设备远控与串流直连的跨层冲突裁判。**
>
> 覆盖校园网、合租内网、办公 / 酒店 Wi-Fi、掌机 / 平板异地串流等真实场景，
> 原生支持 **Windows + macOS + Linux**，从物理网卡、网关、代理 TUN、组网虚拟网卡一路判到本机远控 / 串流宿主。

```mermaid
flowchart LR
    A["v0.2 已落地<br/>多组网 × 多串流跨层冲突裁判<br/>Windows + macOS + Linux"] --> B["v0.3 已落地<br/>双端 90s 临时 UDP 探针<br/>实测 DF-MTU / 60fps 抖动"]
    B --> C["v1.0 核心已落地<br/>防火墙/组网深度检查、diff 对比<br/>事务式加固预览与快照回滚"]
```

## v0.2 — 当前落地：多组网 × 多串流跨层冲突裁判 + Linux 原生支持 + 一键脱敏求助摘要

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

## v0.3 — 已落地：双端 90s 带认证 UDP 串流探针

目标是回答"这条组网隧道到底能不能稳定串流"：

- `internal/probe` 实现带 HMAC-SHA256 认证、严格防放大的临时 UDP 回声协议（默认 90 秒自动退出，不做常驻服务）；
- `tongle listen` / `tongle bench <IP:端口#口令>`（以及本地 Web UI 的 `/api/probe/listen`、`/api/probe/bench`）已完成接入；
- 实测组网隧道上的 **DF-MTU 分片黑洞**与 **60fps 视频突发帧 UDP 抖动/丢包/乱序**；
- 根据 MTU、抖动和丢包换算**最佳串流处方**（推荐分辨率 / 帧率 / 码率、Sunshine Packet Size、RDP Shortpath 状态）；
- 探针结果与配对码展示均支持 `--redact` 脱敏与 JSON / HTML 导出（配对口令自动脱敏为 `<口令>`）。

## v1.0 — 核心已落地：事务式变更、深度检查与报告对比

- 新增 `internal/checks/firewall`（`tongle firewall`）与 `internal/checks/mesh`（`tongle mesh`），并纳入 `tongle diagnose` 默认体检流水线；
- 新增 `internal/meshapi` 只读封装 `easytier-cli` / `zerotier-cli`，以及 `proxy.dns_fakeip_hijack` 主动 fake-ip 劫持探针；
- 新增 `internal/change`：覆盖 Windows 组网网卡类别/防火墙规则、Linux `ufw` 组网放行与 macOS 手动指引，提供 `tongle fix preview | apply | snapshots | restore`；
- 执行变更前先 `PreviewAll` 生成 dry-run 预览，`apply` 前原子落盘 JSON 快照并在中途失败时自动回滚；
- 新增 `internal/diff`（`tongle diff <before.json> <after.json>`），支持终端文本、`--md` Markdown 与 `--json` 差异对比；
- **Web UI 永久保持只读 dry-run 预览**（仅暴露 `/api/fix/preview`，无 `apply` / `restore` 接口），所有写操作仅允许在 CLI 显式确认后执行；
- 继续遵守"不碰校园网管控"原则：只做本机合规配置，不提供任何绕过校园认证或计费的能力。