# 路线图

> **tongle（通了）的定位：多设备远控与串流直连的跨层冲突裁判。**
>
> 覆盖校园网、合租内网、办公 / 酒店 Wi-Fi、掌机 / 平板异地串流等真实场景，
> 原生支持 **Windows + macOS + Linux**，从物理网卡、网关、代理 TUN、组网虚拟网卡一路判到本机远控 / 串流宿主。

```mermaid
flowchart LR
    A["v0.2 当前落地<br/>多组网 × 多串流跨层冲突裁判<br/>Windows + macOS + Linux"] --> B["v0.3 下一阶段<br/>双端 60s 临时回声探针<br/>实测 DF-MTU / UDP 抖动"]
    B --> C["v1.0 稳态<br/>事务式防火墙 / RDP 加固<br/>与 JSON 快照一键回滚"]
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

## v0.3 — 下一阶段：双端 60s 临时回声探针

目标是回答"这条组网隧道到底能不能稳定串流"：

- `tongle listen --once` 在两端临时起一次性回声探针（默认 60 秒后自动退出，不做常驻服务）；
- 实测组网隧道上的 **DF-MTU 分片黑洞**：找到不分片可通的最大包长，避免 Moonlight / RDP 大帧被静默丢弃；
- 实测 **60fps 视频突发帧的 UDP 抖动与丢包**，而非只看平均延迟；
- 根据 MTU、抖动和丢包换算**最佳串流码率**，给出 Moonlight / RDP 的推荐设置；
- 探针结果同样支持 `--redact` 脱敏与 JSON / HTML 导出，便于跨校对比。

## v1.0 — 稳态：事务式变更与永久只读预览

- 新增 `internal/change`：统一的事务式变更引擎，覆盖防火墙规则与 RDP 安全加固；
- 每个变更先 `Read` 当前状态、生成 dry-run 预览，`--apply` 前写入 JSON 快照；
- 任一步失败自动回滚，`tongle rdp restore` 可按最近一次 JSON 快照一键还原；
- **Web UI 永久保持只读 dry-run 预览**，所有写操作只允许在 CLI 显式确认后执行；
- 继续遵守"不碰校园网管控"原则：只做本机合规配置，不提供任何绕过校园认证或计费的能力。