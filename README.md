# 通了（tongle）

> **“宿舍里明明连着同一个校园网，为什么我的 Mac / iPad 就是连不上 Windows 远程桌面？”**
>
> **通了（`tongle`）** 是一个专为大学生打造的多设备互联**体检与本机安全配置工具**。单文件零依赖，支持 **macOS（Apple Silicon / Intel）** 与 **Windows 10/11**，用大白话告诉你**为什么连不上、问题出在哪一层、现在该怎么办**。

---

## 为什么做这个工具？

组网工具（Tailscale、ZeroTier、EasyTier）已经很多了，但学生在校园网里多设备互联时真正卡住的往往是这些“没人替你翻译”的坑：

- **校园 Wi-Fi 隔离与网关代答**：明明在同一网段，路由器却替对方回 ARP（Proxy ARP）把流量截下，局域网直连根本不通；
- **代理软件与组网打架**：开了 Clash / Mihomo / sing-box 的 TUN 模式后，拆分路由（如 `64.0.0.0/2`）一把吃掉了 Tailscale 的 `100.64.0.0/10`，或者抢走了外层打洞流量导致死活绕香港中继；
- **不知道当前是直连还是走中继**：感觉远程桌面一卡一卡，却不知道流量绕了半个地球；
- **防火墙要么全堵死、要么 3389 裸奔**：Windows 在“公用网络”下全拦，网上教程教人“关防火墙”，结果把 3389 暴露给整个学校内网。

`tongle` 不重新造组网轮子，专门做组网前后的**听诊器**和**安全扳手**。

---

## 四条铁律

1. **默认只读**：v0.1 全部命令均为只读诊断；后续任何涉及本机修改的功能（v0.2 起）必须由用户显式加 `--apply` 参数，默认只预览将要改什么（dry-run）。
2. **改之前先备份**：每次修改本机配置前先保存 JSON 快照，`restore` 命令可一键完整还原。
3. **不碰学校的限制**：只做网络诊断与本机合规配置，**绝不提供**任何绕过校园网认证、计费或网络管控的功能与建议。
4. **不收集任何数据**：无任何遥测或后台上报。加 `--redact` 参数可一键隐去报告中的 IP、MAC、用户名与专属域名，放心贴到论坛或 Issue 求助。

> **联网透明说明**：运行 `diagnose` 时，为了检测 NAT 打洞难易度与 IPv6 连通性，程序会向公开 STUN 服务器（`stun.miwifi.com:3478`、`stun.chat.bilibili.com:3478`、`stun.qq.com:3478`、`stun.cloudflare.com:3478`）发送标准 STUN Binding 探测包，并向国内/教育网公共 IPv6 服务（`[2400:3200::1]:443`、`[2400:3200:baba::1]:443`、`[2402:f000:1:400::2]:443`）测试一次空 TCP 握手，不发送任何个人信息。

---

## 功能一览

### 第一版（v0.1 · 只读体检 · macOS + Windows）

| 命令 | 作用 | 核心判断依据 |
| :--- | :--- | :--- |
| `tongle` / `tongle diagnose` | 一键全身体检，输出中文大白话报告 | 网卡、默认网关、公网 IPv6 真连通、STUN 测 NAT 打洞难易与 UDP 通断、代理冲突、Tailscale 状态 |
| `tongle peer <对方IP>` | 判断两台同网设备是不是被学校隔离了 | 无特权触发 ARP，比对**对方 MAC 是否等于网关 MAC（网关代答拦截）**，配合 TCP 常用端口探测区分“被拦 / 没开服务 / 防火墙挡” |
| `tongle proxy-check` | 检查 Clash / sing-box 等代理会不会和组网冲突 | 向内核查询 `100.64.0.0/10` 及打洞公网端点的真实出口网卡，发现劫持直接生成可复制的排除配置 |
| `tongle tailscale` (`ts`) | 查看每台设备是直连还是绕中继 | 解析 `tailscale status --json` 与 `--ping`，识别“同在校园网却绕香港中继”等异常 |
| `tongle ui` | 启动本地浏览器可视化诊断界面 | 仅监听本机 `127.0.0.1`，动态 SVG 校园网链路拓扑图、一键脱敏切换、一键复制代理配置、内嵌 `peer` 隔离与 `ts --ping` 实测 |

常用全局参数：
- `--redact`：隐藏 IP、MAC、主机路径，生成适合发帖求助的脱敏报告
- `-v, --verbose`：显示每条结论底层的原始判断依据
- `--json`：输出带 `schema_version` 的结构化 JSON（供程序或后续各校 Wiki 汇总使用）
- `--html <文件>`：同步导出可离线打开的单文件交互式 HTML 报告（如 `tongle diagnose --redact --html report.html`）

### 第二版预告（v0.2 · Windows 远程桌面安全配置）

- `tongle rdp harden`：开启 RDP 与 NLA 身份验证，防火墙 3389 端口**仅放行 Tailscale 网卡上的 `100.64.0.0/10`**，杜绝校园网裸奔
- `tongle rdp tune`：开启 AVC444 / 硬件编码与 60 帧上限，提升高分屏流畅度
- `tongle rdp export`：生成适配 Mac / iPad Retina 屏幕的 `.rdp` 连接文件
- `tongle rdp restore`：按备份 JSON 一键还原全部修改

---

## 快速开始

### 下载即用
前往 Releases 下载对应系统的单文件压缩包：
- **Windows**：直接双击 `tongle.exe` 即可运行全身体检（跑完会停留等待回车，不会闪退）；也可在 PowerShell 中运行 `.\tongle.exe peer 10.x.x.x`。
- **macOS**：在终端运行 `./tongle` 或 `./tongle diagnose --redact`。

### 从源码构建（Go 1.22+）

```bash
git clone https://github.com/lllujohn/tongle.git
cd tongle

# 运行代码检查 + 全套单测 + 四平台交叉编译
make check

# 本地直接运行脱敏体检
go run ./cmd/tongle diagnose --redact -v
```

---

## 路线图

```text
v0.1 只读体检（Mac + Win） ──▶ v0.2 Windows RDP 加固/还原 ──▶ v0.3 各校实测数据汇总到 Wiki ──▶ v1.0 Wails 图形界面
```

---

## 架构与多模型协作开发指南

本项目采用**契约先行 + 纯函数判定**架构，所有平台命令解析与诊断规则均可离线单元测试：

- [AGENTS.md](AGENTS.md)：执行工程师 / AI 编码模型必读开发红线
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)：分层架构、数据流与契约文件说明
- [docs/RULES.md](docs/RULES.md)：校园网诊断规则知识库（全部 `Finding ID` 与触发条件）
- [docs/STYLE.md](docs/STYLE.md)：面向学生的中文大白话文案规范
- [docs/tasks/INDEX.md](docs/tasks/INDEX.md)：`T01`–`T10` 模块化任务卡与一键派单提示词

---

## 开源协议

[MIT License](LICENSE)
