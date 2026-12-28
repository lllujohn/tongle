# 通了（tongle）

> **“同连校园网，为什么 Mac / iPad 就是连不上 Windows 远程桌面？为什么 Moonlight 能配对、一开串流就黑屏？”**
>
> **通了（`tongle`）** 是**多设备远控与串流直连的跨层冲突裁判**：从物理网卡、网关、代理 TUN、组网虚拟网卡一路判到本机远控 / 串流宿主，覆盖校园网、合租内网、办公 / 酒店 Wi-Fi、掌机 / 平板异地串流等真实场景，原生支持 **Windows + macOS + Linux**。单文件零依赖，打开即用，直接给出排查结论与可复制处方。

---

## 一步启动（推荐可视化一体化界面）

无需配置运行环境，无需记忆子命令——所有体检与实测能力都已集成在同一个本机浏览器界面中：

### Windows（零命令）
- **最简方式**：前往 [Releases](https://github.com/lllujohn/tongle/releases) 下载 `tongle_*_windows_amd64.zip`（骁龙 ARM 选 `arm64`），解压后直接**双击 `tongle.exe`**，程序会自动在浏览器打开可视化诊断台。
- **或 PowerShell 一行安装并启动**：
  ```powershell
  irm https://raw.githubusercontent.com/lllujohn/tongle/main/scripts/install.ps1 | iex; tongle ui
  ```

### macOS（一行命令，自动识别 M 芯片 / Intel）
- **最简方式**（终端复制粘贴，自动下载、校验 SHA256、安装并打开浏览器界面，无 Gatekeeper 拦截）：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/lllujohn/tongle/main/scripts/install.sh | sh -s -- --ui
  ```
- **或手动下载**：前往 [Releases](https://github.com/lllujohn/tongle/releases) 下载对应芯片压缩包，解压后打开其中的 **`启动通了.command`**。

### Linux（实验室服务器 / 飞牛 NAS / SteamOS，一行安装）
- **一键安装并启动**（自动识别 x86_64 / ARM64，自动校验 SHA256）：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/lllujohn/tongle/main/scripts/install.sh | sh -s -- --ui
  ```
- **或手动下载**：Release 中的 `tongle_*_linux_amd64.tar.gz` / `tongle_*_linux_arm64.tar.gz` 解压后运行 `./tongle ui`。

---

## 打开页面后做什么？

1. **自动完成跨层体检**：打开浏览器后自动在 1 秒内并发扫描 **L1 网卡出口与公网 IPv6 → L2 校园 / 内网网关 → L3 代理 TUN 分流 → L4 NAT 穿透锥体 → L5 Tailscale / EasyTier / ZeroTier / WireGuard 组网 → L6 本机远控与串流宿主**，首页直接给出结论（支持顶部一键切换中文 / English、暗底 / 亮底）。
2. **同一界面按需实测与修复**：
   - 想验证宿舍 / 实验室两台设备是否被隔离？在实测台填入对方局域网 IP 点 **「测这台」**，并用 **一键协议预设** 选择 Moonlight / RDP / RustDesk / Parsec / SSH，自动换算端口组。
   - 想确认 Tailscale 是直连还是绕香港中继？点 **「发包实测延迟」**。
   - 发现 Clash / Mihomo / sing-box 接管了 `100.64.0.0/10` 或 ZeroTier / EasyTier 网段？直接点 **「复制配置」** 粘贴即可。
   - 想知道这台电脑能不能当串流主机？页面会列出 Sunshine / Apollo、RDP、VNC、RustDesk 的就绪度与暴露风险。
3. **一键脱敏分享求助**：默认开启隐私脱敏（自动隐藏 IP、MAC、主机名），可一键 **「导出网页」**（生成单文件离线报告）或 **「复制 JSON」** 发到论坛 / Issue 求助。

---

## 它解决哪些高频问题？

- **同网段设备 / 串流主机被隔离（Proxy ARP）**：连着同一个校园 Wi-Fi 却连不上，自动比对对端 MAC 与网关 MAC，一秒识别网关代答拦截。
- **多组网与代理 TUN 冲突**：查内核真实路由表，识别 Clash / Mihomo / sing-box 是否吞掉了 Tailscale、EasyTier、ZeroTier、WireGuard 的虚拟网段，并给出动态排除处方（`route-exclude-address` / `IP-CIDR,DIRECT`）。
- **串流场景预设与半通状态**：`--profile moonlight|rdp|rustdesk|parsec|ssh` 直达对应端口组；当 Sunshine 配对端口通、48010 串流会话端口不通时，直接指出“能配对、一开就黑屏”的根因。
- **本机远控 / 串流宿主自检**：`tongle stream` 只读探测 Sunshine / Apollo、RDP、VNC、RustDesk、SSH 就绪度，提示是否已有组网虚拟网卡保护，避免在校园网 / 公共 Wi-Fi 直接暴露 3389。
- **真假直连、DERP 雷达与物理网卡绕过 STUN**：多台公共 STUN 实测 UDP 出站与锥体类型——开着代理 TUN 时优先绑定物理默认网卡（`IP_BOUND_IF` / `IP_UNICAST_IF` / `SO_BINDTODEVICE`）+ 直连 DNS `A` 实测真实 NAT，并在全阻断时做只读 Captive Portal 认证检测；配合 `tailscale --ping --netcheck` 绘出最近 DERP 中继延迟雷达，并识别“代理套 DERP”双层隧道。
- **零隐私读取配置审计与最小覆写导出**：结构化检查 Clash Verge Rev / mihomo / sing-box 的排除字段（绝不读取节点、订阅或密钥），通过 `tongle proxy-check --print-override` 或 Web UI 一键导出最小 Merge YAML / sing-box JSON 覆写片段。
- **公网 IPv6 真连通验证**：区分“仅分配了地址但出不去”与“公网 IPv6 真实可直连”。

---

## 四条安全与隐私原则

1. **默认只读**：所有诊断检查与 Web UI 均为只读操作；修改本机防火墙/网卡类别仅支持在命令行显式运行 `tongle fix apply <action-id>`（执行前自动保存 JSON 快照，失败自动回滚，可用 `tongle fix restore --last` 一键还原）。
2. **仅本机回环**：可视化服务严格绑定 `127.0.0.1` + 一次性随机令牌，局域网其他设备无法访问，且永久不提供写入接口。
3. **不碰校园网管控**：只做网络诊断与本机合规配置，不提供任何绕过校园认证或计费的功能。
4. **零遥测与一键脱敏**：无任何数据上报或埋点；页面与 CLI 均支持 `--redact` 隐藏全部个人网络标识。

<details>
<summary>联网透明说明（点击展开查看探测目标清单）</summary>

运行体检时，为准确判断 NAT 穿透类型与公网 IPv6 连通性，仅会发起以下只读探测，不附带任何个人信息：
- 公共 STUN Binding 探测：`stun.miwifi.com:3478`、`stun.chat.bilibili.com:3478`、`stun.qq.com:3478`、`stun.cloudflare.com:3478`
- 国内/教育网公共 IPv6 TCP 握手测试：`[2400:3200::1]:443`、`[2400:3200:baba::1]:443`、`[2402:f000:1:400::2]:443`

</details>

---

## 命令行模式与源码运行

习惯终端操作或脚本集成时，同一个单文件也支持完整 CLI 子命令：

| 命令 | 作用 |
| :--- | :--- |
| `tongle ui` | 启动本地浏览器一体化诊断台（推荐，永久只读预览，集成全部检测与双端探针） |
| `tongle` / `tongle diagnose` | 终端一键全身体检（网卡、防火墙、代理冲突、NAT、Tailscale、其他组网、串流宿主） |
| `tongle firewall` | 检查本机防火墙状态、网卡网络类别与远控/串流端口入站策略（只读） |
| `tongle peer <对方IP>` | 检测同网段两台设备是否被校园网二层隔离（支持 `--ports 3389,22`） |
| `tongle peer <对方IP> --profile moonlight` | 按远控 / 串流协议预设探测端口；可选 `moonlight`、`rdp`、`rustdesk`、`parsec`、`ssh` |
| `tongle proxy-check` | 检查代理软件 TUN 路由、DNS fake-ip 与本地排除规则结构（支持 `--print-override [--override-format clash-script\|clash-verge\|sing-box]` 导出最小覆写配置） |
| `tongle tailscale`（或 `tongle ts --ping --netcheck`） | 查看各节点直连/中继状态、实测真实往返延迟，并生成 DERP 中继延迟雷达（告警“代理套 DERP”） |
| `tongle mesh` | 检查 EasyTier / ZeroTier / WireGuard 异地组网状态（只读） |
| `tongle stream` | 检查本机 Sunshine / RDP / VNC / RustDesk / SSH 宿主就绪度与暴露风险 |
| `tongle listen` | 启动带一次性口令与 Cookie 防放大的临时 UDP 串流探针服务端（4MB 缓冲，默认 90s 自动退出） |
| `tongle bench <IP:端口#口令>` | 向对端 `tongle listen` 发起双向 DF-MTU 与 60fps 突发抖动实测（`--direction downlink\|uplink`，默认 `downlink`），输出串流处方 |
| `tongle fix preview` | 100% 只读预览针对当前系统的组网安全加固计划与命令（`tongle fix` 默认执行此子命令） |
| `tongle fix apply <action-id>` | 显式确认后应用加固计划（执行前原子保存快照，中途失败自动回滚） |
| `tongle fix snapshots` / `tongle fix restore --last` | 查看已保存的加固快照，或按最近/指定快照 ID 一键回滚 |
| `tongle diff <before.json> <after.json>` | 对比改前/改后两份 JSON 报告差异（支持 `--md` Markdown 与 `--json` 输出） |

<details>
<summary>常用全局参数 & 从源码构建（Go 1.22+）</summary>

**全局参数**：
- `--redact`：隐藏 IP、MAC、主机名，适合发帖求助
- `-v, --verbose`：显示每条结论底层的原始判断依据
- `--html report.html`：同步导出可离线打开的单文件交互式 HTML 报告
- `--json` / `-o <文件>`：输出带 `schema_version` 的结构化 JSON 或写入文件

**从源码运行**：
```bash
git clone https://github.com/lllujohn/tongle.git
cd tongle

# 一键编译并打开可视化诊断台
make ui

# 或运行完整质量门禁（fmt + 三平台 vet + 单测 + 六端静态编译）
make check
```

</details>

---

## 三阶段演进路线图

```text
v0.2（已落地）
  多组网 × 多串流跨层冲突裁判 + Linux 原生支持 + 一键脱敏求助摘要
      │
      ▼
v0.3（已落地）
  双端 90s 带认证临时 UDP 探针：tongle listen / tongle bench
  实测组网隧道 DF-MTU 分片黑洞与 60fps 视频突发帧 UDP 抖动
  换算最佳串流码率与 Sunshine Packet Size 处方
      │
      ▼
v1.0（已发布，最新 v1.0.2）
  物理网卡绕过 TUN 的 STUN + 只读 Captive Portal 探测
  双向 60fps UDP 探针（downlink/uplink，4MB 缓冲 + Cookie 防放大）
  DERP 延迟雷达（--netcheck）+ 零隐私代理配置审计与 Script.js 无损扩展脚本 / 覆写导出
  internal/checks/{firewall,mesh} + internal/diff + 事务式加固预览与回滚
  Web UI 永久保持只读 dry-run 预览
```

- **v0.2（已落地）**：多组网 × 多串流跨层冲突裁判 + Linux 原生支持 + 一键脱敏求助摘要。
- **v0.3（已落地）**：双端 90s 带认证临时 UDP 探针（`tongle listen` / `tongle bench`），实测 DF-MTU 分片黑洞与 60fps 视频突发帧抖动，输出串流处方。
- **v1.0.0（已发布）**：物理网卡绕过代理 TUN 的 STUN 与只读 Captive Portal 检测、Cookie 防放大双向 60fps UDP 探针（`--direction downlink|uplink`）、Tailscale DERP 延迟雷达与“代理套 DERP”告警、零隐私代理配置审计与最小覆写导出（`--print-override` / `/api/proxy/override`），以及 `firewall` / `mesh` 深度检查、`tongle diff`、`internal/change` 事务式加固预览与快照回滚（Web UI 永久保持只读预览）。
- **v1.0.1（已发布）**：新增 Web UI 零 IO 脱敏/原值瞬时切换（`/api/report/view` 内存缓存 + 固定宽度玻璃控件）、无损追加式 Clash Verge `Script.js` 扩展脚本导出（`--override-format clash-script`）、macOS `IPNExtension`/`Tailscale`/`Moonlight` 进程直连规则，以及自定义 `fake-ip-range`（如 `28.0.0.0/8`）劫持识别。
- **v1.0.2（已发布）**：Clash Verge `Script.js` 补充国内 DoH `nameserver-policy` 防 fake-ip 回流，统一 CLI / Web UI 跨平台进程直连与无损覆写指引。

- [架构说明](docs/ARCHITECTURE.md) · [诊断规则库](docs/RULES.md) · [文案规范](docs/STYLE.md) · [路线图](docs/ROADMAP.md)
- 作者主页：[github.com/lllujohn](https://github.com/lllujohn) · 开源协议：[MIT License](LICENSE)