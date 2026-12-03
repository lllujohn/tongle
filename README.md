# 通了（tongle）

> **“同连校园网，为什么 Mac / iPad 就是连不上 Windows 远程桌面？”**
>
> **通了（`tongle`）** 是一款专为高校多设备互联打造的**单文件零依赖网络诊断台**（支持 macOS 与 Windows）。打开即用，一站集成五层链路体检、同网段隔离实测、代理分流冲突定位与 Tailscale 延迟测速，直接给出排查结论与可复制配置。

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

---

## 打开页面后做什么？

1. **自动完成全链路体检**：打开浏览器后自动在 1 秒内并发扫描 **L1 网卡出口与公网 IPv6 → L2 校园网关 → L3 代理 TUN 分流 → L4 NAT 穿透锥体 → L5 Tailscale 组网**，首页直接给出结论（支持顶部一键切换中文 / English、暗底 / 亮底）。
2. **同一界面按需实测与修复**：
   - 想验证宿舍/实验室两台设备是否被隔离？在实测台填入对方局域网 IP 点 **「测这台」**。
   - 想确认 Tailscale 是直连还是绕香港中继？点 **「发包实测延迟」**。
   - 发现 Clash / Mihomo / sing-box 接管了 `100.64.0.0/10`？直接点 **「复制配置」** 粘贴即可。
3. **一键脱敏分享求助**：默认开启隐私脱敏（自动隐藏 IP、MAC、主机名），可一键 **「导出网页」**（生成单文件离线报告）或 **「复制 JSON」** 发到论坛/Issue 求助。

---

## 它解决哪些校园网高频问题？

- **同网段设备隔离（Proxy ARP）**：连着同一个校园 Wi-Fi 却连不上，自动比对对端 MAC 与网关 MAC，一秒识别网关代答拦截。
- **代理 TUN 与组网冲突**：查内核真实路由表，识别 Clash / Mihomo / sing-box 的拆分路由是否吞掉了 Tailscale 虚拟网段，并生成可复制排除配置。
- **真假直连与 NAT 穿透判断**：多台公共 STUN 实测 UDP 出站与锥体类型，并结合 `tailscale status` / `--ping` 揪出“同校却绕远路中继”的瓶颈。
- **公网 IPv6 真连通验证**：区分“仅分配了地址但出不去”与“公网 IPv6 真实可直连”。

---

## 四条安全与隐私原则

1. **默认只读**：v0.1 全部检测均为只读诊断，不修改任何系统设置（后续 v0.2 涉及本机配置变更将默认 dry-run，显式 `--apply` 才执行且先自动备份）。
2. **仅本机回环**：可视化服务严格绑定 `127.0.0.1` + 一次性随机令牌，局域网其他设备无法访问。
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
| `tongle ui` | 启动本地浏览器一体化诊断台（推荐，集成全部功能） |
| `tongle` / `tongle diagnose` | 终端一键全身体检，输出大白话文本报告 |
| `tongle peer <对方IP>` | 检测同网段两台设备是否被校园网二层隔离（支持 `--ports 3389,22`） |
| `tongle proxy-check` | 检查代理软件 TUN 路由是否与 Tailscale 冲突 |
| `tongle tailscale`（或 `tongle ts --ping`） | 查看各节点直连/中继状态并实测真实往返延迟 |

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

# 或运行完整质量门禁（fmt + 跨平台 vet + 单测 + 四端静态编译）
make check
```

</details>

---

## 路线图与开发文档

```text
v0.1 只读体检 + 一体化 Web 诊断台（Mac + Win） ──▶ v0.2 Windows RDP 安全加固与一键还原 ──▶ v0.3 各校实测数据汇总 Wiki
```

- [AGENTS.md](AGENTS.md) · [架构说明](docs/ARCHITECTURE.md) · [诊断规则库](docs/RULES.md) · [文案规范](docs/STYLE.md) · [任务清单](docs/tasks/INDEX.md)
- 作者主页：[github.com/lllujohn](https://github.com/lllujohn) · 开源协议：[MIT License](LICENSE)
