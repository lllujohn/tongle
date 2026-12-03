# tongle v0.1.0 发布复盘与下一步方向审阅手册（Opus Round 4）

> **给审阅模型（Opus）的 Round 4 硬约束**：
> 1. **先只读本文件**，严禁全盘遍历仓库，不要读 `*_test.go`、`testdata/`、已锁定契约文件，**也不要重审 Round 1–3 已放行且本轮未改动的文件**（`redact.go`、`netinfo/*`、`nat/*`、`proxy/*`、`peer/*`、`tailscale/*`、`platform/*`、`tsapi/*`、`.github/workflows/ci.yml`）。
> 2. 只针对「第三节 增量安全与工程质量抽查热点（仅 4 处，聚焦 `2088c1c..babe3d9`）」按给出的 `文件:行号` 局部抽查。
> 3. **双轨输出要求**：① 先对 `v0.1.0` 新增的 Web UI / HTML 导出 / 分发脚本给出工程质量与安全核验结论（按 **P0 / P1 / P2** 排序，仅写 `位置 → 问题本质 → 最小改法`，无隐患请明确写“无”）；② 再对「第四节 下一步更新方向决策清单」逐题给出明确裁决、迭代排序建议与下一里程碑最小验收边界。

---

## 一、v0.1.0 正式发布基线与演进闭环

- **公开仓库与版本**：`https://github.com/lllujohn/tongle`（已切换 `PUBLIC`，标签：`campus-network`、`tailscale`、`network-diagnostics`、`golang`、`macos`、`windows`、`nat-traversal`）；正式版 **`v0.1.0`**（tag 指向 `babe3d9`）已发布至 `https://github.com/lllujohn/tongle/releases/tag/v0.1.0`。
- **CI / Release 全绿**：`CI` Run `47088720967`（`Go 1.22`、`macos-latest`、`windows-latest`、`ubuntu-latest` 4/4 通过）与 `Release` Run `47088740283` 全绿；5 项发布资产（4 端静态压缩包 3.1–3.5 MB + `checksums.txt`）已上传，且 `install.sh`、`install.ps1`、`releases/latest` API 实测均为 HTTP 200。
- **架构红线坚守**：6 个锁定契约包（`finding/`、`engine/`、`platform.go`、`netx/`、`sysexec/`、`tsapi.go`）零改动；零新增第三方 Go 依赖（仅 `cobra` + `mousetrap`，`CGO_ENABLED=0`）；v0.1 全量只读、零遥测、本地回环运行（无服务器/域名依赖）。
- **版本提交线**：`91a90d8`（Round 1）→ `b3b9d7b`（Round 2）→ `2088c1c`（Round 3）→ `3ed98a3..0273487`（内嵌 Web UI 与 `--html`、Obsidian 五层等轴测交互台、无轨迹流星背景、嵌入式 WebP Logo、克制产品文案与全站 ZH/EN 实时切换）→ `a166b20`（页脚 GitHub 主页外链、Windows 无参双击直开 Web UI、SHA256 一键安装脚本、`启动通了.command`、精简 `README.md`）→ `babe3d9`（修复 `release.yml` YAML 缩进并打 `v0.1.0` 发布）。

---

## 二、`2088c1c..babe3d9` 增量能力总览

| 模块 | 文件与规模 | 核心职责与已验证范围 |
| :--- | :--- | :--- |
| **本地回环 Web UI** | `internal/webui/server.go` (411L) + `server_test.go` (217L) | 仅绑 `127.0.0.1`、32B 随机 Token、Host/Origin 校验、CSP 隔离；提供 `/api/{diagnose,peer,tailscale,export-html}` |
| **离线 HTML 与嵌入** | `internal/report/html.go` (137L) + `html_test.go` (85L) | `//go:embed ui/*` 打包单文件（含 12.7 KB `logo.webp` data URI），静态 `--html` 与实时导出共用壳页 |
| **双语交互前端** | `internal/report/ui/{index.html,style.css,app.js}` (235L / 1596L / 2274L) | 无构建零依赖；暗/亮双主题、中英文实时切换（45+ `Finding.ID` 本地化）、1440×900 与 390×844 浏览器实测零报错 |
| **一步启动与分发** | `internal/cli/{root,commands}.go`、`scripts/install.{sh,ps1}`、`.github/workflows/release.yml` | Windows 资源管理器无参双击直开 `tongle ui`；macOS `启动通了.command`；两平台 SHA256 一键安装脚本 |

---

## 三、Opus 增量安全与工程质量抽查热点（仅 4 处）

1. **本地回环 Web UI 安全边界（`internal/webui/server.go:76-85, 135-177, 268-291, 316-348, 399-411`）**：
   - 核查 `isLoopbackHost` 防 DNS Rebinding、`withAPIAuth` 随机 32B Token + `ConstantTimeCompare`、`isAllowedOrigin` 端口一致校验、严格 CSP（`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'`）、`/api/export-html` 2MB 体积上限，以及 `OpenBrowser` 仅放行 `http://127.0.0.1:` 前缀是否存在绕过或 CSRF 风险。
2. **单文件 HTML XSS 防护与双语脱敏一致性（`internal/report/html.go:69-137`、`internal/report/ui/app.js:257-267, 513-738`）**：
   - 核查 `writeShell`（`strings.NewReplacer` 单次非递归替换）+ `safeJSONForScript` 转义 `<`/`>`/`&`/`\u2028`/`\u2029` 是否足以阻断恶意主机名/SSID/路径引起的脚本注入。
   - 核查 `localizeFindingForEn` 在 `--redact` 开启与关闭两种状态下，是否完整覆盖关键 `Finding.ID`、保留代码修复块原文（Clash/sing-box YAML/JSON 不被翻译误改），且动态拼接前是否严格经由 `esc()`。
3. **启动分发与安装脚本供应链安全（`internal/cli/root.go:93-115, 275-278`、`scripts/install.sh:1-97`、`scripts/install.ps1:1-72`、`.github/workflows/release.yml:40-68`）**：
   - 核查 `resolveLaunchArgs`：Windows 无参双击进 `ui`（异常退出时 `pauseForEnter`），终端调用仍保持 CLI 默认行为，是否会影响批处理/管道脚本。
   - 核查 `install.sh` 与 `install.ps1` 的 HTTPS 下载、强制 `checksums.txt` SHA256 校验失败中止、临时目录清理、`sed` 提取 `tag_name` 在 GitHub API 限流/异常响应下的容错，以及无 Homebrew 的 Intel/ARM Mac、`PATH` 未含 `~/.local/bin` 时的引导准确性。
4. **前端单文件体量与可扩展性（`internal/report/ui/app.js` 2274L、`style.css` 1596L）**：
   - 当前为保持零 Node/打包链路，Canvas 动效 + SVG 等轴测栈 + 英文 `Finding.ID` 映射全部位于 `app.js`。需评估当前是否在 v0.2 前就拆分（如多文件 `embed` 拼接），还是维持单文件直到新增检查项时再切分。

---

## 四、全网竞品摸底结论、差异化新定位与供 Opus 审定的决策清单

### 4.1 竞品红海（明确避开，绝不重复造轮子）
- **已摸底现有工具**：`moonlight-stream/Internet-Hosting-Tool`（仅 Win 传统 UPnP 映射，不懂组网与代理）、`AlkaidLab/foundation-sunshine` / `SunshineMiaomiaoTool`（仅管宿主内部与分辨率）、`FoggyBytes/StreamTweak`（仅修 2.5G 网卡协商）、`tailscale netcheck` / `easytier-cli` / `NatTypeTester`（各管单工具孤岛状态）、`iperf3` / `Trippy`（高门槛无修复处方）。
- **结论**：单纯做 NAT 检测、测速套壳或 Sunshine 宿主辅助插件均已同质化，**坚决不做**。

### 4.2 全网真实空白与推荐新定位（破圈方案）
- **核心判断**：海外工具默认无常驻代理且具备标准家宽；国内/亚太高频痛点在于 **「代理（Clash/Mihomo/sing-box TUN + Fake-IP）× 异地组网（Tailscale / EasyTier / ZeroTier）× 远控串流（Moonlight 多端口 UDP / RDP Shortpath / Parsec `-6023`）× 苛刻内网（AP 二层隔离 / CGNAT / Windows 公用网防火墙）」四层叠装打架**，目前全网仅靠博客手敲命令排查，**尚无一键跨层冲突裁判工具**。
- **新定位提案**：从“仅限校园网”升级为 **「跨设备远控与串流直连的跨层冲突裁判」**（校园网保留为最高难度标杆场景），主打 **3 个独家抓手**：
  1. **跨层冲突裁判 + 精确处方签**：在现有路由抢占检测上，补齐 **Clash/sing-box `Fake-IP (198.18.0.0/15)` 污染组网域名（`*.ts.net` 等）检测**、**EasyTier / ZeroTier 虚拟网卡与自定义网段识别**、**Windows 将组网网卡误判为“公用网络”拦截串流 UDP 端口检测**，直接输出填好本机真实网卡名/网段的 `fake-ip-filter` + 路由排除 + 防火墙修复片段。
  2. **串流协议预设 + 免装 `iperf3` 的双端隧道体检**：① 单端实测台增加 `Moonlight/Sunshine`（TCP 47984/47989/48010 + UDP 47998–48010）、`Windows RDP`（TCP/UDP 3389 Shortpath）、`RustDesk/Parsec` 场景预设与本机宿主只读自检；② 评估新增轻量双端对测（被控端 `tongle listen --once` 临时开启 60s 自动退出），3 秒实测**隧道真实 DF-MTU 不分片上限（揪出组网套串流大包黑屏的 MTU 黑洞）+ 60fps 突发帧 UDP 抖动/丢包**，直接给出推荐码率与 MTU。
  3. **社区「标准脱敏求助体检单」**：依托单文件零安装 + 默认隐私脱敏 + 单文件 HTML / Markdown 摘要导出，成为组网与串流社区排障求助标准件。

### 4.3 请 Opus 严格审视并拍板的 4 个问题
1. **定位与 MVP 裁剪**：上述竞品判断与三大抓手是否存在伪需求、遗漏竞品或过重设计？`v0.2` 首个里程碑应保留哪几项作为最小闭环、砍掉或延后哪几项？
2. **双端探针技术与安全可行性**：若做 `tongle listen --once` 测隧道 DF-MTU 与突发帧抖动，在 Go 无 CGO 跨平台实现（macOS/Windows/Linux 下 DF 位设置或二分载荷探测）及安全边界（仅绑虚拟组网网卡 IP / 一次性短口令 / 60s 自动销毁 / 防反射放大）上有哪些硬坑与推荐设计？
3. **写操作隔离与桌面形态裁决**：① 后续 `internal/change` 修复引擎是否应坚持 **Web UI 永久只读**（仅做 dry-run 对比预览 + 复制管理员 CLI 命令，不在 HTTP 端口暴露提权写接口）？② 鉴于当前 ~3.2 MB 单文件 `tongle ui` 已足够成熟，是否确认**放弃原 `v1.0` Wails 套壳计划**？
4. **工程债与跨平台排期**：Windows 11 真机回归（验证 `v0.1.0` 新增双击直开 UI 与 `install.ps1`）、补齐 `platform_linux.go`（服务 Ubuntu / NAS / SteamOS）、以及前端 `app.js` 按 `Finding.ID` 维护英文翻译的同步机制，应如何排入 `v0.1.1` 与 `v0.2`？

---

## 五、`2088c1c..babe3d9` 增量文件精确行号索引

- `internal/webui/server.go` (411L)：`NewServer` L55、`Handler` L76、`registerRoutes` L127、`handleIndex` L135、`withAPIAuth` L160、`handleDiagnose` L184、`handlePeer` L209、`handleTailscale` L246、`handleExportHTML` L268、`isAllowedOrigin` L316、`isLoopbackHost` L331、`setSecurityHeaders` L343、`OpenBrowser` L399。
- `internal/report/html.go` (137L)：`go:embed` L15-27、`WriteHTMLFromJSON` L71、`WriteLiveHTML` L88、`writeShell` L104、`safeJSONForScript` L117。
- `internal/cli/root.go` (278L)：`Execute` L93、`resolveLaunchArgs` L110、`pauseForEnter` L275；`internal/cli/commands.go` (182L)：`newUICmd` L115-170。
- `internal/report/ui/index.html` (235L)：页脚外链 `#foot-github` L209-226；`app.js` (2274L)：`I18N` L38-196、`cleanRedactedTokensEn` L257-267、`localizeFindingForEn` L513-738、`deriveModel` L740-1012、`renderReport` L1699、`apiPost` L2012、`wireControls` L2141–2274；`style.css` (1596L)。
- `scripts/install.sh` (97L)、`scripts/install.ps1` (72L)、`.github/workflows/release.yml` (105L)。
- *说明：`internal/platform/*`、`internal/checks/*`、`internal/redact/*`、`internal/tsapi/*` 自 `2088c1c` 起零改动，Round 1–3 已审阅放行，无需重复审查。*
