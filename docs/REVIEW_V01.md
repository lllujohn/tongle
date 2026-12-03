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

## 四、供 Opus 裁决的「下一步更新方向」核心决策清单

1. **下一迭代主线优先级排序（选一或组合定序）**：
   - **路线 A（`v0.1.x` 补强与真机扫尾）**：在 Windows 11 真机实测刚上线的「双击直开 Web UI + `install.ps1` + 中文环境表现」；补齐 `platform_linux.go`（服务校园网台式机/实验室 Ubuntu 与 WSL）；增加一键复制 Markdown 求助摘要与 GitHub Issue 表单模板；评估补充 ZeroTier / EasyTier 冲突与连接检查。
   - **路线 B（启动 `v0.2` Windows RDP 安全加固）**：按 `docs/ROADMAP.md` 落地 `internal/change` 事务式变更引擎（`Read/Plan/Apply/Revert`、默认 dry-run、`%ProgramData%\tongle\backups\` 快照与失败回滚）及 `rdp harden/tune/export/restore`，解决“3389 要么全堵要么全校裸奔”。
   - **路线 C（提前推进 `v0.3` 高校实测 Wiki + GitHub Pages 官网）**：先利用 `v0.1.0` 上线窗口期落地“提交我校校园网 JSON 数据”Issue 模板、数据汇总脚本和免费 GitHub Pages 演示页，用真实样本反向驱动规则库与 `v0.2` 优先级。
2. **`v0.2` 系统修改能力与 Web UI 的权限隔离边界**：
   - 进入 `v0.2` 涉及注册表与防火墙变更后，`tongle ui` 应当**严格保持只读**（界面只展示 dry-run 预览与一键复制管理员命令行，真正 `--apply` 只在提权终端执行），还是允许带强确认的本地写接口？请给出明确架构边界与安全依据。
3. **长期桌面形态决策（单文件 `tongle ui` vs `v1.0` Wails 原生壳）**：
   - 当前单文件约 3.1–3.5 MB、零 CGO、四平台零门槛构建，且已承载完整交互 UI；`v1.0` 原计划引入 Wails 桌面套壳（将大幅增加二进制体积、WebView2/CGO 构建链及未签名软件的系统拦截摩擦）。建议保留、延后还是用更轻量的托盘/快捷方式方案替代？
4. **已知限制与技术债处理次序**：
   - ① Windows PowerShell `ConstrainedLanguage` / 老旧系统控制台编码兼容性；② Go 后端新增 `Finding` 时前端 `app.js` 英文翻译容易漏同步的问题（是否应由测试检查 `Finding ID` 覆盖率，或把结构化文案迁回 Go）；③ `v0.1.1` 发布前最低限度真机验证清单应当包含哪些项。

---

## 五、`2088c1c..babe3d9` 增量文件精确行号索引

- `internal/webui/server.go` (411L)：`NewServer` L55、`Handler` L76、`registerRoutes` L127、`handleIndex` L135、`withAPIAuth` L160、`handleDiagnose` L184、`handlePeer` L209、`handleTailscale` L246、`handleExportHTML` L268、`isAllowedOrigin` L316、`isLoopbackHost` L331、`setSecurityHeaders` L343、`OpenBrowser` L399。
- `internal/report/html.go` (137L)：`go:embed` L15-27、`WriteHTMLFromJSON` L71、`WriteLiveHTML` L88、`writeShell` L104、`safeJSONForScript` L117。
- `internal/cli/root.go` (278L)：`Execute` L93、`resolveLaunchArgs` L110、`pauseForEnter` L275；`internal/cli/commands.go` (182L)：`newUICmd` L115-170。
- `internal/report/ui/index.html` (235L)：页脚外链 `#foot-github` L209-226；`app.js` (2274L)：`I18N` L38-196、`cleanRedactedTokensEn` L257-267、`localizeFindingForEn` L513-738、`deriveModel` L740-1012、`renderReport` L1699、`apiPost` L2012、`wireControls` L2141–2274；`style.css` (1596L)。
- `scripts/install.sh` (97L)、`scripts/install.ps1` (72L)、`.github/workflows/release.yml` (105L)。
- *说明：`internal/platform/*`、`internal/checks/*`、`internal/redact/*`、`internal/tsapi/*` 自 `2088c1c` 起零改动，Round 1–3 已审阅放行，无需重复审查。*
