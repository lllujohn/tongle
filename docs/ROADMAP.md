# 路线图

```mermaid
flowchart LR
    A["v0.1 只读体检<br/>Mac + Win"] --> B["v0.2 Windows RDP<br/>加固 / 调优 / 还原 / 导出"]
    B --> C["v0.3 各校实测数据<br/>汇总到 Wiki"]
    C --> D["v1.0 Wails 图形界面"]
```

## v0.1 — 只读体检 + 一体化 Web UI（✅ v0.1.0 已发布）

| 周 | 里程碑 | 任务 |
|---|---|---|
| 第 1 周 | 平台层能跑：Mac/Win 都能拿到网关、路由、ARP | T00 采集真机数据（用户本人）、T01、T02、T08 |
| 第 2 周 | 四个检查项全部实现，单测覆盖 | T03、T04、T05、T06、T07 |
| 第 3 周 | 真机联调 + Web UI + 发布 | T09 发布流水线、T10 CLI 打磨、`tongle ui` & `--html` 双语界面、一键安装与 `v0.1.0` 发布 |

**已交付基线（`v0.1.0`）**：包含上述全链路 CLI 检查、本地回环一体化 Web UI（支持中英文切换、Windows 无参双击直开、单文件 `--html` 导出）、macOS `启动通了.command` 及两平台 SHA256 一键安装脚本。

**发布门槛**：在你的 Mac + 戴尔 Windows + 校园网（Wi-Fi / 有线各一次、Clash TUN 开/关各一次）组合下，
报告里没有 `not_implemented`，所有 Fail/Warn 都与实际情况一致。

## v0.2 — Windows RDP 加固（设计先行，v0.1 发布后开工）

### 统一的"变更引擎"（`internal/change`）

所有修改系统的功能共用一套机制，保证四条原则里的"默认只读、先预览、可还原"：

```go
type Change interface {
    ID() string                                  // "rdp.nla"
    Describe() string                            // "开启网络级身份验证（NLA）"
    Read(ctx) (State, error)                     // 读当前值（用于备份和预览）
    Plan(ctx, cur State) (want State, noop bool) // 计算目标值
    Apply(ctx, want State) error
    Revert(ctx, backup State) error
}
```

- 不加 `--apply` 时只打印"将要做的修改"表格（当前值 → 目标值）——**dry-run 是默认行为**；
- `--apply` 前检查管理员权限，先把所有 `Read()` 结果写入
  `%ProgramData%\tongle\backups\<时间>-<命令>.json`，写成功后才开始改；
- 任一步失败 → 自动按备份回滚已完成的步骤；
- `tongle rdp restore [备份文件]` 默认还原最近一次。

### 命令与修改项（具体注册表值需在 v0.2 任务中真机验证）

| 命令 | 修改项 |
|---|---|
| `rdp harden` | 开启远程桌面（`fDenyTSConnections=0`）；开启 NLA（`UserAuthentication=1`）；新建防火墙规则：TCP 3389 仅允许来源 `100.64.0.0/10` **且仅在 Tailscale 网卡上**（`-InterfaceAlias Tailscale`）；禁用系统自带的"远程桌面"宽松规则组 |
| `rdp tune` | 优先 AVC444、开启硬件编码（组策略对应注册表）；帧率上限 60（`DWMFRAMEINTERVAL=15`） |
| `rdp export` | 生成 `.rdp`：`full address` 用 MagicDNS 名，Retina 相关的 `desktopscalefactor`、`dynamic resolution`、`smart sizing` 等；**不写入密码** |
| `rdp restore` | 按备份还原 |

> [!WARNING]
> 只限来源 `100.64.0.0/10` 不够：如果学校本身就分配 100.64/10 地址（见 `netinfo.cgnat_conflict`），
> 校园网里的陌生人也能连 3389。所以规则必须同时绑定 Tailscale 网卡。

## v0.3 — 各校实测数据

- `tongle diagnose --json --redact` 的输出即提交格式（`schema_version` 保证兼容）；
- GitHub Issue 模板"提交我校数据"：学校、校区、网络类型（Wi-Fi/有线）、粘贴 JSON；
- 脚本把 Issue 汇总成 Wiki 表格：各校是否 AP 隔离、有无 IPv6、NAT 难易、UDP 是否通；
- 规则库 `docs/RULES.md` 根据新数据补充。

## v1.0 — 图形界面（可视化内核已在 v0.1 提前落地）

- **v0.1 已落地（零依赖单文件）**：`internal/report/ui/` 统一内嵌静态前端 + `tongle ui` 本地回环浏览器界面（仅监听 `127.0.0.1`、一次性随机 Token 防 CSRF、动态 SVG 链路拓扑图、一键脱敏视图与配置复制）+ `--html` 离线单文件交互报告；
- **v1.0 Wails 原生桌面套壳**：Go 后端直接复用 `engine.Run` 返回的 `Report` 结构，前端 100% 复用现有可视化页面，无需改动 engine/finding 契约——JSON 格式就是前后端接口。
