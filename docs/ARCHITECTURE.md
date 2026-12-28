# 架构说明

## 一句话

`tongle` = **采集事实（platform）→ 纯函数判断（checks/*/Analyze）→ 渲染报告（report）**。
每一层都可以单独测试，各任务通过固定接口并行开发。

## 目录结构

```
tongle/
├── cmd/tongle/main.go            入口，只调用 cli.Execute()
├── internal/
│   ├── cli/                      命令行：参数解析、组装检查项、输出、退出码（T10 打磨）
│   ├── engine/        【契约】   Check 接口、并发运行、Report/JSON 格式
│   ├── finding/       【契约】   一条结论的结构：ID/级别/标题/说明/怎么办/依据
│   ├── netx/          【契约】   地址分类、MAC 解析等纯函数
│   ├── sysexec/       【契约】   外部命令执行器 + Fake（测试回放）
│   ├── platform/                 系统差异层
│   │   ├── platform.go 【契约】  Platform 接口和数据类型
│   │   ├── common.go             跨平台网卡列表、类型猜测、Tailscale 查找
│   │   ├── fake.go               测试用 Fake
│   │   ├── platform_darwin.go    macOS 实现（T01）
│   │   ├── parse_macos.go        macOS 输出解析（T01，无编译条件）
│   │   ├── platform_windows.go   Windows 实现（T02）
│   │   ├── parse_win.go          Windows JSON 解析（T02，无编译条件）
│   │   ├── platform_other.go     Linux 等：仅供开发编译
│   │   └── testdata/{darwin,windows}/   真实命令输出（已脱敏）
│   ├── checks/
│   │   ├── netinfo/              网络基础
│   │   ├── firewall/             本机防火墙、网卡网络类别与入站策略冲突
│   │   ├── nat/                  STUN：物理网卡绕过代理 TUN（IP_BOUND_IF/IP_UNICAST_IF/SO_BINDTODEVICE）+ 直连 DNS A + Captive Portal 探测
│   │   ├── peer/                 设备隔离：ARP 代答 + TCP 探测
│   │   ├── proxy/                代理 TUN 与组网路由/DNS fake-ip 冲突 + 零隐私读取配置结构审计
│   │   ├── tailscale/            Tailscale 直连/中继/延迟 + DERP 雷达（--netcheck）+ 代理套 DERP 告警
│   │   ├── mesh/                 EasyTier / ZeroTier / WireGuard 异地组网
│   │   └── stream/               本机远控与串流宿主服务自检
│   ├── meshapi/                  EasyTier / ZeroTier CLI 只读解析封装
│   ├── proxycfg/                 Clash Verge Rev / mihomo / sing-box 规则结构审计与最小覆写导出（不读节点/密钥）
│   ├── probe/                    双端 90s 带认证 Cookie 防放大双向 UDP 探针（4MB 缓冲，downlink/uplink）与串流处方
│   ├── change/                   事务化加固预览（只读）、JSON 快照与回滚引擎
│   ├── diff/                     改前/改后两份 JSON 报告差异对比与渲染
│   ├── report/                   文本（中文）/ JSON / 单文件交互式 HTML 渲染（含 go:embed 前端）
│   ├── webui/                    仅监听 127.0.0.1 的本地只读 Web UI（tongle ui，零外部依赖）
│   ├── redact/                   脱敏（基础版已实现，T08 扩展）
│   └── version/                  版本号（-ldflags 注入）
├── docs/
│   ├── ARCHITECTURE.md           本文件
│   ├── RULES.md                  诊断规则知识库（项目的核心资产）
│   ├── STYLE.md                  文案规范
│   ├── ROADMAP.md                路线图 + v0.2 设计
│   └── tasks/                    任务卡 + 变更申请
├── scripts/                      一键安装脚本（install.sh / install.ps1）与真机数据采集脚本（生成 fixtures 原料）
├── AGENTS.md                     执行模型总规则
└── Makefile
```

## 数据流

```mermaid
flowchart LR
    CLI["cli：解析参数"] --> ENG["engine.Run：并发 + 超时 + 防崩溃"]
    CLI --> PROBE["probe：listen / bench"]
    CLI --> CHANGE["change：fix preview / apply / restore"]
    CLI --> DIFF["diff：改前/改后报告对比"]
    ENG --> C1["checks/netinfo"]
    ENG --> C2["checks/firewall"]
    ENG --> C3["checks/nat"]
    ENG --> C4["checks/peer"]
    ENG --> C5["checks/proxy"]
    ENG --> C6["checks/tailscale"]
    ENG --> C7["checks/mesh"]
    ENG --> C8["checks/stream"]
    C1 & C2 & C4 & C5 & C7 & C8 --> PLAT["platform.Platform"]
    C2 & C6 & C7 --> EXEC["sysexec.Runner"]
    C7 --> MESHAPI["meshapi"]
    PLAT --> EXEC
    C3 --> NET["UDP 直接发包（STUN）"]
    CHANGE --> EXEC
    ENG --> REP["engine.Report"]
    REP --> TXT["report.WriteText"]
    REP --> JSON["report.WriteJSON"]
    JSON --> DIFF
    JSON --> RED["redact（--redact 时，仅脱敏 JSON/文本）"]
    TXT --> RED
    RED --> OUT["stdout / -o 文件"]
    RED --> HTML["report.WriteHTMLFromJSON（--html 单文件报告）"]
    RED --> WEB["webui（127.0.0.1 本地只读预览与诊断台）"]
```

## 检查项的标准写法

```go
type Facts struct { ... }                    // Analyze 需要的全部原始事实

func (c *Check) Run(ctx, env) []finding.Finding {
    var f Facts
    f.X, f.XErr = env.Platform.Something(ctx)  // 只采集，出错也装进 Facts
    return Analyze(f)                          // 或 Analyze(c.cfg, f)
}

func Analyze(f Facts) []finding.Finding { ... } // 纯函数：所有判断逻辑都在这，100% 单测覆盖
```

- **错误不是异常**：采集失败要变成结论（Skip/Warn），而不是让整个程序退出。
- `platform.ErrNotImplemented` → Skip；`ErrUnsupported` → 静默跳过或 Skip；其他错误 → Warn 并附上错误原文作为依据。
- 检查项之间**互不调用**。需要共享的判断（例如"这块网卡是不是代理 TUN"）放到 `platform/common.go` 或 `netx`，由总工审核。
- 如果某个检查需要外部网络（STUN、IPv6 连通性），把"发包"抽成小接口注入，测试用假实现。

## 契约文件变更流程

1. 在 `docs/tasks/CHANGE_REQUESTS.md` 追加：想改什么、为什么、影响哪些任务；
2. 总工批准后由总工（或指定任务）统一修改，并同步更新所有受影响的任务卡；
3. 改了 JSON 字段 → `engine.SchemaVersion` + 1。

## 退出码

| 码 | 含义 |
|---|---|
| 0 | 没发现问题（可能有提醒） |
| 1 | 至少有一个 Fail |
| 2 | 用法错误或程序内部错误 |

## 关键设计决策（附理由）

| 决策 | 理由 |
|---|---|
| 判断"去某 IP 走哪块网卡"用 `RouteTo`（`route get` / `Find-NetRoute`），不自己读路由表 | 系统按最长前缀匹配，还有策略路由、接口作用域路由（ifscope）等细节，自己猜容易错 |
| NAT 只分"容易打洞 / 难打洞 / UDP 不通"，不分 Full Cone 等四类 | 公网 STUN 服务器基本不支持 RFC 3489 的 CHANGE-REQUEST；Tailscale netcheck 也只看映射是否随目的地变化 |
| STUN 测量前先检查流量是否被代理 TUN 接管 | 开着 Clash TUN 时，先尝试绑定物理默认网卡（`IP_BOUND_IF` / `IP_UNICAST_IF` / `SO_BINDTODEVICE`）+ 直连 DNS `A` 查询绕过代理实测真实 NAT；无法绕过时明确提示测得的是代理出口，仅在解析失败或全无回应时执行只读 Captive Portal 探测 |
| 代理配置审计仅解析排除规则并导出最小覆写 | `proxycfg` 不读取、不输出节点、订阅 URL 或密钥（额外提取 `fake-ip-range` 以识别 `28.0.0.0/8` 等自定义 Fake-IP 池）；`tongle proxy-check --print-override` / `/api/proxy/override` 推荐导出幂等无损的 `Script.js`（`clash-script`，避免覆盖订阅自带 `fake-ip-filter`，macOS 含 `IPNExtension` 直连），同时保留 `clash-verge` YAML 与 `sing-box` JSON |
| Web UI 脱敏/原值瞬时切换 | `internal/webui` 在内存中缓存当前完整报告与已合并主动探测章节，新增 `POST /api/report/view` 仅重跑脱敏器而不重跑网络探测；前端双槽位缓存实现往返 `0` 网络请求切换 |
| Tailscale 读 `status --json` 而不是文本 | 文本格式随版本变化；JSON 字段稳定 |
| Windows 用 PowerShell + JSON | 中文系统的命令输出是本地化文字 |
| 不用 emoji 时自动降级为 `[OK]` | 老式 conhost 显示不了 emoji |
| Windows 无参双击时自动启动一体化本地 Web UI 并拉起浏览器（终端运行保持 CLI 体检） | 学生下载解压后最常见动作是直接双击 `tongle.exe`；cobra 默认会拦截双击运行，因此直接接管为一站式浏览器诊断台 |
