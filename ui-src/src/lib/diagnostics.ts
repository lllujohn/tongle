export type Severity = 'ok' | 'info' | 'warn' | 'fail' | 'skip'
export type Lang = 'zh' | 'en'
export type PeerProfile = 'default' | 'moonlight' | 'rdp' | 'rustdesk' | 'ssh'
export type FilterMode = 'all' | 'attention' | 'ok'

export interface EvidenceItem {
  key: string
  value: string
}

export interface Finding {
  id: string
  severity: Severity
  title: string
  detail?: string
  fix?: string[]
  evidence?: EvidenceItem[]
}

export interface Section {
  check_id: string
  title: string
  elapsed_ms?: number
  findings?: Finding[]
}

export interface Summary {
  ok: number
  info: number
  warn: number
  fail: number
  skip: number
}

export interface ProbeCandidate {
  display_code: string
  copy_code: string
  ip_display: string
  port: number
  iface: string
  label: string
  scope: 'mesh' | 'lan' | 'loopback'
}

export interface ProbeListenResponse {
  active: boolean
  expires_at?: string
  remaining_sec: number
  packets_served: number
  runs_completed: number
  df_enforced: boolean
  candidates: ProbeCandidate[]
}

export interface ProxyOverrideResponse {
  filename: string
  format: string
  mesh_prefixes: string[]
  content: string
}

export interface DerpRegion {
  code: string
  name: string
  rttMs: number
  preferred: boolean
  custom: boolean
}

export interface FixCommand {
  program: string
  args: string[]
  display: string
}

export interface FixPlan {
  id: string
  title: string
  summary: string
  os: string
  needed: boolean
  requires_admin: boolean
  manual_only: boolean
  before: Record<string, string>
  after: Record<string, string>
  apply_cmds: FixCommand[]
  rollback_cmds: FixCommand[]
  cli_apply: string
  cli_restore: string
}

export interface FixPreviewResponse {
  os: string
  read_only: true
  plans: FixPlan[]
}

export interface Report {
  schema_version?: number
  tool?: string
  version?: string
  os?: string
  arch?: string
  command?: string
  started_at?: string
  sections?: Section[]
  summary?: Summary
}

export interface BootstrapData {
  mode: 'live' | 'static'
  token?: string
  version?: string
  commit?: string
  os?: string
  arch?: string
  default_redact?: boolean
  redacted?: boolean
  report?: Report | null
}

export interface LayerModel {
  code: string
  name: string
  sub: string
  sev: Severity
  section: string
  summary: string
  metricVal?: string
  metricSub?: string
}

export interface BypassModel {
  active: boolean
  sev: 'ok' | 'fail'
  tag: string
  label: string
}

export interface TelemetryModel {
  headline: string
  lead: string
  worst: Severity
  sum: Summary
  layers: LayerModel[]
  priorityIdx: number
  uplinkMetric: { val: string; sub: string; sev: Severity }
  bypass: BypassModel
}

export const OS_LABELS: Record<string, string> = {
  darwin: 'macOS',
  windows: 'Windows',
  linux: 'Linux',
}

export const CHECK_META: Record<string, { order: number; tag: string; layerIdx: number; enTitle: string }> = {
  netinfo: { order: 1, tag: 'L1', layerIdx: 0, enTitle: 'Network & Uplink' },
  peer: { order: 2, tag: 'L2', layerIdx: 1, enTitle: 'LAN Client Isolation' },
  firewall: { order: 3, tag: 'F1', layerIdx: 1, enTitle: 'Host Firewall & Inbound' },
  proxy: { order: 4, tag: 'L3', layerIdx: 2, enTitle: 'Proxy & Split Routing' },
  nat: { order: 5, tag: 'L4', layerIdx: 3, enTitle: 'NAT & UDP Traversal' },
  tailscale: { order: 6, tag: 'L5', layerIdx: 4, enTitle: 'Tailscale Mesh' },
  mesh: { order: 7, tag: 'M1', layerIdx: 4, enTitle: 'Multi-Mesh Peers' },
  stream: { order: 8, tag: 'S1', layerIdx: 4, enTitle: 'Streaming & Remote Host' },
  probe: { order: 9, tag: 'P1', layerIdx: 4, enTitle: 'Dual-End Streaming Probe' },
}

export const I18N = {
  zh: {
    htmlLang: 'zh-CN',
    docTitle: '通了 — 多设备远控与串流直连诊断台',
    brand: 'TONGLE',
    brandZh: '通了',
    sealTitle: '远控与串流跨层诊断台',
    redactOn: '已脱敏',
    redactOff: '原值',
    staticRedacted: '离线脱敏',
    staticRaw: '离线原值',
    langSwitch: 'EN',
    themeToLight: '亮底',
    themeToDark: '暗底',
    rerun: '重测',
    sampling: '扫描中',
    updated: '已更新',
    pauseMeteor: '静止',
    resumeMeteor: '微动',
    heroProbeBtn: '测对端隔离',
    heroFocusAll: '查看诊断卷宗',
    heroFocusFail: (code: string) => `定位 ${code} 阻塞`,
    heroFocusWarn: (code: string) => `查看 ${code} 提醒`,
    meterTitle: '链路健康刻度',
    probeL2Title: '对端连通与隔离实测',
    probeL2Desc: '填入宿舍、实验室或组网对端 IP，验证二层网关隔离与串流端口通断。',
    peerIpPh: '对端 IP，如 10.0.126.157',
    peerPortsPh: '选填端口，如 3389',
    peerPortsPhMoonlight: '默认 47984,47989,47990,48010',
    peerPortsPhRdp: '默认 3389',
    peerPortsPhRustdesk: '默认 21115–21119',
    peerPortsPhSsh: '默认 22,445,5900',
    peerPresetAria: '远控 / 串流协议预设',
    peerPresets: [
      { value: 'default' as PeerProfile, label: '常用' },
      { value: 'moonlight' as PeerProfile, label: 'Moonlight' },
      { value: 'rdp' as PeerProfile, label: 'RDP' },
      { value: 'rustdesk' as PeerProfile, label: 'RustDesk' },
      { value: 'ssh' as PeerProfile, label: 'SSH' },
    ],
    peerRun: '测这台',
    probeL5Title: 'Tailscale 真实延迟',
    probeL5Desc: '向在线节点发包实测 P2P / DERP 延迟，并采集全球 DERP 中继延迟雷达。',
    probeL5Busy: '正在实测在线节点延迟与 DERP 雷达…',
    probeL5Done: '已完成节点往返延迟与 DERP 雷达采样。',
    tsPingBtn: '实测延迟与雷达',
    derpRadarTitle: 'DERP 中继延迟雷达',
    derpPreferred: '首选',
    derpCustom: '自建',
    derpPortmap: '端口映射',
    derpPortmapNone: '无',
    exportClashScript: '导出扩展脚本 (.js)',
    exportedClashScript: '已导出 Clash Verge 无损扩展脚本 (.js)',
    exportClashOverride: '导出覆写 (.yaml)',
    exportedClashOverride: '已导出 Clash Verge Rev 覆写配置',
    filterOptions: [
      { value: 'all' as FilterMode, label: '全部' },
      { value: 'attention' as FilterMode, label: '需关注' },
      { value: 'ok' as FilterMode, label: '已畅通' },
    ],
    evExpandAll: '展开依据',
    evCollapseAll: '收起依据',
    exportHtml: '导出网页',
    copyJson: 'JSON',
    copyMD: '摘要',
    copiedMD: '已复制 Markdown 求助摘要',
    footPrivacy: '默认只读 · 零遥测 · 仅本机回环执行',
    footGithubAria: '访问作者 GitHub 主页 github.com/lllujohn',
    fixHeading: '处理建议',
    copyConfig: '复制配置',
    copied: '已复制',
    copiedClip: '已复制到剪贴板',
    copyFail: '复制失败，请手动复制',
    copiedRedactedJson: '已复制脱敏 JSON',
    copiedRawJson: '已复制原值 JSON',
    exportedHtml: '已导出单文件离线报告',
    rerunDoneRedacted: '重测完成（已隐藏敏感信息）',
    rerunDoneRaw: '重测完成（显示本机原值）',
    peerDone: '对端连通与隔离探测完成',
    tsDone: '节点延迟与 DERP 雷达实测完成',
    evFields: (n: number) => `采集依据 · ${n} 字段`,
    evProbeOnly: '探针标识',
    emptyReport: '暂无诊断记录。',
    emptyFilter: '当前筛选下没有条目，切回「全部」可查看完整卷宗。',
    noSection: '当前报告未包含该层级',
    enterPeerIp: '请先填入对方设备的 IP 地址。',
    badPort: (tok: string) => `端口「${tok}」超出 1–65535 范围。`,
    svcDisconnected: '本地诊断服务已断开',
    svcDisconnectedDesc: '请确认终端中的 tongle ui 进程仍在运行。',
    stageSummary: (s: Summary) => `${s.ok} 通路 · ${s.warn} 提醒 · ${s.fail} 阻塞`,
    secStatusOk: (n: number) => `${n} 通路`,
    secStatusWarn: (n: number) => `${n} 提醒`,
    secStatusFail: (n: number) => `${n} 阻塞`,
    secStatusInfo: '正常',
    samplingState: '并发探测',
    samplingName: '正在只读扫描本机五层协议与串流宿主…',
    marks: { ok: '通路正常', info: '状态信息', warn: '需留意', fail: '链路阻塞', skip: '已跳过' } as Record<Severity, string>,
    jumps: {
      netinfo: '出口',
      peer: '对端',
      firewall: '防火墙',
      proxy: '代理',
      nat: 'NAT',
      tailscale: '组网',
      mesh: '多网',
      stream: '串流',
      probe: '对测',
    } as Record<string, string>,
    cfgClashScript: 'Clash Verge 扩展脚本 (Script.js)',
    cfgClash: 'Clash / Mihomo 排除配置',
    cfgSingbox: 'sing-box 排除配置',
    probeLabTitle: '双端串流实测舱',
    probeLabDesc: '在被控端开启 90 秒 UDP 听筒，或在主控端发起 MTU、抖动与 60fps 帧延迟脉冲实测。',
    probeLabReadOnlyDesc: '离线报告内嵌的双端串流实测数据与 60fps 帧延迟示波图。',
    probeLabTabBench: '双端对测',
    probeLabTabListen: '90s 听筒',
    probeAllowLan: '允许局域网',
    probeStartListen: '开启听筒',
    probeStopListen: '停止听筒',
    probeListenStarting: '正在启动听筒…',
    probeListenError: '听筒请求失败',
    probeRemaining: '剩余',
    probeDfOk: 'DF OK',
    probeDfBestEffort: 'DF Best-Effort',
    probePackets: '已应答包',
    probeRuns: '完成轮次',
    probeCopyCode: '复制配对码',
    probeCopiedCode: '已复制配对码（真实可拨号）',
    probeNoCandidates: '暂无可用的配对地址，可勾选「允许局域网」或先启用组网接口。',
    probeWaiting: '正在等待对端连入… 将配对码贴入另一台设备的「双端对测」。',
    probeInactive: '听筒当前未开启。点击「开启听筒」临时监听 90 秒，只应答带一次性口令的探测包。',
    probeScopeMesh: '组网',
    probeScopeLan: '局域网',
    probeScopeLoopback: '回环',
    probePairingPh: '配对码，如 100.64.0.12:48099#abcd1234',
    probePairingReq: '请先填入被控端显示的配对码（ip:port#token）。',
    probeBitrateAria: '对测目标码率',
    probeDirAria: '探测方向',
    probeDirDownlink: '下行推流',
    probeDirUplink: '上行发包',
    probeDirDownTag: 'Host → 本机',
    probeDirUpTag: '本机 → 对端',
    probeStartBench: '开始实测',
    probeBenching: '实测中…',
    probeBenchDone: '双端串流实测完成',
    probeKpiMtu: 'Path MTU · Sunshine 包',
    probeKpiRtt: 'P50 / P99 延迟 · 抖动',
    probeKpiRec: '推荐码率 · 规格',
    probePacketSize: 'Sunshine 包',
    probeJitter: '抖动',
    probeLoss: '丢包',
    probeReorder: '乱序',
    probeAchieved: '实测吞吐',
    probeOscTitle: '60fps 帧延迟脉冲示波器',
    probeOscEmpty: '当前探测未采集到帧延迟序列。',
    probeOscFrame: '帧',
    probeOscP99: 'P99',
    probeOscSamples: (n: number) => `${n} 帧采样`,
    probeOscUnreachable: '对端 UDP 探测无应答，未能完成 MTU 与帧延迟示波采集。请确认听筒未过期且防火墙已放行 UDP 端口。',
    hardTitle: '只读加固预览',
    hardDesc: '展开查看针对当前系统的防火墙与代理排除命令预览。',
    hardOpen: '展开预览',
    hardClose: '收起',
    hardShield: 'Web 界面永久只读预览，系统改动需在终端显式确认',
    hardLoading: '正在生成只读加固方案…',
    hardError: '无法读取加固预览',
    hardRetry: '重试',
    hardEmpty: '当前环境未发现需要预览的加固项。',
    hardNeeded: '建议处理',
    hardManual: '需手动',
    hardReady: '已就绪',
    hardAdminNote: '需管理员',
    hardKeyCol: '配置项',
    hardBefore: '改前',
    hardAfter: '改后',
    hardCopyApply: '复制执行命令',
    hardCopyRestore: '复制回滚命令',
    hardRawCmds: '原始命令列表',
    hardCopyCmd: '复制',
    hardCopiedCmd: '已复制命令',
    hardNoDiff: '无状态差异字段',
    diffPin: '锁定基线',
    diffUnpin: '清除基线',
    diffImport: '导入 JSON',
    diffViewImport: '查看导入',
    diffViewCurrent: '返回当前',
    diffExitImport: '退出导入',
    diffViewingImport: '正在查看导入快照',
    diffPinnedLabel: '已锁定基线',
    diffImportedLabel: '对比导入',
    diffExpand: '展开对比',
    diffCollapse: '收起对比',
    diffResolved: '已修复',
    diffRegressed: '恶化',
    diffImproved: '提升',
    diffMetricChanged: '指标变化',
    diffUnchanged: '无变化',
    diffDeltaLabel: '改前 → 改后',
    diffVerdictImproved: '链路有改善',
    diffVerdictRegressed: '出现新风险',
    diffVerdictMixed: '喜忧参半',
    diffVerdictUnchanged: '状态未变',
    diffBadgeResolved: '已修复',
    diffBadgeRegressed: '新提醒',
    diffBadgeImproved: '新通路',
    diffBadgeMetric: '指标变化',
    diffImportErrSchema: 'JSON 格式不匹配：缺少 sections 数组。',
    diffImportErrSection: 'JSON 章节结构异常，无法导入。',
    diffImportErrJson: '无法解析 JSON 文件。',
    diffImportedToast: '已导入快照用于对比',
    diffPinnedToast: '已将当前结果锁定为对比基线',
    diffClearedToast: '已清除对比基线',
    diffDropHint: '拖入报告 .json 文件也可对比',
    diffEmptyList: '前后快照之间没有发现显著差异。',
    diffBefore: '改前',
    diffAfter: '改后',
  },
  en: {
    htmlLang: 'en',
    docTitle: 'Tongle — Multi-Device Streaming & Mesh Diagnostics',
    brand: 'TONGLE',
    brandZh: 'Tongle',
    sealTitle: 'Cross-Stack Streaming & Mesh Diagnostics',
    redactOn: 'Masked',
    redactOff: 'Raw',
    staticRedacted: 'Offline · Masked',
    staticRaw: 'Offline · Raw',
    langSwitch: '中',
    themeToLight: 'Light',
    themeToDark: 'Dark',
    rerun: 'Scan',
    sampling: 'Scanning',
    updated: 'Updated',
    pauseMeteor: 'Still',
    resumeMeteor: 'Motion',
    heroProbeBtn: 'Probe Peer',
    heroFocusAll: 'Open Dossier',
    heroFocusFail: (code: string) => `Inspect ${code} Issue`,
    heroFocusWarn: (code: string) => `Review ${code} Notice`,
    meterTitle: 'Stack Health Scale',
    probeL2Title: 'LAN & Streaming Peer Probe',
    probeL2Desc: 'Enter a LAN or mesh peer IP to check gateway Proxy-ARP isolation and streaming ports.',
    peerIpPh: 'Peer IP, e.g. 10.0.126.157',
    peerPortsPh: 'Ports, e.g. 3389',
    peerPortsPhMoonlight: 'Default: 47984,47989,47990,48010',
    peerPortsPhRdp: 'Default: 3389',
    peerPortsPhRustdesk: 'Default: 21115–21119',
    peerPortsPhSsh: 'Default: 22,445,5900',
    peerPresetAria: 'Remote-control / streaming protocol presets',
    peerPresets: [
      { value: 'default' as PeerProfile, label: 'General' },
      { value: 'moonlight' as PeerProfile, label: 'Moonlight' },
      { value: 'rdp' as PeerProfile, label: 'RDP' },
      { value: 'rustdesk' as PeerProfile, label: 'RustDesk' },
      { value: 'ssh' as PeerProfile, label: 'SSH' },
    ],
    peerRun: 'Probe',
    probeL5Title: 'Tailscale Live RTT',
    probeL5Desc: 'Ping online peers for P2P vs. DERP RTT and run a global DERP relay latency netcheck.',
    probeL5Busy: 'Pinging online peers and measuring DERP relay latency…',
    probeL5Done: 'Live peer RTT and DERP latency radar updated.',
    tsPingBtn: 'Measure RTT & DERP',
    derpRadarTitle: 'DERP Relay Latency Radar',
    derpPreferred: 'Home',
    derpCustom: 'Custom',
    derpPortmap: 'Portmap',
    derpPortmapNone: 'None',
    exportClashScript: 'Clash Script (.js)',
    exportedClashScript: 'Clash Verge non-destructive Script.js downloaded',
    exportClashOverride: 'Merge (.yaml)',
    exportedClashOverride: 'Clash Verge Rev override YAML downloaded',
    filterOptions: [
      { value: 'all' as FilterMode, label: 'All' },
      { value: 'attention' as FilterMode, label: 'Notices' },
      { value: 'ok' as FilterMode, label: 'Clear' },
    ],
    evExpandAll: 'Evidence',
    evCollapseAll: 'Hide',
    exportHtml: 'HTML',
    copyJson: 'JSON',
    copyMD: 'MD',
    copiedMD: 'Markdown diagnostic summary copied',
    footPrivacy: 'Read-only · Zero telemetry · 100% local loopback',
    footGithubAria: 'Open author GitHub profile github.com/lllujohn',
    fixHeading: 'Recommended Steps',
    copyConfig: 'Copy',
    copied: 'Copied',
    copiedClip: 'Copied to clipboard',
    copyFail: 'Copy failed — please copy manually',
    copiedRedactedJson: 'Masked JSON copied',
    copiedRawJson: 'Raw JSON copied',
    exportedHtml: 'Standalone offline HTML exported',
    rerunDoneRedacted: 'Scan complete (sensitive fields masked)',
    rerunDoneRaw: 'Scan complete (raw local values)',
    peerDone: 'Peer isolation probe complete',
    tsDone: 'Peer RTT & DERP radar complete',
    evFields: (n: number) => `Evidence · ${n} field${n > 1 ? 's' : ''}`,
    evProbeOnly: 'Probe ID',
    emptyReport: 'No diagnostic records available.',
    emptyFilter: 'No entries match this filter. Switch back to All to inspect the complete dossier.',
    noSection: 'This layer is not present in the current report',
    enterPeerIp: 'Please enter a peer IP address first.',
    badPort: (tok: string) => `Port "${tok}" is outside 1–65535.`,
    svcDisconnected: 'Local Server Disconnected',
    svcDisconnectedDesc: 'Make sure tongle ui is still running in your terminal.',
    stageSummary: (s: Summary) => `${s.ok} Clear · ${s.warn} Notice · ${s.fail} Blocked`,
    secStatusOk: (n: number) => `${n} Clear`,
    secStatusWarn: (n: number) => `${n} Notice`,
    secStatusFail: (n: number) => `${n} Blocked`,
    secStatusInfo: 'Healthy',
    samplingState: 'Probing',
    samplingName: 'Scanning all network layers and streaming hosts read-only…',
    marks: { ok: 'Clear', info: 'Info', warn: 'Notice', fail: 'Blocked', skip: 'Skipped' } as Record<Severity, string>,
    jumps: {
      netinfo: 'Uplink',
      peer: 'Peer',
      firewall: 'Firewall',
      proxy: 'Proxy',
      nat: 'NAT',
      tailscale: 'Mesh',
      mesh: 'Multi-Mesh',
      stream: 'Stream',
      probe: 'Probe',
    } as Record<string, string>,
    cfgClashScript: 'Clash Verge Global Script (Script.js)',
    cfgClash: 'Clash / Mihomo Exclusion',
    cfgSingbox: 'sing-box Exclusion',
    probeLabTitle: 'Dual-End Stream Lab',
    probeLabDesc: 'Start a 90-second UDP echo listener on the host, or benchmark path MTU, jitter, and 60fps frame RTT from the client.',
    probeLabReadOnlyDesc: 'Embedded dual-end probe metrics and 60fps frame-latency oscilloscope from this report.',
    probeLabTabBench: 'Peer Bench',
    probeLabTabListen: 'Host Echo',
    probeAllowLan: 'Allow LAN',
    probeStartListen: 'Start Echo',
    probeStopListen: 'Stop Echo',
    probeListenStarting: 'Starting echo listener…',
    probeListenError: 'Echo listener error',
    probeRemaining: 'Left',
    probeDfOk: 'DF OK',
    probeDfBestEffort: 'DF Best-Effort',
    probePackets: 'Packets',
    probeRuns: 'Runs',
    probeCopyCode: 'Copy Code',
    probeCopiedCode: 'Dialable pairing code copied',
    probeNoCandidates: 'No candidate pairing addresses yet. Enable Allow LAN or connect a mesh interface.',
    probeWaiting: 'Waiting for peer probe… Paste a pairing code into Peer Bench on the other device.',
    probeInactive: 'Echo listener is idle. Start a 90-second listener to answer probes authenticated by a one-time token.',
    probeScopeMesh: 'MESH',
    probeScopeLan: 'LAN',
    probeScopeLoopback: 'LOOP',
    probePairingPh: 'Pairing code, e.g. 100.64.0.12:48099#abcd1234',
    probePairingReq: 'Enter the host pairing code (ip:port#token) first.',
    probeBitrateAria: 'Target benchmark bitrate',
    probeDirAria: 'Probe direction',
    probeDirDownlink: 'Downlink',
    probeDirUplink: 'Uplink',
    probeDirDownTag: 'Host → Viewer',
    probeDirUpTag: 'Viewer → Host',
    probeStartBench: 'Run Bench',
    probeBenching: 'Probing…',
    probeBenchDone: 'Dual-end streaming benchmark complete',
    probeKpiMtu: 'Path MTU · Sunshine Packet',
    probeKpiRtt: 'P50 / P99 RTT · Jitter',
    probeKpiRec: 'Recommended Bitrate · Spec',
    probePacketSize: 'Sunshine pkt',
    probeJitter: 'Jitter',
    probeLoss: 'Loss',
    probeReorder: 'Reorder',
    probeAchieved: 'Measured',
    probeOscTitle: '60fps Frame-Latency Pulse Oscilloscope',
    probeOscEmpty: 'No per-frame RTT sequence was recorded in this probe.',
    probeOscFrame: 'Frame',
    probeOscP99: 'P99',
    probeOscSamples: (n: number) => `${n} frame samples`,
    probeOscUnreachable: 'No UDP reply from the target echo listener. Confirm the 90s listener is active and the UDP port is allowed by the host firewall.',
    hardTitle: 'Read-Only Hardening Preview',
    hardDesc: 'Expand to inspect OS firewall and proxy-exclusion CLI commands without mutating this machine.',
    hardOpen: 'Preview',
    hardClose: 'Collapse',
    hardShield: 'Web UI is permanently read-only — apply system changes explicitly in your terminal.',
    hardLoading: 'Building read-only hardening preview…',
    hardError: 'Failed to load hardening preview',
    hardRetry: 'Retry',
    hardEmpty: 'No hardening plans are available for this environment.',
    hardNeeded: 'Needed',
    hardManual: 'Manual',
    hardReady: 'Ready',
    hardAdminNote: 'Admin',
    hardKeyCol: 'Setting',
    hardBefore: 'Before',
    hardAfter: 'After',
    hardCopyApply: 'Copy Apply CLI',
    hardCopyRestore: 'Copy Restore CLI',
    hardRawCmds: 'Raw Commands',
    hardCopyCmd: 'Copy',
    hardCopiedCmd: 'Command copied',
    hardNoDiff: 'No key-value state delta',
    diffPin: 'Pin Baseline',
    diffUnpin: 'Clear Baseline',
    diffImport: 'Import JSON',
    diffViewImport: 'View Import',
    diffViewCurrent: 'View Current',
    diffExitImport: 'Exit Import',
    diffViewingImport: 'Viewing imported snapshot',
    diffPinnedLabel: 'Baseline pinned',
    diffImportedLabel: 'Comparing import',
    diffExpand: 'Show Diff',
    diffCollapse: 'Hide Diff',
    diffResolved: 'resolved',
    diffRegressed: 'regressed',
    diffImproved: 'improved',
    diffMetricChanged: 'metrics changed',
    diffUnchanged: 'unchanged',
    diffDeltaLabel: 'Before → After',
    diffVerdictImproved: 'Improved',
    diffVerdictRegressed: 'Regressed',
    diffVerdictMixed: 'Mixed',
    diffVerdictUnchanged: 'Unchanged',
    diffBadgeResolved: 'Resolved',
    diffBadgeRegressed: 'New Notice',
    diffBadgeImproved: 'Improved',
    diffBadgeMetric: 'Metric Δ',
    diffImportErrSchema: 'Invalid JSON schema: missing sections array.',
    diffImportErrSection: 'Invalid section structure in JSON report.',
    diffImportErrJson: 'Could not parse JSON file.',
    diffImportedToast: 'Snapshot imported for comparison',
    diffPinnedToast: 'Current report pinned as baseline',
    diffClearedToast: 'Baseline cleared',
    diffDropHint: 'Drop a .json report here to compare',
    diffEmptyList: 'No notable differences between these snapshots.',
    diffBefore: 'Before',
    diffAfter: 'After',
  },
}

export function peerPortsPlaceholder(lang: Lang, profile: PeerProfile): string {
  const t = I18N[lang]
  switch (profile) {
    case 'moonlight':
      return t.peerPortsPhMoonlight
    case 'rdp':
      return t.peerPortsPhRdp
    case 'rustdesk':
      return t.peerPortsPhRustdesk
    case 'ssh':
      return t.peerPortsPhSsh
    default:
      return t.peerPortsPh
  }
}

export function truncateVisual(str: string, maxUnits: number): string {
  const s = String(str || '')
  let used = 0
  let out = ''
  for (const ch of s) {
    const w = ch.charCodeAt(0) > 0x7f ? 2 : 1
    if (used + w > maxUnits) return out.replace(/[（(\s]+$/, '') + '…'
    out += ch
    used += w
  }
  return s
}

const DERP_CITY_EN: Record<string, string> = {
  nyc: 'New York',
  sfo: 'San Francisco',
  sin: 'Singapore',
  fra: 'Frankfurt',
  syd: 'Sydney',
  blr: 'Bengaluru',
  tok: 'Tokyo',
  lhr: 'London',
  dfw: 'Dallas',
  sea: 'Seattle',
  sao: 'Sao Paulo',
  ord: 'Chicago',
  den: 'Denver',
  ams: 'Amsterdam',
  jnb: 'Johannesburg',
  mia: 'Miami',
  lax: 'Los Angeles',
  par: 'Paris',
  mad: 'Madrid',
  hkg: 'Hong Kong',
  yyz: 'Toronto',
  waw: 'Warsaw',
  dxb: 'Dubai',
  hnl: 'Honolulu',
  nai: 'Nairobi',
  nue: 'Nuremberg',
  bos: 'Boston',
  seo: 'Seoul',
}

const CJK_RE = /[\u3400-\u9fff]/

export function translateDerpNameEn(code: string, rawName: string): string {
  const key = String(code || '').trim().toLowerCase()
  const raw = String(rawName || '').trim()

  const customFromName = raw.match(/自建中继\s*#?(\d+)/)
  if (customFromName) return `Custom #${customFromName[1]}`
  const customFromCode = key.match(/^d(\d+)$/)
  if (customFromCode) return `Custom #${customFromCode[1]}`

  if (DERP_CITY_EN[key]) return DERP_CITY_EN[key]
  if (raw && !CJK_RE.test(raw)) return cleanRedactedTokensEn(raw)
  return key ? key.toUpperCase() : 'DERP'
}

export function parseDerpTopCSV(raw: string): DerpRegion[] {
  if (!raw || !raw.trim()) return []
  const items: DerpRegion[] = []
  for (const token of raw.split(',')) {
    const trimmed = token.trim()
    if (!trimmed) continue
    const parts = trimmed.split(':')
    if (parts.length < 4) continue
    const code = parts[0].trim()
    const prefRaw = parts[parts.length - 1].trim().toLowerCase()
    const rttRaw = parts[parts.length - 2].trim()
    const name = parts.slice(1, -2).join(':').trim()
    const rttMs = Number(rttRaw)
    if (!code || !Number.isFinite(rttMs) || rttMs < 0) continue
    const preferred = prefRaw === '1' || prefRaw === 'true'
    const custom = /^d\d+$/i.test(code) || /自建/.test(name) || /custom/i.test(name)
    items.push({ code, name, rttMs, preferred, custom })
  }
  return items.sort((a, b) => a.rttMs - b.rttMs)
}

export function cleanRedactedTokensEn(str: string | undefined): string {
  return String(str || '')
    .replace(/<公网IPv6>/g, '<Public IPv6>')
    .replace(/<公网IPv4>/g, '<Public IPv4>')
    .replace(/<内网IP>/g, '<Private IP>')
    .replace(/<组网IP>/g, '<Mesh IP>')
    .replace(/<主机名>/g, '<hostname>')
    .replace(/<私网IP>/g, '<private IP>')
    .replace(/<配对码>/g, '<pairing code>')
    .replace(/（/g, ' (')
    .replace(/）/g, ')')
    .replace(/「/g, '"')
    .replace(/」/g, '"')
    .replace(/：/g, ': ')
    .replace(/，/g, ', ')
    .replace(/；/g, '; ')
    .replace(/、/g, ', ')
    .replace(/。/g, '.')
}

export function collectAllFindings(rep: Report | null): Record<string, Finding[]> {
  const map: Record<string, Finding[]> = {}
  if (!rep || !Array.isArray(rep.sections)) return map
  for (const sec of rep.sections) {
    for (const f of sec.findings || []) {
      if (!map[f.id]) map[f.id] = []
      map[f.id].push(f)
    }
  }
  return map
}

export function findEvidence(f: Finding | undefined, key: string): string {
  if (!f || !Array.isArray(f.evidence)) return ''
  const hit = f.evidence.find((e) => e.key === key)
  return hit ? hit.value : ''
}

export function computeSummary(rep: Report | null): Summary {
  const sum: Summary = { ok: 0, info: 0, warn: 0, fail: 0, skip: 0 }
  if (!rep || !Array.isArray(rep.sections)) return sum
  for (const sec of rep.sections) {
    for (const f of sec.findings || []) {
      if (f.severity in sum) sum[f.severity]++
    }
  }
  return sum
}

export function worstSev(sum: Summary): Severity {
  if (sum.fail > 0) return 'fail'
  if (sum.warn > 0) return 'warn'
  if (sum.ok > 0) return 'ok'
  return 'info'
}

export function sortedSections(rep: Report | null): Section[] {
  return (rep?.sections || []).slice().sort((a, b) => {
    const oa = (CHECK_META[a.check_id] || { order: 99 }).order
    const ob = (CHECK_META[b.check_id] || { order: 99 }).order
    return oa - ob
  })
}

export function sectionStats(sec: Section, lang: Lang): { worst: Severity; label: string } {
  const t = I18N[lang]
  let fail = 0
  let warn = 0
  let ok = 0
  for (const f of sec.findings || []) {
    if (f.severity === 'fail') fail++
    else if (f.severity === 'warn') warn++
    else if (f.severity === 'ok') ok++
  }
  const worst: Severity = fail > 0 ? 'fail' : warn > 0 ? 'warn' : ok > 0 ? 'ok' : 'info'
  let label = t.secStatusInfo
  if (fail > 0) label = t.secStatusFail(fail)
  else if (warn > 0) label = t.secStatusWarn(warn)
  else if (ok > 0) label = t.secStatusOk(ok)
  return { worst, label }
}

export function localizeFindingForEn(f: Finding): { title: string; detail: string; fix: string[] } {
  const ev = (k: string) => cleanRedactedTokensEn(findEvidence(f, k))
  const id = f.id || ''
  const origFix = Array.isArray(f.fix) ? f.fix : []
  const preserveCodeFixes = (enLeadList: string[]) =>
    origFix.map((raw, i) => {
      const nl = raw.indexOf('\n')
      if (nl > 0) {
        const code = raw.slice(nl + 1)
        const lead = enLeadList[i] || 'Add the following exclusion snippet to your proxy config:'
        return `${lead}\n${code}`
      }
      return enLeadList[i] || cleanRedactedTokensEn(raw)
    })

  switch (id) {
    case 'netinfo.online': {
      const m = (f.title || '').match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/)
      const nic = cleanRedactedTokensEn(m ? m[1] : ev('iface') || 'default NIC')
      const gw = cleanRedactedTokensEn(m ? m[2] : ev('gateway') || 'unknown')
      return { title: `Online via ${nic} (gateway ${gw})`, detail: '', fix: origFix }
    }
    case 'netinfo.ifaces': {
      const cnt = (f.title || '').match(/\d+/)
      return {
        title: `${cnt ? cnt[0] : 'Active'} connected network interface${cnt && cnt[0] === '1' ? '' : 's'}`,
        detail: cleanRedactedTokensEn(f.detail),
        fix: [],
      }
    }
    case 'netinfo.ipv6_public':
      return {
        title: 'Public IPv6 address active and reachable',
        detail: 'When both peers have public IPv6, Tailscale and other P2P tools can typically establish direct connections with lower latency.',
        fix: [],
      }
    case 'netinfo.ipv6_none':
      return {
        title: 'No public IPv6 address detected',
        detail: 'Only IPv4 is currently assigned; P2P direct traversal will rely on IPv4 NAT behavior.',
        fix: [],
      }
    case 'netinfo.ipv6_unreachable':
      return {
        title: 'IPv6 address present, but outbound IPv6 is unreachable',
        detail: 'An IPv6 prefix is assigned locally, yet outbound probes could not reach public IPv6 hosts.',
        fix: [],
      }
    case 'netinfo.no_default_route':
    case 'netinfo.offline':
      return {
        title: 'No active default internet route',
        detail: 'Connect to Wi-Fi or Ethernet and complete captive portal authentication.',
        fix: [],
      }
    case 'netinfo.multi_uplink':
      return { title: 'Multiple active uplinks detected', detail: cleanRedactedTokensEn(f.detail), fix: [] }
    case 'netinfo.cgnat_conflict':
      return {
        title: 'Local subnet overlaps 100.64.0.0/10 (CGNAT)',
        detail: 'Your network assigns addresses in 100.64/10, which can overlap with Tailscale virtual IPs.',
        fix: [],
      }
    case 'proxy.tun_detected': {
      const tun = cleanRedactedTokensEn((f.title || '').replace(/^检测到开启了代理 TUN 网卡：/, ''))
      const splitMatch = (f.detail || '').match(/承载了\s*(\d+)\s*条\s*TUN\s*拆分路由/)
      const det = splitMatch
        ? `Identified ${tun} carrying ${splitMatch[1]} TUN split routes.`
        : `Active proxy virtual tunnel interface (${tun}).`
      return { title: `Proxy TUN interface detected: ${tun}`, detail: det, fix: [] }
    }
    case 'proxy.no_tun':
      return { title: 'No proxy TUN interface active', detail: 'Traffic is using native OS routing directly.', fix: [] }
    case 'proxy.ts_route_ok':
      return { title: 'Tailscale virtual subnet (100.64.0.0/10) routes cleanly via Tailscale', detail: '', fix: [] }
    case 'proxy.ts_route_hijacked':
      return {
        title: 'Proxy TUN is hijacking Tailscale 100.64.0.0/10 traffic',
        detail: 'Packets destined for Tailscale virtual IPs are entering the proxy TUN interface instead of Tailscale.',
        fix: preserveCodeFixes([
          'Exclude 100.64.0.0/10 in Clash / Mihomo TUN settings:',
          'Or exclude 100.64.0.0/10 in sing-box TUN inbound settings:',
        ]),
      }
    case 'proxy.mesh_route_hijacked': {
      const mesh = ev('mesh') || 'mesh'
      const subnet = ev('subnet')
      const routeIface = ev('route_iface')
      const probe = ev('probe')
      return {
        title: `Proxy TUN is hijacking ${mesh} mesh traffic${subnet ? ` (${subnet})` : ''}`,
        detail: `Packets to ${mesh} virtual address ${probe || '<mesh IP>'} are routed via ${routeIface || 'the proxy TUN interface'} instead of the ${mesh} mesh interface, breaking peer access or streaming sessions.`,
        fix: preserveCodeFixes([
          'In Clash Verge Rev: Settings → TUN Mode → route-exclude-address, add the mesh subnets, then save and restart TUN.',
          'Or add the same exclusions to your Mihomo / Clash YAML config (choose one option):',
          'For sing-box, add these exclusions to the TUN inbound:',
        ]),
      }
    }
    case 'proxy.mesh_route_ok': {
      const mesh = ev('mesh') || 'mesh'
      const subnet = ev('subnet')
      const routeIface = ev('route_iface')
      return {
        title: `${mesh} virtual subnet${subnet ? ` (${subnet})` : ''} routes cleanly via ${routeIface || 'its mesh interface'}`,
        detail: '',
        fix: [],
      }
    }
    case 'proxy.endpoint_via_tun':
      return {
        title: f.severity === 'warn' ? 'Outbound P2P endpoints are routed via proxy TUN' : 'Proxy split-routing verified',
        detail: cleanRedactedTokensEn(f.detail),
        fix: preserveCodeFixes([
          'Windows (Clash / Mihomo): add direct process rules at the top of rules:',
          'macOS / Linux: macOS Tailscale.app uses IPNExtension and Tailscale (CLI/Linux uses tailscaled). Add direct rules:',
          'For Clash Verge Rev, prefer `tongle proxy-check --print-override --override-format clash-script` to append via Script.js without overwriting subscription filters; disable TUN temporarily if a sandboxed extension still hits split routes.',
        ]),
      }
    case 'proxy.magicdns_fakeip':
      return {
        title: 'Tailscale MagicDNS may be affected by proxy Fake-IP',
        detail: 'Add *.ts.net and +.tailscale.com to your proxy fake-ip-filter list (prefer Script.js on Clash Verge Rev to avoid overwriting subscription filters).',
        fix: preserveCodeFixes([
          'Recommended (non-destructive append): run `tongle proxy-check --print-override --override-format clash-script` (or click Clash Script (.js) in L3) and paste into Clash Verge Rev Global Extend Script.js, then reactivate your profile.',
          'Alternative (standalone Mihomo YAML): add Tailscale domains to dns.fake-ip-filter:',
        ]),
      }
    case 'proxy.lan_captured':
      return {
        title: 'Private LAN traffic is routed into proxy TUN',
        detail: 'Exclude local RFC1918 subnets so direct LAN access bypasses the proxy.',
        fix: preserveCodeFixes(['Exclude private LAN subnets in your proxy TUN settings:']),
      }
    case 'proxy.config_missing_excludes': {
      const client = ev('client') || 'Proxy'
      const missing = ev('missing_excludes') || 'mesh subnets'
      const tunStack = ev('tun_stack')
      const translateSnippetCommentsEn = (code: string) =>
        code
          .replace(
            '// Clash Verge Rev / Mihomo Party 全局扩展脚本 (Script.js)',
            '// Clash Verge Rev / Mihomo Party Global Extend Script (Script.js)'
          )
          .replace(
            '// 导入位置：订阅 → 全局扩展脚本（Script.js）；保存后重新激活订阅。',
            '// Import under: Profiles → Global Extend Script (Script.js); save and reactivate profile.'
          )
          .replace(
            '// 使用 Set 无损追加，不会覆盖原有规则或订阅自带的 fake-ip-filter。',
            '// Appends via Set without overwriting existing rules or subscription fake-ip-filter entries.'
          )
          .replace('# Clash Verge Rev 全局扩展覆写 (Merge YAML)', '# Clash Verge Rev Global Merge Override (YAML)')
          .replace(
            '# 导入位置：订阅 → 右键/全局扩展覆写配置；保存后重启 TUN。',
            '# Import under: Profiles → Global Extend Config (Merge); save and restart TUN.'
          )
          .replace(
            '# 本片段仅补充组网/STUN 排除规则，不会改动现有节点或订阅地址。',
            '# Adds mesh/STUN exclusion rules only; never alters existing nodes or subscriptions.'
          )
          .replace(
            '# 注意：若原订阅已有大量 fake-ip-filter，建议改用「全局扩展脚本 (Script.js)」追加以避免覆盖原有列表。',
            '# Note: if your profile already lists many fake-ip-filter entries, append via Global Extend Script.js to avoid overwriting them.'
          )
      const fixes = origFix.map((raw) => {
        const nl = raw.indexOf('\n')
        if (nl > 0) {
          const rawCode = raw.slice(nl + 1)
          const code = translateSnippetCommentsEn(rawCode)
          const lead = rawCode.includes('function main(')
            ? 'Recommended (non-destructive append; preserves existing subscription filters) — paste into Clash Verge Rev Global Extend Script (Script.js) and reactivate your profile:'
            : rawCode.trim().startsWith('{') || rawCode.trim().startsWith('"')
              ? 'Merge these TUN route exclusions and DNS direct rules into your sing-box config and restart TUN:'
              : 'Alternative (standalone Mihomo or Merge YAML) — add these exclusions to your proxy config:'
          return `${lead}\n${code}`
        }
        return CJK_RE.test(raw)
          ? 'Use Clash Script (.js) or Merge (.yaml) in the L3 header to export a ready-to-import profile.'
          : cleanRedactedTokensEn(raw)
      })
      if (fixes.length === 0) {
        fixes.push('Use Clash Script (.js) or Merge (.yaml) in the L3 header to export a ready-to-import profile.')
      }
      return {
        title: `${client} TUN config is missing mesh exclusions`,
        detail: `Detected${tunStack ? ` ${tunStack}` : ''} TUN mode without route exclusions for: ${missing}.`,
        fix: fixes,
      }
    }
    case 'nat.bypassed_proxy_tun': {
      const phys = ev('phys_iface') || 'physical NIC'
      const proxyIface = ev('proxy_iface') || 'TUN'
      return {
        title: `Bypassed proxy TUN (${proxyIface}) via ${phys}`,
        detail: `STUN probes were bound directly to ${phys} to measure true ISP NAT behavior while ${proxyIface} stayed active.`,
        fix: [],
      }
    }
    case 'nat.captive_portal': {
      const portalHost = ev('portal_host')
      const statusCode = ev('status_code')
      return {
        title: `Captive portal login required${portalHost ? ` (${portalHost})` : ''}`,
        detail: `Connectivity check returned${statusCode ? ` status ${statusCode}` : ' a redirect'}${portalHost ? ` from ${portalHost}` : ''}. Unauthenticated Wi-Fi networks block UDP and STUN traversal until you finish signing in.`,
        fix: ['Open a browser tab to complete the Wi-Fi portal login, then re-run diagnostics.'],
      }
    }
    case 'nat.via_proxy': {
      const iface = ev('proxy_iface') || 'TUN'
      return {
        title: 'Proxy TUN active — real NAT probe skipped',
        detail: `STUN probes currently exit through ${iface}. Measuring now would test the proxy server instead of the local network's true NAT behavior.`,
        fix: [
          'Temporarily turn off Clash / Mihomo / sing-box TUN mode and re-run to measure true NAT.',
          'Check the L3 Proxy & Split Routing section above (or run `tongle proxy-check`) to verify proxy coexistence.',
        ],
      }
    }
    case 'nat.easy':
      return {
        title: 'Easy NAT (Endpoint-Independent / Cone) — P2P friendly',
        detail: 'External UDP port mappings remain consistent across STUN servers, allowing reliable direct hole-punching.',
        fix: [],
      }
    case 'nat.hard':
      return {
        title: 'Hard NAT (Symmetric) — direct hole-punching difficult',
        detail: 'External UDP ports change per destination; direct P2P may fall back to DERP relays unless IPv6 or an easy-NAT peer is available.',
        fix: ['Prefer wired Ethernet with public IPv6 if available, or connect to a peer behind an Easy NAT.'],
      }
    case 'nat.no_nat':
      return { title: 'Public IPv4 without NAT', detail: 'Direct inbound and outbound UDP traversal is fully open.', fix: [] }
    case 'nat.udp_blocked':
      return {
        title: 'Outbound UDP blocked by network',
        detail: 'No STUN server responded over UDP. P2P hole-punching cannot succeed; connections will relay via DERP.',
        fix: ['Switch to wired Ethernet with public IPv6 if available, or use TCP/HTTPS DERP relay mode.'],
      }
    case 'nat.single_server':
      return {
        title: 'Outbound UDP reachable (single STUN server responded)',
        detail: 'UDP egress works, though only one STUN server answered so Cone vs. Symmetric behavior could not be compared.',
        fix: [],
      }
    case 'tailscale.self': {
      const name = ev('self_name') || '<hostname>'
      const ips = (f.title || '').match(/[（(](.+)[）)]/)
      const verMatch = (f.detail || '').match(/([\d.]+)/)
      return {
        title: `Local node ${name}${ips ? ` (${cleanRedactedTokensEn(ips[1])})` : ''}`,
        detail: verMatch ? `Tailscale client v${verMatch[1]} is online and healthy.` : 'Tailscale client is running.',
        fix: [],
      }
    }
    case 'tailscale.peer_direct': {
      const peer = ev('peer') || '<hostname>'
      const os = ev('os')
      const rtt = ev('rtt_ms')
      return { title: `${peer}${os ? ` (${os})` : ''}: Direct P2P connection${rtt ? ` (${rtt} ms)` : ''}`, detail: '', fix: [] }
    }
    case 'tailscale.peer_relay':
    case 'tailscale.peer_relay_lan': {
      const peer = ev('peer') || '<hostname>'
      const os = ev('os')
      const derp = ev('derp')
      return {
        title: `${peer}${os ? ` (${os})` : ''}: Relayed via DERP${derp ? ` (${derp})` : ''}`,
        detail: id === 'tailscale.peer_relay_lan'
          ? 'Both peers appear to be on the same network yet are relaying remotely—likely due to Wi-Fi client isolation or host firewall rules.'
          : 'Traffic is currently forwarded through a DERP relay rather than direct P2P.',
        fix: [],
      }
    }
    case 'tailscale.peer_idle': {
      const idlePeers = (f.evidence || [])
        .filter((e) => e.key === 'idle_peer' && e.value)
        .map((e) => cleanRedactedTokensEn(e.value))
      if (idlePeers.length > 0) {
        return {
          title: `${idlePeers.length} online peer${idlePeers.length > 1 ? 's are' : ' is'} idle`,
          detail: `Idle peers: ${idlePeers.join(', ')}. Run Measure RTT & DERP above to wake the tunnel and check direct vs. relay path.`,
          fix: [],
        }
      }
      const peer = ev('peer') || '<hostname>'
      const os = ev('os')
      return {
        title: `${peer}${os ? ` (${os})` : ''}: Online (idle)`,
        detail: 'Run Measure RTT & DERP in the probe deck above to wake the tunnel and test direct vs. relay path.',
        fix: [],
      }
    }
    case 'tailscale.peer_offline': {
      const offlinePeers = (f.evidence || [])
        .filter((e) => e.key === 'offline_peer' && e.value)
        .map((e) => cleanRedactedTokensEn(e.value))
      if (offlinePeers.length > 0) {
        return {
          title: `${offlinePeers.length} offline peer${offlinePeers.length > 1 ? 's' : ''}: ${offlinePeers.join(', ')}`,
          detail: 'These devices are not currently running Tailscale online.',
          fix: [],
        }
      }
      return { title: `${ev('peer') || '<hostname>'}: Offline`, detail: '', fix: [] }
    }
    case 'tailscale.derp_via_proxy': {
      const proxyTun = ev('proxy_tun') || 'TUN'
      const relayedPeers = ev('relayed_peers')
      const fixes = origFix.map((raw, i) => {
        const nl = raw.indexOf('\n')
        if (nl > 0) return `Add the following exclusion snippet to your proxy config:\n${raw.slice(nl + 1)}`
        if (!CJK_RE.test(raw)) return cleanRedactedTokensEn(raw)
        if (i === 0) {
          return 'Add direct rules for Tailscale processes and domains (macOS: `PROCESS-NAME,IPNExtension,DIRECT` and `PROCESS-NAME,Tailscale,DIRECT`; Linux/CLI: `PROCESS-NAME,tailscaled,DIRECT`; Windows: `PROCESS-NAME,tailscaled.exe,DIRECT`, plus `DOMAIN-SUFFIX,tailscale.com,DIRECT`).'
        }
        return 'Run `tongle proxy-check` to inspect L3 split routing, or `tongle proxy-check --print-override --override-format clash-script` to export a non-destructive Script.js.'
      })
      if (fixes.length === 0) {
        fixes.push('Exclude Tailscale processes (IPNExtension on macOS) and DERP domains from proxy TUN rules (or export Clash Script (.js) in L3), then re-run Measure RTT & DERP.')
      }
      return {
        title: `DERP relay traffic routed via proxy TUN (${proxyTun})`,
        detail: `${relayedPeers ? `Affected relayed peers: ${relayedPeers}. ` : ''}Tailscale relay connections are passing through ${proxyTun}, which can add latency or interfere with direct hole-punching.`,
        fix: fixes,
      }
    }
    case 'tailscale.derp_radar': {
      const preferred = ev('preferred_derp')
      const bestDerp = ev('best_derp') || preferred
      const bestRtt = ev('best_rtt_ms')
      const udp = ev('udp')
      const ipv4 = ev('ipv4')
      const ipv6 = ev('ipv6')
      const mappingVaries = ev('mapping_varies')
      const portmapRaw = ev('portmap')
      const portmap = !portmapRaw || portmapRaw.toLowerCase() === 'none' || portmapRaw === '无' ? 'None' : portmapRaw
      const regions = parseDerpTopCSV(ev('derp_top_csv'))
      const top3 = regions
        .slice(0, 3)
        .map((r) => `${r.code.toUpperCase()} (${translateDerpNameEn(r.code, r.name)}) ${Math.round(r.rttMs)} ms`)
        .join(', ')
      const bestName = bestDerp ? translateDerpNameEn(bestDerp, '') : ''
      const bestLabel = bestDerp ? `${bestDerp.toUpperCase()}${bestName && bestName !== bestDerp.toUpperCase() ? ` (${bestName})` : ''}` : 'Netcheck'
      const caps = [
        udp ? `UDP ${udp}` : '',
        ipv4 ? `IPv4 ${ipv4}` : '',
        ipv6 ? `IPv6 ${ipv6}` : '',
        `Portmap ${portmap}`,
        mappingVaries ? `Mapping varies: ${mappingVaries}` : '',
      ]
        .filter(Boolean)
        .join(' · ')
      return {
        title: `DERP relay radar: ${bestLabel}${bestRtt ? ` ${bestRtt} ms` : ''}`,
        detail: [top3 ? `Top relays: ${top3}` : '', caps].filter(Boolean).join('. '),
        fix: f.severity === 'warn'
          ? ['Review L3 proxy split-routing and L4 UDP/NAT settings if nearby DERP relays show high latency.']
          : [],
      }
    }
    case 'tailscale.not_installed':
      return { title: 'Tailscale CLI not found', detail: 'Install Tailscale to enable encrypted cross-subnet device mesh.', fix: [] }
    case 'tailscale.not_running':
      return { title: 'Tailscale client is not running', detail: 'Start and sign in to Tailscale, then re-run diagnostics.', fix: [] }
    case 'tailscale.no_peers':
      return { title: 'No other Tailscale peers found', detail: 'Sign in on a second device with the same tailnet account.', fix: [] }
    case 'peer.proxy_arp':
      return {
        title: f.severity === 'fail' ? 'Gateway Proxy-ARP isolation detected (LAN peer blocked)' : 'Gateway Proxy-ARP detected (L3 partially reachable)',
        detail: "The peer's MAC address matches the gateway, confirming L2 client isolation.",
        fix: ['Use Tailscale / EasyTier virtual IPs instead of raw LAN IPs to reach this peer.'],
      }
    case 'peer.target_is_mesh': {
      const target = ev('target')
      const routeIface = ev('route_iface')
      return {
        title: `${target || 'Target'} routes via ${routeIface || 'a mesh virtual interface'} — LAN ARP isolation check skipped`,
        detail: 'The target is reachable over a ZeroTier / EasyTier / WireGuard encrypted mesh. Mesh traffic is unaffected by L2 ARP isolation; service ports are still probed below.',
        fix: [],
      }
    }
    case 'peer.stream_partial':
      return {
        title: 'Sunshine pairing ports are open, but session port 48010 is unreachable',
        detail: 'This is the classic Moonlight symptom: the host is discoverable and pairing succeeds, but starting a stream stalls or shows a black screen because RTSP 48010 (or the UDP 47998–48000 media ports) is blocked.',
        fix: [
          'On the host firewall, allow the full Sunshine port group for mesh interfaces (Tailscale / EasyTier / ZeroTier): TCP 47984, 47989, 47990, 48010 and UDP 47998–48000, 48002, 48010.',
          'If streaming over a mesh tunnel shows a black screen, lower the Moonlight resolution / bitrate or verify the mesh interface MTU (1280–1380 recommended).',
        ],
      }
    case 'peer.l2_ok':
      return { title: 'Direct L2 LAN reachability confirmed (no client isolation)', detail: '', fix: [] }
    case 'peer.arp_incomplete':
      return { title: 'ARP resolution incomplete — peer unreachable on LAN', detail: 'Target may be offline, on another VLAN, or isolated by the switch.', fix: [] }
    case 'peer.port_open':
      return { title: `Target TCP port ${ev('port') || ''} is open`, detail: '', fix: [] }
    case 'peer.port_closed':
      return { title: `Target TCP port ${ev('port') || ''} refused connection`, detail: 'Host is reachable, but the service is not listening on that port.', fix: [] }
    case 'peer.port_filtered':
      return { title: `Target TCP port ${ev('port') || ''} timed out (filtered)`, detail: 'Check Windows Defender / macOS firewall rules on the target host.', fix: [] }
    case 'stream.iface_error':
      return {
        title: 'Failed to read local network interfaces — mesh protection status unknown',
        detail: "Tongle could not enumerate this machine's interfaces, so it cannot confirm whether remote-control services are bound only to mesh virtual interfaces. Local port probe results remain valid.",
        fix: ['Re-run `tongle diagnose` and try again.', 'If the error persists, attach the full error below to a project issue.'],
      }
    case 'stream.sunshine_ready': {
      const ports = ev('open_ports')
      return {
        title: 'Sunshine / Apollo streaming host is running',
        detail: `Detected streaming ports listening locally: ${ports || 'Sunshine port group'}. For remote play, allow UDP 47998–48000 through the firewall. When streaming over Tailscale / EasyTier / ZeroTier, cap Moonlight bitrate to the tunnel's real bandwidth and watch the mesh interface MTU.`,
        fix: [],
      }
    }
    case 'stream.sunshine_partial': {
      const ports = ev('open_ports')
      return {
        title: 'Sunshine console is online, but session port 48010 is not ready',
        detail: `This host is listening on ${ports || 'some Sunshine ports'}, but TCP 48010 (the Moonlight RTSP session entry) was not detected. Sunshine may not have fully started, the virtual display may be misbehaving, or 48010 is blocked by a firewall.`,
        fix: [
          'Check that the Sunshine service is running. If you recently updated the virtual display or GPU driver, restart Sunshine and re-run.',
          'Allow TCP 48010 and UDP 47998–48000, 48002, 48010 in the firewall, and confirm the rules apply only to mesh virtual interfaces.',
        ],
      }
    }
    case 'stream.rdp_ready': {
      const os = ev('os')
      return {
        title: 'Remote Desktop service is enabled (TCP 3389)',
        detail: `This host is listening on TCP 3389${os ? ` (${os})` : ''}. Keep UDP 3389 (RDP Shortpath) open and enable Network Level Authentication (NLA) for smoother, safer sessions.`,
        fix: [],
      }
    }
    case 'stream.other_host': {
      const ports = ev('open_ports')
      return {
        title: 'Other remote-control / development services are listening',
        detail: `Detected locally listening services: ${ports || 'unknown ports'}. Confirm they only bind to loopback or a mesh virtual interface.`,
        fix: [],
      }
    }
    case 'stream.mesh_protected': {
      const addrs = ev('mesh_addrs')
      return {
        title: 'Remote-control / streaming host has a dedicated mesh channel',
        detail: `Active mesh virtual addresses: ${addrs || 'detected'}. Use these addresses in Moonlight / Remote Desktop, and bind inbound rules for 3389 and the Sunshine port group to the mesh interface only.`,
        fix: [],
      }
    }
    case 'stream.exposure_notice': {
      const ports = ev('host_ports')
      return {
        title: 'Remote-control / streaming services are exposed without mesh protection',
        detail: `This machine provides Remote Desktop / streaming services (${ports || 'host ports'}), but no active Tailscale, EasyTier, ZeroTier, or WireGuard mesh interface was detected.`,
        fix: [
          'Install and sign in to Tailscale / EasyTier / ZeroTier so host and clients share the same virtual mesh.',
          'Limit inbound firewall rules for 3389 and the Sunshine port group to the mesh virtual interface only.',
        ],
      }
    }
    case 'stream.client_mode':
      return {
        title: 'No Sunshine or Remote Desktop host service is running (client mode is fine)',
        detail: 'If this computer only connects to other hosts, this state is normal. To use it as a controlled host, start Sunshine or enable Remote Desktop and re-run tongle.',
        fix: [],
      }
    case 'firewall.mesh_public_profile': {
      const iface = ev('iface') || ev('mesh_iface') || 'mesh interface'
      return {
        title: `Mesh interface (${iface}) is classified as a Public firewall profile`,
        detail: 'Windows Firewall applies strict inbound blocking on Public profiles, which frequently drops Sunshine, Moonlight, RDP, or peer probes even when mesh routing works.',
        fix: [
          'Open the Read-Only Hardening Preview below (or run `tongle fix --dry-run`) to copy the PowerShell command that sets the mesh interface profile to Private.',
        ],
      }
    }
    case 'firewall.host_exposed_public': {
      const ports = ev('ports') || ev('host_ports') || 'remote-control ports'
      return {
        title: `Remote-control host ports (${ports}) appear exposed on a public or non-mesh firewall scope`,
        detail: 'Inbound rules allow access beyond loopback or mesh interfaces, increasing exposure on shared Wi-Fi or campus networks.',
        fix: [
          'Scope inbound firewall rules for Sunshine / RDP exclusively to your mesh virtual interface or Private network profile.',
        ],
      }
    }
    case 'firewall.macos_stealth_notice':
      return {
        title: 'macOS firewall stealth mode is enabled',
        detail: 'Stealth mode suppresses ICMP ping and unsolicited probes. Direct TCP/UDP streaming sessions may still work once allowed, but diagnostics can appear filtered.',
        fix: [
          'Keep Stealth Mode off temporarily while troubleshooting peer reachability, or allow Sunshine / Echo probes in System Settings → Network → Firewall.',
        ],
      }
    case 'firewall.linux_active_notice': {
      const fw = ev('firewall') || ev('backend') || 'host firewall'
      return {
        title: `Linux firewall (${fw}) is active — verify mesh inbound rules`,
        detail: 'Inbound UDP/TCP traffic for Sunshine or peer echo probes must be permitted on the mesh virtual interface.',
        fix: [
          'Check the Read-Only Hardening Preview below (or run `tongle fix --dry-run`) for copyable ufw / firewalld rules scoped to the mesh interface.',
        ],
      }
    }
    case 'firewall.inbound_ok': {
      const fw = ev('firewall') || ev('profile') || ''
      return {
        title: `Host firewall inbound policy looks clear for mesh streaming${fw ? ` (${fw})` : ''}`,
        detail: 'No Public-profile mesh blockage or overly broad inbound exposure was detected.',
        fix: [],
      }
    }
    case 'firewall.inspect_limited':
      return {
        title: 'Host firewall inspection requires elevated permissions or is unavailable',
        detail: 'Tongle remained strictly read-only and could not inspect all firewall rules. Re-run with appropriate privileges or inspect rules manually if connections time out.',
        fix: [],
      }
    case 'mesh.not_detected':
      return {
        title: 'No EasyTier or ZeroTier peer mesh detected',
        detail: 'Only standard OS interfaces (or Tailscale) were found. Skip this chapter if you do not use EasyTier or ZeroTier.',
        fix: [],
      }
    case 'mesh.nic_active': {
      const mesh = ev('mesh') || ev('iface') || 'mesh'
      const iface = ev('iface')
      return {
        title: `Active ${mesh} virtual interface${iface ? ` (${iface})` : ''}`,
        detail: 'A third-party mesh interface is up locally; verify proxy split-routing rules if traffic stalls.',
        fix: [],
      }
    }
    case 'mesh.easytier_self': {
      const ip = ev('ip') || ev('self_ip') || ev('virtual_ip') || '<Mesh IP>'
      return {
        title: `EasyTier node online (${ip})`,
        detail: 'EasyTier CLI reported an active local virtual node.',
        fix: [],
      }
    }
    case 'mesh.easytier_direct': {
      const peer = ev('peer') || '<hostname>'
      const rtt = ev('rtt_ms')
      return {
        title: `EasyTier peer ${peer}: Direct P2P${rtt ? ` (${rtt} ms)` : ''}`,
        detail: '',
        fix: [],
      }
    }
    case 'mesh.easytier_relay': {
      const peer = ev('peer') || '<hostname>'
      const rtt = ev('rtt_ms')
      return {
        title: `EasyTier peer ${peer}: Relayed${rtt ? ` (${rtt} ms)` : ''}`,
        detail: 'Traffic is traversing an EasyTier relay node instead of a direct UDP tunnel.',
        fix: ['Check NAT type in L4 and ensure UDP hole-punching traffic bypasses proxy TUN rules.'],
      }
    }
    case 'mesh.zerotier_self': {
      const id = ev('node_id') || ev('self_id') || ev('addr') || ''
      return {
        title: `ZeroTier node online${id ? ` (${id})` : ''}`,
        detail: 'ZeroTier local daemon is active and ready to manage virtual networks.',
        fix: [],
      }
    }
    case 'mesh.zerotier_network_unauth': {
      const net = ev('network_id') || ev('subnet') || ev('mesh') || 'network'
      return {
        title: `ZeroTier network ${net} is awaiting authorization`,
        detail: 'This device has joined the network but has not been authorized in ZeroTier Central yet, so no virtual IP or peer routing is active.',
        fix: ['Approve this node ID in your ZeroTier Central controller console and re-run diagnostics.'],
      }
    }
    case 'mesh.zerotier_direct': {
      const peer = ev('peer') || '<hostname>'
      const rtt = ev('rtt_ms')
      return {
        title: `ZeroTier peer ${peer}: Direct P2P${rtt ? ` (${rtt} ms)` : ''}`,
        detail: '',
        fix: [],
      }
    }
    case 'mesh.zerotier_relay': {
      const peer = ev('peer') || '<hostname>'
      const rtt = ev('rtt_ms')
      return {
        title: `ZeroTier peer ${peer}: Relayed via root/planet${rtt ? ` (${rtt} ms)` : ''}`,
        detail: 'Packets are being forwarded through a ZeroTier relay instead of direct peer-to-peer.',
        fix: ['Verify NAT mapping in L4 and ensure host firewall rules allow ZeroTier UDP 9993.'],
      }
    }
    case 'proxy.dns_fakeip_hijack': {
      const domain = ev('domain') || ev('host') || 'mesh/streaming domains'
      const fakeIp = ev('resolved_ip') || ev('ip')
      return {
        title: `Proxy Fake-IP DNS hijack detected${fakeIp ? ` (${fakeIp})` : ''}`,
        detail: `Queries for ${domain} returned a synthetic proxy Fake-IP address instead of the real endpoint, which can disrupt peer discovery or direct mesh connectivity.`,
        fix: preserveCodeFixes([
          'Add the affected domains to dns.fake-ip-filter (or append via Script.js below to avoid overwriting existing subscription lists):',
          'Also prepend direct process and domain rules (macOS uses IPNExtension / Tailscale / Moonlight; Windows uses .exe names):',
          'For Clash Verge Rev, prefer `tongle proxy-check --print-override --override-format clash-script` (or Clash Script (.js) in L3) to append non-destructively to Script.js, then reactivate your profile and re-run `tongle diagnose`.',
        ]),
      }
    }
    case 'probe.udp_unreachable': {
      const target = ev('target') || ev('pairing') || 'target listener'
      return {
        title: `Dual-end UDP probe unreachable (${target})`,
        detail: 'No authenticated UDP echo response was received. Confirm the host 90s listener is active, the pairing code matches, and the host firewall allows inbound UDP.',
        fix: [
          'Re-start the 90s Host Echo listener on the controlled machine and copy a fresh pairing code.',
          'Check the F1 Host Firewall chapter or allow the probe UDP port on your mesh interface.',
        ],
      }
    }
    case 'probe.mtu_ok': {
      const mtu = ev('path_mtu')
      const pkt = ev('sunshine_packet_size')
      return {
        title: `Path MTU verified${mtu ? `: ${mtu} B` : ''}${pkt ? ` (Sunshine packet size ${pkt} B)` : ''}`,
        detail: ev('df_enforced') === 'true'
          ? 'DF (Don’t Fragment) probing confirmed unfragmented UDP delivery across the tunnel.'
          : 'Path MTU check passed with best-effort DF handling.',
        fix: [],
      }
    }
    case 'probe.mtu_blackhole': {
      const mtu = ev('path_mtu')
      const pkt = ev('sunshine_packet_size')
      return {
        title: `Path MTU blackhole detected${mtu ? ` (safe ceiling ${mtu} B)` : ''}`,
        detail: 'Oversized UDP frames were silently dropped across the tunnel—a common cause of Moonlight black screens or stuttering right after pairing.',
        fix: [
          pkt
            ? `Set Sunshine packet_size to ${pkt} B (or lower) and match the mesh interface MTU accordingly.`
            : 'Lower Sunshine packet_size (e.g. 1180–1240 B) and check mesh interface MTU.',
        ],
      }
    }
    case 'probe.jitter_excellent': {
      const p50 = ev('rtt_p50_ms')
      const jitter = ev('jitter_ms')
      return {
        title: `Streaming jitter excellent${p50 ? ` (P50 ${p50} ms` : ''}${jitter ? `${p50 ? ', ' : ' ('}jitter ${jitter} ms)` : p50 ? ')' : ''}`,
        detail: 'Packet pacing is tight and well-suited for low-latency 60fps remote play.',
        fix: [],
      }
    }
    case 'probe.jitter_moderate': {
      const p99 = ev('rtt_p99_ms')
      const jitter = ev('jitter_ms')
      return {
        title: `Moderate streaming jitter detected${jitter ? ` (${jitter} ms)` : ''}${p99 ? ` · P99 ${p99} ms` : ''}`,
        detail: 'Frame pacing shows occasional spikes that may cause minor micro-stutter on high bitrates.',
        fix: ['Prefer wired Ethernet or lower Moonlight bitrate slightly if spikes repeat.'],
      }
    }
    case 'probe.jitter_severe': {
      const p99 = ev('rtt_p99_ms')
      const jitter = ev('jitter_ms')
      const loss = ev('loss_pct')
      return {
        title: `Severe streaming jitter${jitter ? ` (${jitter} ms)` : ''}${loss ? ` · loss ${loss}%` : ''}${p99 ? ` · P99 ${p99} ms` : ''}`,
        detail: 'High delay variance or packet loss will cause visible stutter, macro-blocking, or disconnects.',
        fix: ['Switch to wired Ethernet, verify the peer is Direct P2P (not relayed), and cap bitrate to the recommended ceiling.'],
      }
    }
    case 'probe.stream_prescription': {
      const recMbps = ev('recommended_mbps')
      const recRes = ev('recommended_res')
      const pkt = ev('sunshine_packet_size')
      const ach = ev('achieved_mbps')
      const dirRaw = ev('direction').toLowerCase()
      const dirLabel = dirRaw === 'uplink' ? 'Uplink (Viewer → Host)' : dirRaw === 'downlink' ? 'Downlink (Host → Viewer)' : ''
      return {
        title: `Streaming prescription${dirLabel ? ` · ${dirLabel}` : ''}: ${recMbps ? `${recMbps} Mbps` : 'auto'}${recRes ? ` · ${recRes}` : ''}`,
        detail: [
          dirLabel,
          ach ? `Measured ${ach} Mbps` : '',
          pkt ? `Sunshine packet_size ${pkt} B` : '',
          ev('rtt_p50_ms') ? `P50 ${ev('rtt_p50_ms')} ms` : '',
          ev('rtt_p99_ms') ? `P99 ${ev('rtt_p99_ms')} ms` : '',
          ev('loss_pct') ? `loss ${ev('loss_pct')}%` : '',
        ]
          .filter(Boolean)
          .join(' · '),
        fix: pkt ? [`Apply Sunshine packetsize = ${pkt} and start Moonlight at ${recMbps || 'the recommended'} Mbps (${recRes || 'tuned preset'}).`] : [],
      }
    }
    default:
      return {
        title: cleanRedactedTokensEn(f.title),
        detail: cleanRedactedTokensEn(f.detail),
        fix: origFix.map((s) => cleanRedactedTokensEn(s)),
      }
  }
}

export function deriveModel(rep: Report, lang: Lang): TelemetryModel {
  const map = collectAllFindings(rep)
  const sum = computeSummary(rep)
  const osName = OS_LABELS[rep.os || ''] || rep.os || ''
  const en = lang === 'en'
  const hasTailscale = !!map['tailscale.self']
  const meshHijack = (map['proxy.mesh_route_hijacked'] || [])[0]
  const meshOK = (map['proxy.mesh_route_ok'] || [])[0]
  const meshHijackName = meshHijack ? findEvidence(meshHijack, 'mesh') : ''
  const meshHijackSubnet = meshHijack ? findEvidence(meshHijack, 'subnet') : ''
  const meshOKName = meshOK ? findEvidence(meshOK, 'mesh') : ''

  let headline = en ? 'Ready for Direct Connection' : '网络直连正常'
  let lead = en
    ? 'Uplink, routing rules, and Tailscale tunnels are clear with no conflicts detected.'
    : '物理出口、路由分流与 Tailscale 通道均无冲突，设备间可直接建立低延迟连接。'
  if (meshOK && !hasTailscale) {
    lead = en
      ? `Uplink, split routing, and the ${meshOKName || 'third-party mesh'} channel are clear with no conflicts detected.`
      : `物理出口、路由分流与 ${meshOKName || '第三方组网'} 通道均无冲突，设备间可直接建立低延迟连接。`
  }

  if (map['netinfo.no_default_route'] || map['netinfo.offline']) {
    headline = en ? 'No Internet Uplink' : '当前未接入外网'
    lead = en
      ? 'No active default route found. Connect to Wi-Fi or Ethernet and complete captive portal login.'
      : '系统未发现有效默认路由，请先连接网络并完成认证。'
  } else if (meshHijack) {
    headline = en ? 'Proxy TUN Capturing Mesh Traffic' : '代理 TUN 接管了组网路由'
    lead = en
      ? `Traffic to ${meshHijackSubnet || meshHijackName || 'the mesh subnet'} is routed into the proxy TUN interface. Add the exclusion snippet in L3 to restore ${meshHijackName || 'mesh'} connectivity.`
      : `发往 ${meshHijackSubnet || '组网网段'} 的流量正进入代理虚拟网卡，按 L3 章节添加排除网段即可恢复 ${meshHijackName || '组网'} 直连。`
  } else if (map['proxy.ts_route_hijacked']) {
    headline = en ? 'Proxy TUN Capturing Tailscale' : '代理 TUN 接管了组网路由'
    lead = en
      ? 'Traffic to 100.64/10 is routed into the proxy TUN interface. Add the exclusion snippet in L3 to restore connectivity.'
      : '发往 100.64/10 的流量正进入代理虚拟网卡，按 L3 章节添加排除网段即可恢复直连。'
  } else if (map['peer.proxy_arp'] && map['peer.proxy_arp'][0].severity === 'fail') {
    headline = en ? 'L2 Client Isolation Detected' : '局域网存在网关设备隔离'
    lead = en
      ? 'Gateway proxy ARP is blocking peer-to-peer LAN traffic. Connect over mesh virtual IPs instead.'
      : '当前子网由网关代答 ARP，同网段设备无法直通，建议改用虚拟组网地址访问。'
  } else if (map['firewall.mesh_public_profile'] && map['firewall.mesh_public_profile'][0].severity === 'fail') {
    headline = en ? 'Mesh Firewall Set to Public' : '组网网卡被设为公用防火墙'
    lead = en
      ? 'The host firewall marks your mesh interface as Public, blocking inbound streaming and peer probes. Check F1 and the hardening preview below.'
      : '系统防火墙将组网虚拟网卡归类为公用网络，入站串流与探测包可能被拦截；可查看 F1 与下方只读加固预览。'
  } else if (map['nat.captive_portal']) {
    headline = en ? 'Captive Portal Login Required' : '当前网络需完成网页登录认证'
    lead = en
      ? 'Unauthenticated campus or hotel Wi-Fi blocks UDP and STUN traversal. Open your browser to finish signing in, then re-run diagnostics.'
      : '当前校园网或酒店 Wi-Fi 尚未完成认证，系统会拦截 UDP 与 STUN 探测，请先打开浏览器完成登录认证后重测。'
  } else if (map['nat.udp_blocked']) {
    headline = en ? 'Outbound UDP Blocked' : '当前网络限制了 UDP 出站'
    lead = en
      ? 'Outbound STUN probes timed out, forcing relays. Wired Ethernet with public IPv6 can bypass this restriction.'
      : 'STUN 探测包未获外网响应，当前仅能经中继转发；若具备公网 IPv6 有线网，改插网线可直连。'
  } else if (sum.fail > 0) {
    headline = en ? `${sum.fail} Connectivity Issue${sum.fail > 1 ? 's' : ''} Found` : `检测到 ${sum.fail} 处连通阻塞`
    lead = en
      ? 'Bottlenecks are pinned to their exact protocol layers below. Follow the red chapters to resolve.'
      : '异常已定位至对应协议层，请参考下方标红章节的处理步骤。'
  } else if (map['nat.via_proxy'] && sum.warn === 1) {
    headline = en ? 'Online · Proxy Handling Egress' : '已联网，代理正接管外网出口'
    lead = en
      ? 'Uplink and split-routing look healthy. Real NAT detection was skipped while proxy TUN is active—disable TUN and re-run to inspect true NAT.'
      : '出口链路与组网分流均正常；因代理 TUN 正在运行，已跳过真实 NAT 类型探测，关闭 TUN 后重测即可获取真实映射。'
  } else if (map['tailscale.peer_relay_lan']) {
    headline = en ? 'LAN Peers Using DERP Relay' : '同网设备当前经中继转发'
    lead = en
      ? 'Peers on the same network fell back to a remote DERP relay, typically due to Wi-Fi isolation or firewall rules.'
      : '双方同处内网但未建立 P2P 直连，通常与无线终端隔离或系统防火墙拦截有关。'
  } else if (sum.warn > 0) {
    headline = en ? `Connected · ${sum.warn} Notice${sum.warn > 1 ? 's' : ''}` : `基础连通正常 · ${sum.warn} 项提醒`
    lead = en
      ? 'Core connectivity works. Review the amber notices below if latency feels high or streaming stalls.'
      : '核心通路未发现阻断；如需优化直连率或降低串流延迟，可核对下方提醒项。'
  }

  const l0: LayerModel = {
    code: 'L1',
    name: en ? 'Uplink NIC' : '物理出口',
    sub: `${osName} ${rep.arch || ''}`.trim(),
    sev: 'info',
    section: 'netinfo',
    summary: en ? 'Default uplink interface and dual-stack reachability' : '默认出口网卡与 IPv4/IPv6 双栈状态',
    metricVal: en ? 'Pending' : '待检测',
    metricSub: en ? 'Default uplink & dual-stack' : '默认出口与双栈状态',
  }
  if (map['netinfo.no_default_route'] || map['netinfo.offline']) {
    l0.sev = 'fail'
    l0.name = en ? 'Offline' : '未联网'
    l0.sub = en ? 'No default route' : '无默认路由'
    l0.metricVal = en ? 'Offline' : '离线'
    l0.metricSub = en ? 'No default route' : '无默认路由'
  } else if (map['netinfo.online']) {
    l0.sev = 'ok'
    const f = map['netinfo.online'][0]
    const m = (f.title || '').match(/^已联网：出口网卡\s+(.+?)，网关\s+(.+)$/)
    const rawNic = m ? m[1] : en ? 'Online' : '已联网'
    const nic = truncateVisual(en ? cleanRedactedTokensEn(rawNic) : rawNic, 16)
    const v6 = map['netinfo.ipv6_public']
      ? en ? 'Public IPv6 OK' : '公网 IPv6 畅通'
      : map['netinfo.ipv6_unreachable']
        ? en ? 'IPv6 unreachable' : 'IPv6 不通'
        : en ? 'IPv4 only' : '仅 IPv4'
    l0.name = nic
    l0.sub = v6
    l0.metricVal = nic
    l0.metricSub = v6
  }

  const l1: LayerModel = {
    code: 'L2',
    name: en ? 'Gateway / LAN' : '网关与对端',
    sub: en ? 'L2 uplink clear' : '二层出口正常',
    sev: l0.sev === 'fail' ? 'fail' : 'ok',
    section: 'netinfo',
    summary: en ? 'Gateway reachability and L2 isolation status' : '默认网关与局域网隔离状态',
  }
  if (map['netinfo.online']) {
    const m = (map['netinfo.online'][0].title || '').match(/网关\s+(.+)$/)
    if (m) l1.sub = en ? `GW ${m[1]}` : `网关 ${m[1]}`
  }
  if (map['peer.proxy_arp']) {
    const f = map['peer.proxy_arp'][0]
    l1.sev = f.severity
    l1.name = f.severity === 'fail' ? (en ? 'Proxy-ARP Block' : 'ARP 代答隔离') : en ? 'Proxy-ARP' : '网关代答'
    l1.sub = f.severity === 'fail' ? (en ? 'LAN peer isolated' : '同网禁互访') : en ? 'L3 partially open' : '三层部分放行'
    l1.section = 'peer'
  } else if (map['peer.l2_ok']) {
    l1.sev = 'ok'
    l1.name = en ? 'LAN Direct OK' : '局域网直通'
    l1.sub = map['peer.port_open'] ? (en ? 'Port open' : '服务端口已通') : en ? 'No isolation' : '二层无隔离'
    l1.section = 'peer'
  } else if (map['peer.arp_incomplete']) {
    l1.sev = 'fail'
    l1.name = en ? 'ARP Incomplete' : 'ARP 无应答'
    l1.sub = en ? 'Offline/isolated' : '对端离线或隔离'
    l1.section = 'peer'
  }
  if (map['peer.stream_partial'] && l1.sev !== 'fail') {
    l1.sev = 'warn'
    l1.name = en ? 'Streaming Partial' : '串流半通'
    l1.sub = en ? 'Pairing OK / 48010 blocked' : '配对通 / 48010 阻断'
    l1.section = 'peer'
  }
  if (map['firewall.mesh_public_profile'] && map['firewall.mesh_public_profile'][0].severity === 'fail' && l1.sev !== 'fail') {
    l1.sev = 'fail'
    l1.name = en ? 'Firewall Public' : '防火墙公用'
    l1.sub = en ? 'Mesh inbound blocked' : '组网入站受阻'
    l1.section = 'firewall'
  } else if (map['firewall.host_exposed_public'] && l1.sev === 'ok') {
    l1.sev = 'warn'
    l1.name = en ? 'Host Exposed' : '端口裸露'
    l1.sub = en ? 'Check F1 scope' : '核对 F1 防火墙'
    l1.section = 'firewall'
  }

  const uplinkSev: Severity = l0.sev === 'fail' || l1.sev === 'fail' ? 'fail' : l0.sev === 'warn' || l1.sev === 'warn' ? 'warn' : l0.sev

  const l2: LayerModel = {
    code: 'L3',
    name: en ? 'Split Routing' : '代理分流',
    sub: en ? 'No TUN active' : '未开启 TUN',
    sev: 'ok',
    section: 'proxy',
    summary: en ? 'Proxy TUN & mesh route conflict check' : '代理 TUN 与组网分流冲突裁判',
    metricVal: en ? 'Direct' : '原生直连',
    metricSub: en ? 'No proxy TUN' : '无代理 TUN',
  }
  let bypass: BypassModel = { active: false, sev: 'ok', tag: 'DIRECT', label: '100.64' }

  if (meshHijack) {
    const mesh = meshHijackName || (en ? 'Mesh' : '组网')
    l2.sev = 'fail'
    l2.name = en ? 'Mesh Hijacked' : `${mesh} 被抢`
    l2.sub = en ? `${mesh} captured` : `${meshHijackSubnet || '虚拟网段'} 被劫持`
    l2.metricVal = l2.name
    l2.metricSub = l2.sub
    bypass = { active: true, sev: 'fail', tag: 'MESH HIJACKED', label: 'MESH' }
  } else if (map['proxy.ts_route_hijacked']) {
    l2.sev = 'fail'
    l2.name = en ? 'TUN Hijack' : 'TUN 抢占组网'
    l2.sub = en ? '100.64/10 captured' : '100.64/10 被劫持'
    l2.metricVal = en ? '100.64 Hijacked' : '100.64/10 被抢'
    l2.metricSub = l2.sub
    bypass = { active: true, sev: 'fail', tag: '100.64 HIJACKED', label: '100.64' }
  } else if (!hasTailscale && meshOK) {
    const mesh = meshOKName || (en ? 'Mesh' : '组网')
    l2.sev = 'ok'
    l2.name = en ? mesh : `${mesh} 分流`
    l2.sub = en ? `${mesh} bypassed` : `${mesh} 已绕过`
    l2.metricVal = l2.name
    l2.metricSub = l2.sub
  } else if (map['proxy.lan_captured'] || map['proxy.magicdns_fakeip']) {
    l2.sev = 'warn'
    l2.name = map['proxy.magicdns_fakeip'] ? (en ? 'Fake-IP Risk' : 'Fake-IP 污染') : en ? 'LAN via Proxy' : '内网进代理'
    l2.sub = en ? 'Adjust exclusions' : '建议加排除项'
    l2.metricVal = l2.name
    l2.metricSub = l2.sub
  } else if (map['proxy.endpoint_via_tun']) {
    const f = map['proxy.endpoint_via_tun'][0]
    l2.sev = f.severity
    l2.name = f.severity === 'warn' ? (en ? 'Egress via TUN' : '打洞经 TUN') : en ? 'Split OK' : '拆分正常'
    l2.sub = f.severity === 'warn' ? (en ? 'May limit P2P' : '影响直连率') : en ? 'Mesh bypassed' : '组网已绕过'
    l2.metricVal = l2.name
    l2.metricSub = l2.sub
  } else if (map['proxy.tun_detected']) {
    const tun = map['proxy.tun_detected'][0].title.replace(/^检测到开启了代理 TUN 网卡：/, '')
    const tunShort = truncateVisual(tun, 12)
    l2.sev = 'ok'
    l2.name = tunShort
    l2.sub = map['proxy.ts_route_ok'] ? (en ? '100.64 bypassed' : '100.64/10 已绕过') : en ? 'TUN running' : 'TUN 运行中'
    l2.metricVal = tunShort
    l2.metricSub = l2.sub
  }
  if (map['proxy.config_missing_excludes'] && l2.sev === 'ok') {
    l2.sev = 'warn'
    l2.name = en ? 'Missing Excludes' : '配置缺排除项'
    l2.sub = en ? 'Export override' : '可导出覆写 YAML'
    l2.metricVal = l2.name
    l2.metricSub = l2.sub
  }
  if (map['proxy.ts_route_ok'] && bypass.sev !== 'fail') {
    bypass = { active: true, sev: 'ok', tag: '100.64 BYPASS OK', label: '100.64' }
  } else if (!hasTailscale && meshOK && bypass.sev !== 'fail') {
    bypass = { active: true, sev: 'ok', tag: 'MESH BYPASS OK', label: 'MESH' }
  }

  const l3: LayerModel = {
    code: 'L4',
    name: en ? 'NAT Cone' : 'NAT 锥体',
    sub: en ? 'Not probed' : '未探测',
    sev: 'skip',
    section: 'nat',
    summary: en ? 'Multi-STUN UDP port mapping test' : '多 STUN UDP 映射与穿透难度',
    metricVal: en ? 'Unprobed' : '未探测',
    metricSub: en ? 'STUN skipped' : 'STUN 未执行',
  }
  if (map['nat.captive_portal']) {
    l3.sev = 'fail'; l3.name = en ? 'Portal Login' : '需网页认证'; l3.sub = en ? 'Authenticate in browser' : '先打开浏览器认证'
  } else {
    if (map['nat.no_nat']) {
      l3.sev = 'ok'; l3.name = en ? 'No NAT' : '无 NAT'; l3.sub = en ? 'Public IPv4' : '公网直连'
    } else if (map['nat.easy']) {
      l3.sev = 'ok'; l3.name = en ? 'Easy NAT' : '容易打洞'; l3.sub = en ? 'Cone mapping' : '锥型映射'
    } else if (map['nat.hard']) {
      l3.sev = 'warn'; l3.name = en ? 'Hard NAT' : '对称 NAT'; l3.sub = en ? 'Symmetric' : '端口变化'
    } else if (map['nat.udp_blocked']) {
      l3.sev = 'fail'; l3.name = en ? 'UDP Blocked' : 'UDP 受限'; l3.sub = en ? 'Relay only' : '仅能中继'
    } else if (map['nat.via_proxy']) {
      l3.sev = 'warn'; l3.name = en ? 'Skipped' : '代理跳过'; l3.sub = en ? 'Turn off TUN' : '关 TUN 重测'
    } else if (map['nat.single_server']) {
      l3.sev = 'info'; l3.name = en ? 'UDP Open' : 'UDP 可通'; l3.sub = en ? '1 STUN reply' : '单台响应'
    }
    if (
      map['nat.bypassed_proxy_tun'] &&
      (map['nat.no_nat'] || map['nat.easy'] || map['nat.hard'] || map['nat.single_server'])
    ) {
      l3.sub = en ? 'TUN bypassed' : '绕过 TUN 实测'
    }
  }
  l3.metricVal = l3.name
  l3.metricSub = l3.sub

  const l4: LayerModel = {
    code: 'L5',
    name: 'Tailscale',
    sub: en ? 'Not installed' : '未启用',
    sev: 'skip',
    section: 'tailscale',
    summary: en ? 'Mesh node status and P2P latency' : '组网节点状态与直连延迟',
    metricVal: en ? 'Not Installed' : '未启用',
    metricSub: en ? 'No CLI found' : '未安装客户端',
  }
  const directs = map['tailscale.peer_direct'] || []
  const relays = (map['tailscale.peer_relay'] || []).concat(map['tailscale.peer_relay_lan'] || [])
  const meshDirects = (map['mesh.easytier_direct'] || []).concat(map['mesh.zerotier_direct'] || [])
  const meshRelays = (map['mesh.easytier_relay'] || []).concat(map['mesh.zerotier_relay'] || [])
  const meshUnauth = map['mesh.zerotier_network_unauth'] || []
  const meshSelf = !!(map['mesh.easytier_self'] || map['mesh.zerotier_self'])

  if (map['tailscale.not_running']) {
    l4.sev = 'warn'; l4.name = en ? 'Stopped' : '未启动'; l4.sub = en ? 'Start client' : '请登录启动'
  } else if (map['tailscale.self']) {
    const allDirects = directs.concat(meshDirects)
    const allRelays = relays.concat(meshRelays)
    if (allRelays.length > 0) {
      l4.sev = 'warn'
      l4.name = en ? `${allDirects.length} Direct / ${allRelays.length} Relay` : `${allDirects.length} 直连 / ${allRelays.length} 中继`
      l4.sub = map['tailscale.peer_relay_lan'] ? (en ? 'LAN relayed' : '同网绕中继') : en ? 'Relayed peer' : '含中继节点'
      if (relays.length === 0 && meshRelays.length > 0) l4.section = 'mesh'
    } else if (allDirects.length > 0) {
      const rtt = findEvidence(allDirects[0], 'rtt_ms')
      l4.sev = 'ok'
      l4.name = en ? `${allDirects.length} Direct P2P` : `${allDirects.length} 台直连`
      l4.sub = rtt ? `${rtt} ms RTT` : en ? 'Direct OK' : 'P2P 畅通'
      if (directs.length === 0 && meshDirects.length > 0) l4.section = 'mesh'
    } else if (meshUnauth.length > 0) {
      l4.sev = 'warn'; l4.name = en ? 'Mesh Unauth' : '组网待授权'; l4.sub = en ? 'See M1' : '查 M1 详情'; l4.section = 'mesh'
    } else if (map['tailscale.health']) {
      l4.sev = 'warn'; l4.name = en ? 'Health Warn' : '状态告警'; l4.sub = en ? 'See L5' : '查 L5 详情'
    } else if (map['tailscale.peer_idle']) {
      const idleCnt = map['tailscale.peer_idle'].length
      l4.sev = 'info'; l4.name = en ? `${idleCnt} Idle` : `${idleCnt} 台待机`; l4.sub = en ? 'Ping to test' : '可实测延迟'
    } else {
      l4.sev = 'info'; l4.name = en ? 'Node Ready' : '本机在线'; l4.sub = map['tailscale.peer_offline'] ? (en ? 'Peers offline' : '对端离线') : en ? 'No peers' : '无其他节点'
    }
  }
  if (!hasTailscale && (meshDirects.length > 0 || meshRelays.length > 0 || meshUnauth.length > 0 || meshSelf)) {
    const meshLabel = map['mesh.easytier_self'] || map['mesh.easytier_direct'] || map['mesh.easytier_relay']
      ? 'EasyTier'
      : 'ZeroTier'
    l4.section = 'mesh'
    if (meshRelays.length > 0) {
      l4.sev = 'warn'
      l4.name = en ? `${meshDirects.length} Direct / ${meshRelays.length} Relay` : `${meshDirects.length} 直连 / ${meshRelays.length} 中继`
      l4.sub = en ? `${meshLabel} relayed` : `${meshLabel} 经中继`
    } else if (meshUnauth.length > 0) {
      l4.sev = 'warn'
      l4.name = en ? 'Unauth Net' : '网络待授权'
      l4.sub = meshLabel
    } else if (meshDirects.length > 0) {
      const rtt = findEvidence(meshDirects[0], 'rtt_ms')
      l4.sev = 'ok'
      l4.name = en ? `${meshDirects.length} Direct P2P` : `${meshDirects.length} 台直连`
      l4.sub = rtt ? `${meshLabel} · ${rtt} ms` : `${meshLabel} Direct`
    } else {
      l4.sev = 'info'
      l4.name = meshLabel
      l4.sub = en ? 'Mesh node ready' : '节点已在线'
    }
  } else if (!hasTailscale && meshOK) {
    const mesh = meshOKName || (en ? 'Mesh' : '组网')
    l4.sev = 'info'
    l4.name = mesh
    l4.sub = en ? 'Third-party mesh' : '分流正常'
    l4.section = 'proxy'
  }
  l4.metricVal = l4.name
  l4.metricSub = l4.sub

  const layers = [l0, l1, l2, l3, l4]
  let priorityIdx = layers.findIndex((x) => x.sev === 'fail')
  if (priorityIdx < 0) priorityIdx = layers.findIndex((x) => x.sev === 'warn')
  if (priorityIdx < 0) priorityIdx = l4.sev === 'ok' ? 4 : 0

  return {
    headline,
    lead,
    worst: worstSev(sum),
    sum,
    layers,
    priorityIdx,
    uplinkMetric: { val: l1.sev === 'fail' ? l1.name : l0.metricVal || l0.name, sub: `${l0.sub} · ${l1.sub}`, sev: uplinkSev },
    bypass,
  }
}

function mdCell(value: string): string {
  return String(value ?? '').replace(/\|/g, '\\|').replace(/\r?\n+/g, ' ').trim()
}

export function buildMarkdownSummary(rep: Report | null, tel: TelemetryModel | null, lang: Lang, redacted: boolean, fallbackVersion = 'v0.2'): string {
  if (!rep) return ''
  const en = lang === 'en'
  const version = rep.version || fallbackVersion
  const osName = OS_LABELS[rep.os || ''] || rep.os || 'unknown'
  const platform = `${osName} ${rep.arch || ''}`.trim()
  const redactMark = redacted ? (en ? '🛡 Masked' : '🛡 已脱敏') : en ? '⚠️ Raw local values' : '⚠️ 显示本机原值'

  const lines: string[] = [
    en ? '### TONGLE · Cross-Stack Streaming & Mesh Diagnostics' : '### 通了 TONGLE · 远控与串流跨层诊断',
    '',
  ]
  if (tel) {
    lines.push(`**${en ? 'Verdict' : '核心结论'}:** ${mdCell(tel.headline)}`)
    const s = tel.sum
    lines.push(`**${en ? 'Summary' : '诊断汇总'}:** ${en ? `${s.ok} Clear · ${s.warn} Notice · ${s.fail} Blocked` : `${s.ok} 通路 · ${s.warn} 提醒 · ${s.fail} 阻塞`}`)
  }
  lines.push(`**${en ? 'Tool & Platform' : '工具版本与平台'}:** ${mdCell(`${version} · ${platform}`)}`)
  lines.push(`**${en ? 'Privacy' : '脱敏状态'}:** ${redactMark}`)
  lines.push('')
  lines.push(en ? '| Layer | Status | Summary |' : '| 层级 | 状态 | 结论 |')
  lines.push('| --- | --- | --- |')
  const sevGlyph: Record<Severity, string> = { ok: '✅', info: 'ℹ️', warn: '⚠️', fail: '⛔', skip: '➖' }
  if (tel) {
    for (const layer of tel.layers) {
      lines.push(`| ${mdCell(layer.code)} · ${mdCell(layer.name)} | ${sevGlyph[layer.sev]} ${mdCell(I18N[lang].marks[layer.sev])} | ${mdCell(layer.sub)} |`)
    }
  }
  lines.push('')

  const formatLine = (f: Finding, sec: Section) => {
    const meta = CHECK_META[sec.check_id] || { tag: sec.check_id }
    const title = en ? localizeFindingForEn(f).title : f.title
    const g = f.severity === 'fail' ? '⛔' : f.severity === 'warn' ? '⚠️' : f.severity === 'ok' ? '✅' : 'ℹ️'
    return `- ${g} **${mdCell(meta.tag)}** ${mdCell(title)} · \`${mdCell(f.id)}\``
  }

  const sections = sortedSections(rep)
  const attention: string[] = []
  const streamItems: string[] = []
  for (const sec of sections) {
    for (const f of sec.findings || []) {
      if (f.severity === 'fail' || f.severity === 'warn') attention.push(formatLine(f, sec))
      if (String(f.id || '').startsWith('stream.')) streamItems.push(formatLine(f, sec))
    }
  }

  lines.push(en ? '#### Needs Attention' : '#### 需要关注')
  lines.push(...(attention.length > 0 ? attention : [en ? '- None — no blockers or notices.' : '- 无 — 当前没有阻塞或提醒。']))
  lines.push('')
  lines.push(en ? '#### Streaming & Remote Host' : '#### 远控与串流宿主')
  lines.push(...(streamItems.length > 0 ? streamItems : [en ? '- No streaming chapter in this report.' : '- 本报告未包含串流章节。']))
  return lines.join('\n')
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text)
      return true
    }
  } catch {
    // Fallback below
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  } catch {
    return false
  }
}
