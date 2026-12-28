// Package firewall 检查本机防火墙状态、网卡网络类别以及远控/串流端口的入站策略冲突。
//
// 本检查 100% 只读：只通过 127.0.0.1 TCP Dial 探测本机端口（禁止监听端口，避免 Windows 弹窗），
// 外部命令统一通过 sysexec.Runner 调用，不需要管理员权限即可优雅降级。
package firewall

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// HostPorts 是本检查关注的本机远控 / 串流宿主端口。
var HostPorts = []int{3389, 47984, 47989, 47990, 48010, 5900}

const localProbeTimeout = 120 * time.Millisecond

// Check 实现 engine.Check。
type Check struct {
	probeLocal func(ctx context.Context, ports []int) map[int]bool
	goos       string // 仅测试注入用；为空时取 runtime.GOOS
}

// New 创建防火墙检查项。
func New() *Check {
	return &Check{probeLocal: defaultProbeLocal}
}

func (*Check) ID() string    { return "firewall" }
func (*Check) Title() string { return "本机防火墙与入站策略" }

// Facts 是 Analyze 需要的全部原始事实，方便完全离线单测。
type Facts struct {
	OS          string
	Ifaces      []platform.Interface
	IfacesErr   error
	OpenPorts   map[int]bool
	Win         *WinFirewallState
	Darwin      *DarwinFirewallState
	Linux       *LinuxFirewallState
	Limited     bool
	LimitReason string
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	goos := c.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	f := Facts{OS: goos}

	if env != nil && env.Platform != nil {
		f.Ifaces, f.IfacesErr = env.Platform.Interfaces(ctx)
	}

	probe := c.probeLocal
	if probe == nil {
		probe = defaultProbeLocal
	}
	f.OpenPorts = probe(ctx, append([]int(nil), HostPorts...))

	if env == nil || env.Exec == nil {
		f.Limited = true
		f.LimitReason = "缺少系统命令执行器，无法读取本机防火墙策略"
		return Analyze(f)
	}

	switch goos {
	case "windows":
		st, limited, reason := collectWinFirewall(ctx, env.Exec)
		f.Win = st
		f.Limited = limited
		f.LimitReason = reason
	case "darwin":
		st, limited, reason := collectDarwinFirewall(ctx, env.Exec)
		f.Darwin = st
		f.Limited = limited
		f.LimitReason = reason
	case "linux":
		st, limited, reason := collectLinuxFirewall(ctx, env.Exec)
		f.Linux = st
		f.Limited = limited
		f.LimitReason = reason
	default:
		f.Limited = true
		f.LimitReason = fmt.Sprintf("暂不支持读取 %s 系统的防火墙策略", goos)
	}

	return Analyze(f)
}

// defaultProbeLocal 只向 127.0.0.1 发起短超时 TCP 连接探测端口是否监听。
// 严禁改用 net.Listen，否则在 Windows 上会触发防火墙授权弹窗。
func defaultProbeLocal(ctx context.Context, ports []int) map[int]bool {
	out := make(map[int]bool, len(ports))
	if len(ports) == 0 {
		return out
	}
	open := make([]bool, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(idx, p int) {
			defer wg.Done()
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
			d := net.Dialer{Timeout: localProbeTimeout}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return
			}
			_ = conn.Close()
			open[idx] = true
		}(i, port)
	}
	wg.Wait()
	for i, port := range ports {
		if open[i] {
			out[port] = true
		}
	}
	return out
}

// Analyze 纯函数分析本机防火墙与远控/串流宿主端口的关系。
func Analyze(f Facts) []finding.Finding {
	var out []finding.Finding
	hostPorts := collectOpenHostPorts(f.OpenPorts)
	hasHost := len(hostPorts) > 0
	hostPortsText := joinPorts(hostPorts)
	hasMesh := hasActiveMesh(f.Ifaces)

	if f.Win != nil {
		out = append(out, analyzeWin(f, hostPorts, hasHost, hostPortsText, hasMesh)...)
	}
	if f.Darwin != nil {
		out = append(out, analyzeDarwin(f.Darwin, hostPorts, hasHost, hostPortsText)...)
	}
	if f.Linux != nil {
		out = append(out, analyzeLinux(f.Linux, f.Ifaces, hostPorts, hasHost, hostPortsText)...)
	}

	if f.Limited {
		reason := strings.TrimSpace(f.LimitReason)
		if reason == "" {
			reason = "系统防火墙命令不可用或权限不足"
		}
		fnd := finding.New("firewall.inspect_limited", finding.Info,
			"无法完整读取本机防火墙策略（只读受限）").
			WithDetail("当前没有管理员权限或系统缺少对应命令行工具，tongle 没能读全入站规则。远控端口探测不受影响，你可以按需手动核对系统防火墙设置。").
			WithEvidence("reason", reason)
		if f.OS != "" {
			fnd = fnd.WithEvidence("os", f.OS)
		}
		out = append(out, fnd)
	}

	// 未受限且没有告警/故障时给出明确的 OK 结论。
	if !f.Limited && !hasWarnOrFail(out) && (f.Win != nil || f.Darwin != nil || f.Linux != nil) {
		fnd := finding.New("firewall.inbound_ok", finding.OK,
			"本机防火墙策略与组网网卡没有明显入站冲突").
			WithDetail("已检查本机防火墙配置与当前网卡类别，未发现会拦住组网远控/串流或直接裸露宿主端口的明显冲突。")
		if hasHost {
			fnd = fnd.WithEvidence("host_ports", hostPortsText)
		}
		out = append(out, fnd)
	}

	return out
}

func analyzeWin(f Facts, hostPorts []int, hasHost bool, hostPortsText string, hasMesh bool) []finding.Finding {
	var out []finding.Finding
	w := f.Win

	fwByName := make(map[string]WinFirewallProfile, len(w.FWProfiles))
	for _, fp := range w.FWProfiles {
		fwByName[strings.ToLower(strings.TrimSpace(fp.Name))] = fp
	}
	pubFW, hasPubFW := fwByName["public"]
	pubBlocking := hasPubFW && bool(pubFW.Enabled) && strings.EqualFold(strings.TrimSpace(pubFW.DefaultInboundAction), "Block")

	// 1. 组网虚拟网卡被归类为“公用（Public）”且公用防火墙默认阻止入站
	for _, it := range f.Ifaces {
		if !it.Up || !platform.IsMeshTunnel(it) {
			continue
		}
		prof, ok := matchConnProfile(w.Profiles, it)
		if !ok || !strings.EqualFold(strings.TrimSpace(prof.NetworkCategory), "Public") {
			continue
		}
		if !pubBlocking {
			continue
		}
		meshName := platform.MeshDisplayName(platform.DetectMesh(it))
		if hasHost {
			out = append(out, finding.New("firewall.mesh_public_profile", finding.Fail,
				fmt.Sprintf("%s 网卡被设为公用网络，防火墙正在拦截入站远控流量", meshName)).
				WithDetail("你的电脑正在运行远控/串流服务（端口 %s），但 %s 虚拟网卡（%s）当前属于 Windows「公用网络（Public）」，同时公用防火墙已开启并默认阻止入站连接，其他组网设备很可能连不上。",
					hostPortsText, meshName, it.Name).
				WithFix("先运行 `tongle fix preview` 预览可执行的安全修复命令（只针对组网网卡生成建议，不会自动改系统）。").
				WithFix(fmt.Sprintf("以管理员身份在 PowerShell 中将组网网卡设为专用网络：`Set-NetConnectionProfile -InterfaceAlias \"%s\" -NetworkCategory Private`，或只在防火墙里针对 `%s` 网卡放行所需端口。", it.Name, it.Name)).
				WithEvidence("mesh_iface", it.Name).
				WithEvidence("category", prof.NetworkCategory).
				WithEvidence("host_ports", hostPortsText))
		} else {
			out = append(out, finding.New("firewall.mesh_public_profile", finding.Warn,
				fmt.Sprintf("%s 网卡当前被设为公用网络，后续开串流可能被防火墙拦住", meshName)).
				WithDetail("虽然本机目前没有检测到正在监听的 RDP/Sunshine/VNC 端口，但 %s 虚拟网卡（%s）处于 Windows「公用网络（Public）」分类且公用防火墙默认阻止入站。以后把它当被控主机时，需要先把该网卡改到专用网络或补齐入站放行规则。",
					meshName, it.Name).
				WithFix("以后准备开启被控服务时，可先运行 `tongle fix preview` 查看针对组网网卡的防火墙调整建议。").
				WithFix(fmt.Sprintf("也可以按需在管理员 PowerShell 中执行：`Set-NetConnectionProfile -InterfaceAlias \"%s\" -NetworkCategory Private`（注意：仅改组网虚拟网卡，不要把校园 Wi-Fi 改成专用）。", it.Name)).
				WithEvidence("mesh_iface", it.Name).
				WithEvidence("category", prof.NetworkCategory).
				WithEvidence("host_ports", "none"))
		}
	}

	// 2. 没有组网保护时，物理网卡防火墙关闭或存在未限制网卡的宽泛入站放行规则
	if hasHost && !hasMesh {
		for _, it := range f.Ifaces {
			if !it.Up || !it.Kind.Physical() || !hasUsableAddr(it) {
				continue
			}
			prof, hasProf := matchConnProfile(w.Profiles, it)
			cat := "Public"
			if hasProf && strings.TrimSpace(prof.NetworkCategory) != "" {
				cat = strings.TrimSpace(prof.NetworkCategory)
			}
			fp, hasFP := fwByName[strings.ToLower(cat)]

			reason := ""
			matchedRule := ""
			if hasFP && !bool(fp.Enabled) {
				reason = fmt.Sprintf("%s 防火墙已关闭", fp.Name)
			} else if hasFP && strings.EqualFold(strings.TrimSpace(fp.DefaultInboundAction), "Allow") {
				reason = fmt.Sprintf("%s 防火墙默认允许入站", fp.Name)
			} else if rule, found := findUnrestrictedStreamingRule(w.AllowRules, cat, hostPorts); found {
				reason = "存在未绑定组网网卡的入站放行规则"
				matchedRule = rule.DisplayName
				if matchedRule == "" {
					matchedRule = rule.Name
				}
			}

			if reason == "" {
				continue
			}
			fnd := finding.New("firewall.host_exposed_public", finding.Warn,
				fmt.Sprintf("物理网卡 %s 上远控/串流端口可能直接暴露", it.Label())).
				WithDetail("检测到本机开启了远控/串流端口（%s），当前未接入虚拟组网保护，且物理网卡（%s，分类 %s）存在风险：%s。在校园网或公共 Wi-Fi 下容易被同网设备扫描探测。",
					hostPortsText, it.Label(), cat, reason).
				WithFix("安装并接入 Tailscale / EasyTier / ZeroTier，只通过组网虚拟网卡访问远控/串流服务。").
				WithFix("运行 `tongle fix preview` 查看把防火墙规则收敛到组网网卡的命令建议。").
				WithFix("打开「Windows 安全中心 → 防火墙和网络保护」，确保公用网络防火墙保持开启，并把 3389/47984–48010 入站规则限制在组网虚拟网卡上。").
				WithEvidence("phys_iface", it.Name).
				WithEvidence("category", cat).
				WithEvidence("host_ports", hostPortsText).
				WithEvidence("reason", reason)
			if matchedRule != "" {
				fnd = fnd.WithEvidence("rule", matchedRule)
			}
			out = append(out, fnd)
			break // 物理网卡报告一次关键暴露面即可，避免双网卡重复刷屏
		}
	}

	return out
}

func analyzeDarwin(d *DarwinFirewallState, hostPorts []int, hasHost bool, hostPortsText string) []finding.Finding {
	if !hasHost {
		return nil
	}
	if d.BlockAllIncoming {
		return []finding.Finding{
			finding.New("firewall.macos_stealth_notice", finding.Warn,
				"macOS 应用防火墙已开启「阻止所有传入连接」").
				WithDetail("检测到本机正在监听远控/串流端口（%s），但 macOS 防火墙处于全部拦截状态（State = %d），外部连接和组网直连请求都会被挡住。",
					hostPortsText, d.State).
				WithFix("打开「系统设置 → 网络 → 防火墙 → 选项」，关闭「阻止所有传入连接」。").
				WithFix("确认需要远程连接的程序（如屏幕共享、Sunshine、sshd）已出现在防火墙允许列表中。").
				WithEvidence("firewall_state", strconv.Itoa(d.State)).
				WithEvidence("stealth_mode", strconv.FormatBool(d.StealthMode)).
				WithEvidence("host_ports", hostPortsText),
		}
	}
	if d.StealthMode {
		return []finding.Finding{
			finding.New("firewall.macos_stealth_notice", finding.Info,
				"macOS 防火墙已开启隐身模式").
				WithDetail("检测到本机正在监听远控/串流端口（%s）。隐身模式不会直接断掉已允许的 TCP 会话，但会让 Ping 和部分端口探测看起来像“无响应”，排查连通性时容易误判。",
					hostPortsText).
				WithFix("如果排查时发现 Ping 不通但实际能连上，这属于正常现象；如需允许 Ping 探测，可在「系统设置 → 网络 → 防火墙 → 选项」中按需关闭隐身模式。").
				WithEvidence("firewall_state", strconv.Itoa(d.State)).
				WithEvidence("stealth_mode", "true").
				WithEvidence("host_ports", hostPortsText),
		}
	}
	return nil
}

func analyzeLinux(l *LinuxFirewallState, ifaces []platform.Interface, hostPorts []int, hasHost bool, hostPortsText string) []finding.Finding {
	if !hasHost {
		return nil
	}
	active := l.ActiveFirewalls()
	if len(active) == 0 {
		return nil
	}
	meshIface := firstActiveMeshName(ifaces)
	placeholder := meshIface
	if placeholder == "" {
		placeholder = "<mesh_iface>"
	}

	if meshIface != "" && l.UFWAllowsInterface(meshIface) {
		fnd := finding.New("firewall.linux_active_notice", finding.Info,
			fmt.Sprintf("Linux 防火墙已启用（%s），且已看到 %s 放行规则", strings.Join(active, " / "), meshIface)).
			WithDetail("检测到本机正在运行远控/串流服务（端口 %s），防火墙已处于激活状态且包含组网网卡 `%s` 的放行规则。若仍无法连接，请核对具体端口和协议（TCP/UDP）是否匹配。",
				hostPortsText, meshIface).
			WithEvidence("active_firewalls", strings.Join(active, ",")).
			WithEvidence("mesh_iface", meshIface).
			WithEvidence("host_ports", hostPortsText)
		return []finding.Finding{fnd}
	}

	fnd := finding.New("firewall.linux_active_notice", finding.Warn,
		fmt.Sprintf("Linux 防火墙已启用（%s），可能拦截组网远控/串流流量", strings.Join(active, " / "))).
		WithDetail("检测到本机正在监听远控/串流端口（%s），同时 %s 处于激活状态。如果尚未为组网网卡配置入站放行，来自其他组网设备的连接会被防火墙拦住。",
			hostPortsText, strings.Join(active, "、")).
		WithFix(fmt.Sprintf("若使用 ufw，可仅对组网网卡放行：`sudo ufw allow in on %s`（把 `%s` 换成你的实际组网网卡名）。", placeholder, placeholder)).
		WithFix(fmt.Sprintf("若使用 firewalld，可将组网网卡加入信任或专用区域后按需放行端口，例如：`sudo firewall-cmd --zone=trusted --add-interface=%s --permanent && sudo firewall-cmd --reload`。", placeholder)).
		WithEvidence("active_firewalls", strings.Join(active, ",")).
		WithEvidence("host_ports", hostPortsText)
	if meshIface != "" {
		fnd = fnd.WithEvidence("mesh_iface", meshIface)
	}
	return []finding.Finding{fnd}
}

func matchConnProfile(profiles []WinConnectionProfile, it platform.Interface) (WinConnectionProfile, bool) {
	for _, p := range profiles {
		if it.Index > 0 && p.InterfaceIndex > 0 && p.InterfaceIndex == it.Index {
			return p, true
		}
	}
	for _, p := range profiles {
		alias := strings.TrimSpace(p.InterfaceAlias)
		if alias == "" {
			continue
		}
		if strings.EqualFold(alias, it.Name) || (it.DisplayName != "" && strings.EqualFold(alias, it.DisplayName)) {
			return p, true
		}
	}
	return WinConnectionProfile{}, false
}

func findUnrestrictedStreamingRule(rules []WinAllowRule, category string, hostPorts []int) (WinAllowRule, bool) {
	for _, r := range rules {
		if !ruleAppliesToProfile(r.Profile, category) {
			continue
		}
		if !ruleInterfaceIsUnrestricted(r.InterfaceAlias) {
			continue
		}
		if !ruleCoversAnyPort(r, hostPorts) {
			continue
		}
		return r, true
	}
	return WinAllowRule{}, false
}

func collectOpenHostPorts(m map[int]bool) []int {
	var out []int
	for _, p := range HostPorts {
		if m[p] {
			out = append(out, p)
		}
	}
	return out
}

func joinPorts(ports []int) string {
	if len(ports) == 0 {
		return "无"
	}
	parts := make([]string, len(ports))
	for i, p := range ports {
		parts[i] = strconv.Itoa(p)
	}
	return strings.Join(parts, ", ")
}

func hasActiveMesh(ifaces []platform.Interface) bool {
	for _, it := range ifaces {
		if it.Up && platform.IsMeshTunnel(it) {
			return true
		}
	}
	return false
}

func firstActiveMeshName(ifaces []platform.Interface) string {
	for _, it := range ifaces {
		if it.Up && platform.IsMeshTunnel(it) {
			return it.Name
		}
	}
	return ""
}

func hasUsableAddr(it platform.Interface) bool {
	for _, p := range it.Addrs {
		switch netx.Classify(p.Addr()) {
		case netx.ClassInvalid, netx.ClassLoopback, netx.ClassLinkLocal:
			continue
		}
		return true
	}
	return false
}

func hasWarnOrFail(fs []finding.Finding) bool {
	for _, f := range fs {
		if f.Severity == finding.Warn || f.Severity == finding.Fail {
			return true
		}
	}
	return false
}
