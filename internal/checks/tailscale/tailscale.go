// Package tailscale 读取 Tailscale 状态，告诉用户每台设备是直连还是走中继。
//
// 负责任务：T07（见 docs/tasks/T07-check-tailscale.md）。
// 数据来源：`tailscale status --json`（禁止解析文本输出），可选 `tailscale ping`。
package tailscale

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/tsapi"
)

// Config 是检查参数。
type Config struct {
	Ping        bool          // 是否对每台在线设备执行 tailscale ping（更准，但更慢）
	PingTimeout time.Duration // 默认 5s
	MaxPeers    int           // 最多 ping 几台，默认 8
}

// Check 实现 engine.Check。
type Check struct{ cfg Config }

// New 创建检查项。
func New(cfg Config) *Check {
	if cfg.PingTimeout == 0 {
		cfg.PingTimeout = 5 * time.Second
	}
	if cfg.MaxPeers == 0 {
		cfg.MaxPeers = 8
	}
	return &Check{cfg: cfg}
}

func (*Check) ID() string    { return "tailscale" }
func (*Check) Title() string { return "Tailscale 连接" }

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	NotInstalled  bool
	Status        *tsapi.Status
	StatusErr     error
	Ifaces        []platform.Interface
	PingRequested bool
	Pings         map[string]tsapi.PingResult // key 为 peerPingKey(p)
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	cli, err := env.Platform.TailscaleCLI(ctx)
	if err != nil {
		return Analyze(Facts{NotInstalled: true})
	}

	f := Facts{PingRequested: c.cfg.Ping}
	f.Status, f.StatusErr = tsapi.GetStatus(ctx, env.Exec, cli)
	if ifs, ierr := env.Platform.Interfaces(ctx); ierr == nil {
		f.Ifaces = ifs
	}

	if c.cfg.Ping && f.StatusErr == nil && f.Status != nil && f.Status.BackendState == "Running" {
		peers := f.Status.Peers()
		maxP := c.cfg.MaxPeers
		if maxP <= 0 {
			maxP = 8
		}
		timeout := c.cfg.PingTimeout
		if timeout <= 0 {
			timeout = 5 * time.Second
		}

		f.Pings = make(map[string]tsapi.PingResult)
		var mu sync.Mutex
		var wg sync.WaitGroup
		count := 0
		for _, p := range peers {
			if !p.Online {
				continue
			}
			ips := p.IPs()
			if len(ips) == 0 {
				continue
			}
			targetIP := ips[0].String()
			for _, ip := range ips {
				if ip.Is4() {
					targetIP = ip.String()
					break
				}
			}
			key := peerPingKey(p)
			count++
			if count > maxP {
				break
			}
			wg.Add(1)
			go func(k, ip string) {
				defer wg.Done()
				res := tsapi.RunPing(ctx, env.Exec, cli, ip, timeout)
				mu.Lock()
				f.Pings[k] = res
				mu.Unlock()
			}(key, targetIP)
		}
		wg.Wait()
	}

	return Analyze(f)
}

// Analyze 纯函数根据 Tailscale 状态输出诊断结论。规则见 docs/RULES.md 的 tailscale.* 条目。
func Analyze(f Facts) []finding.Finding {
	if f.NotInstalled {
		return []finding.Finding{
			finding.New("tailscale.not_installed", finding.Skip, "没有检测到 Tailscale").
				WithDetail("如果你没用 Tailscale 组网，可以忽略这一节。"),
		}
	}
	if f.StatusErr != nil || f.Status == nil {
		msg := "未知错误"
		if f.StatusErr != nil {
			msg = f.StatusErr.Error()
		}
		return []finding.Finding{
			finding.New("tailscale.cli_error", finding.Warn, "读取 Tailscale 状态失败").
				WithDetail("虽然找到了 Tailscale 程序，但获取当前连接状态时出错，可能是后台服务没启动。").
				WithFix("尝试打开 Tailscale 客户端后再运行一次 `tongle tailscale`。").
				WithEvidence("error", msg),
		}
	}

	st := f.Status
	if st.BackendState != "Running" {
		return []finding.Finding{notRunningFinding(st)}
	}

	var out []finding.Finding

	// 本机状态
	if st.Self != nil {
		var tsIPs []string
		for _, ip := range st.Self.IPs() {
			tsIPs = append(tsIPs, ip.String())
		}
		ver := st.Version
		if i := strings.IndexByte(ver, '-'); i > 0 {
			ver = ver[:i]
		}
		selfInfo := fmt.Sprintf("本机 %s", st.Self.Name())
		if len(tsIPs) > 0 {
			selfInfo += fmt.Sprintf("（%s）", strings.Join(tsIPs, ", "))
		}
		fnd := finding.New("tailscale.self", finding.Info, selfInfo).
			WithEvidence("self_name", st.Self.Name())
		if st.Self.HostName != "" && !strings.EqualFold(st.Self.HostName, st.Self.Name()) {
			fnd = fnd.WithEvidence("self_host", st.Self.HostName)
		}
		var statusText string
		switch {
		case !st.Self.Online && len(st.Health) > 0:
			statusText = "当前离线或未登录（详见下方异常提示）"
		case !st.Self.Online:
			statusText = "当前处于离线状态"
		case len(st.Health) > 0:
			statusText = "当前存在异常提示（详见下方）"
		default:
			statusText = "当前运行正常"
		}
		if ver != "" {
			fnd = fnd.WithDetail("Tailscale 客户端版本 %s，%s。", ver, statusText).
				WithEvidence("version", st.Version)
		} else if !st.Self.Online || len(st.Health) > 0 {
			fnd = fnd.WithDetail("Tailscale %s。", statusText)
		}
		if st.Self.DNSName != "" {
			fnd = fnd.WithEvidence("self_dns", strings.TrimSuffix(st.Self.DNSName, "."))
		}
		out = append(out, fnd)
	}

	// Tailscale 自身健康警告
	if len(st.Health) > 0 {
		out = append(out, finding.New("tailscale.health", finding.Warn,
			fmt.Sprintf("Tailscale 报告了 %d 条异常提示", len(st.Health))).
			WithDetail("%s", strings.Join(st.Health, "\n")).
			WithFix("请先按上述提示检查网络或重启 Tailscale 客户端。").
			WithEvidence("health", strings.Join(st.Health, "; ")))
	}

	peers := st.Peers()
	if len(peers) == 0 {
		out = append(out, finding.New("tailscale.no_peers", finding.Info, "账号下还没有其他组网设备").
			WithDetail("需要在你想连接的另一台电脑或 iPad/iPhone 上也登录同一个 Tailscale 账号。"))
		return out
	}

	localPrefixes := activePhysicalPrefixes(f.Ifaces)
	var idlePeers []string
	var idlePeerNames []string
	var offlinePeers []string
	var offlinePeerNames []string

	for _, p := range peers {
		if !p.Online {
			offlinePeers = append(offlinePeers, formatPeerName(p))
			offlinePeerNames = append(offlinePeerNames, p.Name())
			continue
		}

		kind := p.Conn()
		directAddr := p.CurAddr
		relayCode := p.Relay
		peerRelay := p.PeerRelay
		var rtt time.Duration
		punched := false
		pingTimedOut := false

		if ping, ok := f.Pings[peerPingKey(p)]; ok {
			if ping.Pongs > 0 {
				kind = ping.Kind
				directAddr = ping.DirectAddr
				relayCode = ping.Relay
				peerRelay = ping.PeerRelay
				rtt = ping.RTT
				punched = ping.PunchedThrough
			} else if ping.TimedOut {
				pingTimedOut = true
			}
		}

		switch kind {
		case tsapi.ConnDirect:
			viaKind := classifyDirectAddr(directAddr)
			title := fmt.Sprintf("%s：%s", formatPeerName(p), viaKind)
			if rtt > 0 {
				title += fmt.Sprintf("，延迟 %d ms", max1ms(rtt))
			}
			fnd := finding.New("tailscale.peer_direct", finding.OK, title).
				WithEvidence("peer", p.Name()).
				WithEvidence("direct_addr", directAddr)
			if punched {
				fnd = fnd.WithDetail("刚建连时先经过中继试探，随后成功打洞转为直连。")
			}
			if rtt > 0 {
				fnd = fnd.WithEvidence("rtt_ms", fmt.Sprintf("%d", max1ms(rtt)))
			}
			out = append(out, fnd)

		case tsapi.ConnRelay:
			relayDesc := tsapi.FormatDERP(relayCode)
			if relayCode == "" && peerRelay != "" {
				relayDesc = "同伴节点中继 (" + peerRelay + ")"
			}
			if lanIP, ok := findSameCampusLANAddr(p.Addrs, localPrefixes); ok {
				title := fmt.Sprintf("%s 和你在同一校园网，却绕了 %s 中继", formatPeerName(p), relayDesc)
				if rtt > 0 {
					title += fmt.Sprintf("（延迟 %d ms）", max1ms(rtt))
				}
				fnd := finding.New("tailscale.peer_relay_lan", finding.Warn, title).
					WithDetail("对方上报了和你同一网段的校园网地址 %s，正常情况下同一宿舍/同一网络应该毫秒级局域网直连，但现在却走了远程中继，极大可能是校园 Wi-Fi 隔离了设备互访，或者对方 Windows 防火墙拦住了打洞包。", lanIP).
					WithFix(fmt.Sprintf("运行 `tongle peer %s` 确认是不是被校园网网关隔离了。", lanIP),
						"查看「代理冲突」一节，确认代理软件没有把打洞流量也送进代理 TUN。").
					WithEvidence("peer", p.Name()).
					WithEvidence("lan_candidate", lanIP.String()).
					WithEvidence("relay", relayCode)
				out = append(out, fnd)
			} else {
				title := fmt.Sprintf("%s 当前走中继：%s", formatPeerName(p), relayDesc)
				if rtt > 0 {
					title += fmt.Sprintf("，延迟 %d ms", max1ms(rtt))
				}
				fnd := finding.New("tailscale.peer_relay", finding.Warn, title).
					WithDetail("两台设备之间的 P2P 直连没有打通，流量正在绕行中继服务器，远程桌面画面可能会卡顿。常见原因：① 校园网 NAT 难打洞（对称型 NAT）；② UDP 出站被学校屏蔽；③ 代理软件的 TUN 模式接管了外层打洞包。").
					WithFix("运行 `tongle tailscale --ping` 确认发几包后会不会打洞转直连。",
						"向上对照「NAT 与 UDP」和「代理冲突」两节的原因定位具体瓶颈。",
						"如果经常要走中继且觉得太慢，可考虑把双端接入校园网有线/IPv6，或用合规云主机自建近距离 DERP 中继。").
					WithEvidence("peer", p.Name())
				if relayCode != "" {
					fnd = fnd.WithEvidence("relay", relayCode)
				}
				out = append(out, fnd)
			}

		case tsapi.ConnIdle:
			idlePeerNames = append(idlePeerNames, p.Name())
			if pingTimedOut {
				idlePeers = append(idlePeers, formatPeerName(p)+"（ping 超时）")
			} else {
				idlePeers = append(idlePeers, formatPeerName(p))
			}
		}
	}

	if len(idlePeers) > 0 {
		title := fmt.Sprintf("%d 台在线设备暂无流量，静态状态看不出直连还是中继", len(idlePeers))
		detail := fmt.Sprintf("空闲设备：%s。Tailscale 在没有通信时会显示上次记录的中继节点，不能代表真实能不能直连。", strings.Join(idlePeers, "、"))
		fnd := finding.New("tailscale.peer_idle", finding.Info, title).
			WithDetail("%s", detail)
		for _, n := range idlePeerNames {
			fnd = fnd.WithEvidence("idle_peer", n)
		}
		if !f.PingRequested {
			fnd = fnd.WithFix("运行 `tongle tailscale --ping`（简写 `tongle ts --ping`）逐台实测真实连接方式和延迟。")
		} else {
			fnd = fnd.WithFix("上面标注超时的设备可能正处于锁屏休眠状态（如 iPhone/iPad 切后台），点亮屏幕后再试。")
		}
		out = append(out, fnd)
	}

	if len(offlinePeers) > 0 {
		fnd := finding.New("tailscale.peer_offline", finding.Info,
			fmt.Sprintf("离线设备 %d 台：%s", len(offlinePeers), strings.Join(offlinePeers, "、"))).
			WithDetail("这些设备当前没有在线运行 Tailscale。")
		for _, n := range offlinePeerNames {
			fnd = fnd.WithEvidence("offline_peer", n)
		}
		out = append(out, fnd)
	}

	return out
}

func notRunningFinding(st *tsapi.Status) finding.Finding {
	switch st.BackendState {
	case "Stopped":
		return finding.New("tailscale.not_running", finding.Warn, "Tailscale 当前已关闭（Stopped）").
			WithDetail("装了 Tailscale 但开关没打开，所以没法通过组网连接其他设备。").
			WithFix("点击菜单栏或系统托盘里的 Tailscale 图标，把开关打开（Connect）。").
			WithEvidence("backend_state", st.BackendState)
	case "NeedsLogin", "NeedsMachineAuth":
		return finding.New("tailscale.not_running", finding.Warn, "Tailscale 还没完成登录或授权").
			WithDetail("客户端处于 %s 状态，需要登录你的账号后才会分配 100.x 地址。", st.BackendState).
			WithFix("打开 Tailscale 客户端并按提示在浏览器中完成登录授权。").
			WithEvidence("backend_state", st.BackendState)
	default:
		return finding.New("tailscale.not_running", finding.Warn,
			fmt.Sprintf("Tailscale 当前未就绪（状态：%s）", st.BackendState)).
			WithFix("打开 Tailscale 客户端查看状态，稍等片刻或重新连接。").
			WithEvidence("backend_state", st.BackendState)
	}
}

func peerPingKey(p *tsapi.PeerStatus) string {
	ips := p.IPs()
	if len(ips) > 0 {
		return ips[0].String()
	}
	return p.Name()
}

func formatPeerName(p *tsapi.PeerStatus) string {
	if p.OS != "" {
		return fmt.Sprintf("%s (%s)", p.Name(), p.OS)
	}
	return p.Name()
}

func classifyDirectAddr(ep string) string {
	if ap, err := netip.ParseAddrPort(ep); err == nil {
		a := ap.Addr().Unmap()
		switch netx.Classify(a) {
		case netx.ClassPrivate, netx.ClassCGNAT:
			return "局域网直连"
		case netx.ClassPublic:
			if a.Is6() {
				return "IPv6 直连"
			}
			return "公网打洞直连"
		}
	}
	return "直连"
}

func activePhysicalPrefixes(ifaces []platform.Interface) []netip.Prefix {
	var out []netip.Prefix
	for _, it := range ifaces {
		if !it.Up || !it.Kind.Physical() {
			continue
		}
		for _, p := range it.Addrs {
			if p.Addr().Is4() && netx.Classify(p.Addr()) != netx.ClassLinkLocal {
				out = append(out, p)
			}
		}
	}
	return out
}

func findSameCampusLANAddr(addrs []string, localPrefixes []netip.Prefix) (netip.Addr, bool) {
	if len(localPrefixes) == 0 {
		return netip.Addr{}, false
	}
	for _, raw := range addrs {
		ap, err := netip.ParseAddrPort(raw)
		if err != nil {
			continue
		}
		ip := ap.Addr().Unmap()
		if !ip.Is4() {
			continue
		}
		for _, lp := range localPrefixes {
			if netx.SameSubnet(lp, ip) {
				return ip, true
			}
		}
	}
	return netip.Addr{}, false
}

func max1ms(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms == 0 && d > 0 {
		return 1
	}
	return ms
}
