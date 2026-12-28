// Package nat 用 STUN 判断 UDP 是否通、NAT 是"容易打洞"还是"难打洞"。
//
// 负责任务：T04（见 docs/tasks/T04-check-nat.md）。
// 核心算法：用【同一个】UDP socket 向 ≥2 个不同 IP 的 STUN 服务器发 Binding 请求，
// 比较映射出来的公网端口和出口 IP 是否一致。
package nat

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// DefaultServers 是默认 STUN 服务器（需在国内校园网可达）。
// 每次运行会联网访问这些地址，README 的“联网说明”同步列出。
var DefaultServers = []string{
	"stun.miwifi.com:3478",
	"stun.chat.bilibili.com:3478",
	"stun.qq.com:3478",
	"stun.cloudflare.com:3478",
}

// Config 是检查参数。
type Config struct {
	Servers []string      // 为空时用 DefaultServers
	Timeout time.Duration // 单个服务器的等待时间，默认 2s
}

// Check 实现 engine.Check。
type Check struct {
	cfg              Config
	prober           Prober
	resolveIP4       func(ctx context.Context, host string) (netip.Addr, error)
	directResolveIP4 func(ctx context.Context, iface platform.Interface, host string) (netip.Addr, error)
	boundProber      func(ctx context.Context, iface platform.Interface, targets []Target, timeout time.Duration) ([]Sample, bool, error)
	checkPortal      func(ctx context.Context, phys *platform.Interface) PortalResult
}

// New 创建检查项。
func New(cfg Config) *Check {
	if len(cfg.Servers) == 0 {
		cfg.Servers = DefaultServers
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	return &Check{
		cfg:              cfg,
		prober:           udpProber{},
		resolveIP4:       defaultResolveIP4,
		directResolveIP4: defaultDirectResolveIP4,
		boundProber:      defaultBoundProbe,
		checkPortal:      defaultCheckPortal,
	}
}

func (*Check) ID() string    { return "nat" }
func (*Check) Title() string { return "NAT 与 UDP" }

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	ViaProxy        bool
	ProxyIface      string
	ProxyDetail     string
	ResolvedCount   int
	FailedHosts     []string
	Samples         []Sample
	LocalIPv4s      []netip.Addr
	ProbeErr        string
	BypassedProxy   bool
	BypassPhysIface string
	CaptivePortal   bool
	PortalHost      string
	PortalStatus    int
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	var f Facts

	ifaces, ifErr := env.Platform.Interfaces(ctx)
	if ifErr == nil {
		for _, it := range ifaces {
			if !it.Up || !it.Kind.Physical() {
				continue
			}
			for _, a := range it.Addrs {
				addr := a.Addr().Unmap()
				if addr.Is4() && netx.Classify(addr) != netx.ClassLinkLocal {
					f.LocalIPv4s = append(f.LocalIPv4s, addr)
				}
			}
		}
	}

	physIface, physOK := findPhysicalDefaultIface(ctx, env, ifaces)
	canBypass := physOK && (c.boundProber != nil || isDefaultUDPProber(c.prober))
	boundProbeFn := c.boundProber
	if boundProbeFn == nil && isDefaultUDPProber(c.prober) {
		boundProbeFn = defaultBoundProbe
	}

	resolve := c.resolveIP4
	if resolve == nil {
		resolve = defaultResolveIP4
	}
	prober := c.prober
	if prober == nil {
		prober = udpProber{}
	}

	seenIP := make(map[netip.Addr]bool)
	var targets []Target
	hitFakeIP := false

	for _, raw := range c.cfg.Servers {
		host, port := splitServerPort(raw)
		if host == "" {
			continue
		}
		ip, err := resolve(ctx, host)
		if err != nil {
			f.FailedHosts = append(f.FailedHosts, host)
			continue
		}
		ip = ip.Unmap()
		if netx.Classify(ip) == netx.ClassFakeIP {
			hitFakeIP = true
			f.ViaProxy = true
			f.ProxyDetail = fmt.Sprintf("STUN 域名 %s 被解析成了代理 fake-ip 地址 %s", host, ip)
			break
		}
		f.ResolvedCount++
		if !seenIP[ip] {
			seenIP[ip] = true
			targets = append(targets, Target{Host: host, Port: port, IP: ip})
		}
	}

	if hitFakeIP {
		if !canBypass || c.directResolveIP4 == nil {
			return Analyze(f)
		}
		bypassSeen := make(map[netip.Addr]bool)
		var bypassTargets []Target
		var bypassFailed []string
		for _, raw := range c.cfg.Servers {
			host, port := splitServerPort(raw)
			if host == "" {
				continue
			}
			ip, derr := c.directResolveIP4(ctx, physIface, host)
			if derr != nil {
				bypassFailed = append(bypassFailed, host)
				continue
			}
			ip = ip.Unmap()
			if netx.Classify(ip) == netx.ClassFakeIP {
				bypassFailed = append(bypassFailed, host)
				continue
			}
			if !bypassSeen[ip] {
				bypassSeen[ip] = true
				bypassTargets = append(bypassTargets, Target{Host: host, Port: port, IP: ip})
			}
		}
		if len(bypassTargets) == 0 {
			f.FailedHosts = bypassFailed
			return Analyze(f)
		}
		samples, boundOK, berr := boundProbeFn(ctx, physIface, bypassTargets, c.cfg.Timeout)
		if !boundOK {
			return Analyze(f)
		}
		f.ViaProxy = false
		f.BypassedProxy = true
		f.BypassPhysIface = physIface.Label()
		f.ProxyIface = "Fake-IP DNS"
		f.ResolvedCount = len(bypassTargets)
		f.FailedHosts = bypassFailed
		f.Samples = samples
		if berr != nil {
			f.ProbeErr = berr.Error()
		}
	} else if len(targets) > 0 {
		// 代理污染预检：查系统实际出口网卡是不是代理 TUN。
		routeViaProxy := false
		for _, tgt := range targets {
			rt, rerr := env.Platform.RouteTo(ctx, tgt.IP)
			if rerr != nil {
				break // ErrNotImplemented / ErrUnsupported / 无路由等，不阻塞实测
			}
			if iface, ok := platform.FindInterface(ifaces, rt.Iface); ok {
				if (iface.Kind == platform.KindTunnel && !platform.IsMeshTunnel(iface)) || platform.IsFakeIPTUN(iface) {
					routeViaProxy = true
					f.ViaProxy = true
					f.ProxyIface = iface.Label()
					f.ProxyDetail = fmt.Sprintf("发往 %s（%s）的流量当前走代理网卡 %s（匹配网段 %s）", tgt.Host, tgt.IP, iface.Label(), rt.Dst)
					break
				}
			} else if rt.Gateway.IsValid() && netx.Classify(rt.Gateway) == netx.ClassFakeIP {
				routeViaProxy = true
				f.ViaProxy = true
				f.ProxyIface = rt.Iface
				f.ProxyDetail = fmt.Sprintf("发往 %s（%s）的流量网关指向代理 fake-ip %s（网卡 %s）", tgt.Host, tgt.IP, rt.Gateway, rt.Iface)
				break
			}
			break // 第一个公网 IP 的路由即足够代表公网出口
		}

		if routeViaProxy {
			if !canBypass {
				return Analyze(f)
			}
			samples, boundOK, berr := boundProbeFn(ctx, physIface, targets, c.cfg.Timeout)
			if !boundOK {
				return Analyze(f)
			}
			f.ViaProxy = false
			f.BypassedProxy = true
			f.BypassPhysIface = physIface.Label()
			f.ResolvedCount = len(targets)
			f.Samples = samples
			if berr != nil {
				f.ProbeErr = berr.Error()
			}
		} else {
			samples, perr := prober.Probe(ctx, targets, c.cfg.Timeout)
			f.Samples = samples
			if perr != nil {
				f.ProbeErr = perr.Error()
			}
		}
	}

	if !f.ViaProxy && (f.ResolvedCount == 0 || len(f.Samples) == 0) {
		checkPortal := c.checkPortal
		if checkPortal == nil {
			checkPortal = defaultCheckPortal
		}
		var physPtr *platform.Interface
		if physOK {
			p := physIface
			physPtr = &p
		}
		pr := checkPortal(ctx, physPtr)
		if pr.Detected {
			f.CaptivePortal = true
			f.PortalHost = pr.RedirectHost
			f.PortalStatus = pr.StatusCode
		}
	}

	return Analyze(f)
}

func findPhysicalDefaultIface(ctx context.Context, env *engine.Env, ifaces []platform.Interface) (platform.Interface, bool) {
	defRt, err := env.Platform.DefaultRoute(ctx, platform.IPv4)
	if err != nil || defRt.Iface == "" {
		return platform.Interface{}, false
	}
	iface, ok := platform.FindInterface(ifaces, defRt.Iface)
	if !ok || !iface.Up || !iface.Kind.Physical() {
		return platform.Interface{}, false
	}
	if _, ok := firstPhysicalIPv4(iface); !ok {
		return platform.Interface{}, false
	}
	return iface, true
}

func firstPhysicalIPv4(iface platform.Interface) (netip.Addr, bool) {
	for _, a := range iface.Addrs {
		addr := a.Addr().Unmap()
		if addr.Is4() && netx.Classify(addr) != netx.ClassLinkLocal {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

// Analyze 纯函数根据 STUN 探测事实给出结论。规则见 docs/RULES.md 的 nat.* 条目。
func Analyze(f Facts) []finding.Finding {
	if f.ViaProxy {
		fnd := finding.New("nat.via_proxy", finding.Warn, "当前开了代理 TUN 模式，NAT 探测结果无效，已跳过").
			WithDetail("%s。如果现在发 STUN 测试包，测出来的是代理服务器的公网出口，而不是学校网络的真实 NAT 类型。", nonEmpty(f.ProxyDetail, "发往公网 STUN 服务器的流量走的是代理虚拟网卡")).
			WithFix("想测校园网真实的 UDP 和打洞情况，请先临时关闭 Clash / sing-box 的 TUN 模式再跑一次。",
				"想看代理和 Tailscale 会不会打架，可看下面的“代理冲突”一节（或运行 tongle proxy-check）。")
		if f.ProxyIface != "" {
			fnd = fnd.WithEvidence("proxy_iface", f.ProxyIface)
		}
		return []finding.Finding{fnd}
	}

	var out []finding.Finding
	if f.BypassedProxy {
		proxyDesc := "当前系统开启了代理 TUN"
		if f.ProxyIface != "" {
			proxyDesc = fmt.Sprintf("当前系统开启了代理 TUN（%s）", f.ProxyIface)
		}
		bf := finding.New(
			"nat.bypassed_proxy_tun",
			finding.Info,
			fmt.Sprintf("已通过物理网卡 %s 绕开代理 TUN 实测真实 NAT", f.BypassPhysIface),
		).WithDetail("%s，tongle 已将 STUN UDP socket 直接绑定到物理网卡 %s，在不关闭代理的情况下实测了本地网络的真实 NAT 映射。", proxyDesc, f.BypassPhysIface).
			WithEvidence("phys_iface", f.BypassPhysIface)
		if f.ProxyIface != "" {
			bf = bf.WithEvidence("proxy_iface", f.ProxyIface)
		}
		out = append(out, bf)
	}

	if f.CaptivePortal {
		cf := finding.New(
			"nat.captive_portal",
			finding.Fail,
			"当前网络需要先完成网页登录认证（Captive Portal）",
		).WithDetail("当前连接的校园网或酒店 Wi-Fi 尚未完成网页认证，网络会拦截 HTTP 请求并通常一并阻断 UDP 与 STUN 探测流量，导致无法测出真实 NAT。").
			WithFix("请先打开浏览器完成网页登录认证，确认能正常访问网页后再重新运行 tongle diagnose。")
		if f.PortalHost != "" {
			cf = cf.WithEvidence("portal_host", f.PortalHost)
		}
		if f.PortalStatus > 0 {
			cf = cf.WithEvidence("status_code", strconv.Itoa(f.PortalStatus))
		}
		return append(out, cf)
	}

	if f.ResolvedCount == 0 {
		fnd := finding.New("nat.dns_failed", finding.Warn, "所有 STUN 服务器域名都解析失败").
			WithDetail("连不上 DNS 时无法测试 UDP 打洞能力。如果你刚连上校园网，多半是还没打开浏览器完成校园网账号登录。").
			WithFix("确认已经完成校园网网页认证并能正常打开网页后，再运行一次 tongle。")
		if len(f.FailedHosts) > 0 {
			fnd = fnd.WithEvidence("failed_hosts", strings.Join(f.FailedHosts, ", "))
		}
		return append(out, fnd)
	}

	if len(f.Samples) == 0 {
		fnd := finding.New("nat.udp_blocked", finding.Fail, "UDP 出站不通，组网只能走中继").
			WithDetail("已经解析出 STUN 服务器地址，但发出去的 UDP 探测包全都石沉大海。说明学校网络或本机防火墙挡掉了外发 UDP，P2P 打洞建立不起来，Tailscale 会改走 HTTPS 中继，延迟会偏高。").
			WithFix("如果现在连的是校园 Wi-Fi，可以插网线试一次（不少学校有线网允许 UDP）。",
				"如果学校策略本身就封了 UDP，这是校园网限制（tongle 不提供绕过方法），建议在支持 IPv6 时优先用 IPv6 直连，或接受官方/合规中继。")
		if f.ProbeErr != "" {
			fnd = fnd.WithEvidence("probe_error", f.ProbeErr)
		}
		if len(f.FailedHosts) > 0 {
			fnd = fnd.WithEvidence("dns_failed", strings.Join(f.FailedHosts, ", "))
		}
		return append(out, fnd)
	}

	// 检查是不是直连公网 IPv4（无 NAT）
	for _, s := range f.Samples {
		mappedIP := s.Mapped.Addr().Unmap()
		for _, local := range f.LocalIPv4s {
			if mappedIP == local.Unmap() {
				fnd := finding.New("nat.no_nat", finding.OK, "你有公网 IPv4 地址（无 NAT），直连条件极佳").
					WithDetail("你的本机网卡 IP 和公网看到的完全一致，不需要打洞就能和别的设备直接连通。").
					WithEvidence("public_ipv4", mappedIP.String())
				return append(out, attachSampleEvidence(fnd, f.Samples))
			}
		}
	}

	if len(f.Samples) == 1 {
		s := f.Samples[0]
		fnd := finding.New("nat.single_server", finding.Info, "UDP 是通的，但只有 1 台服务器有回应").
			WithDetail("拿到了公网映射地址 %s，可以确定 UDP 没被封，但只有 1 个样本没法判断多次连接时端口会不会变。", s.Mapped).
			WithFix("可以加 --stun 多指定几个国内 STUN 服务器（如 stun.miwifi.com:3478,stun.chat.bilibili.com:3478）再试一次。")
		return append(out, attachSampleEvidence(fnd, f.Samples))
	}

	// 比较 ≥2 个样本的 MappedAddr（IP + Port）是否完全一致
	first := f.Samples[0].Mapped
	ipChanged := false
	portChanged := false
	for _, s := range f.Samples[1:] {
		if s.Mapped.Addr() != first.Addr() {
			ipChanged = true
		}
		if s.Mapped.Port() != first.Port() {
			portChanged = true
		}
	}

	if !ipChanged && !portChanged {
		fnd := finding.New("nat.easy", finding.OK, "UDP 畅通，NAT 容易打洞").
			WithDetail("同一个本地端口向 %d 台不同的服务器发包，分配到的公网端口始终一致（%s）。只要对方网络不是特别严格，Tailscale 等组网工具大概率能直接打洞直连，不用绕中继。", len(f.Samples), first)
		return append(out, attachSampleEvidence(fnd, f.Samples))
	}

	reason := "每次连接公网端口都在变（对称型 NAT）"
	if ipChanged && portChanged {
		reason = "公网出口 IP 和端口都在变（校园网多出口 IP 池 + 对称型 NAT）"
	} else if ipChanged {
		reason = "每次连接的公网出口 IP 都在变（校园网多出口 NAT 池）"
	}
	fnd := finding.New("nat.hard", finding.Warn, "UDP 能通，但学校 NAT 比较难打洞").
		WithDetail("测到 %s。如果另一台设备在家里或普通宽带下，还有机会由对方打通；但如果两台都在学校或用手机热点，大概率会走中继，延迟偏高。", reason).
		WithFix("如果双方都有公网 IPv6，Tailscale 可以直接走 IPv6 连通，不受 IPv4 难打洞影响。",
			"宿舍有网线口的话可以插网线再跑一次对比。",
			"如果走官方中继太卡且你有自己的云主机，可以考虑按官方教程部署合规的私有 DERP 中继。")
	return append(out, attachSampleEvidence(fnd, f.Samples))
}

func attachSampleEvidence(fnd finding.Finding, samples []Sample) finding.Finding {
	for _, s := range samples {
		ms := s.RTT.Milliseconds()
		if ms == 0 && s.RTT > 0 {
			ms = 1
		}
		host := nonEmpty(s.Target.Host, s.Target.IP.String())
		key := host
		if !strings.HasPrefix(strings.ToLower(host), "stun.") {
			key = "stun." + host
		}
		fnd = fnd.WithEvidence(key, fmt.Sprintf("%s (%d ms)", s.Mapped, ms))
	}
	return fnd
}

func defaultResolveIP4(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		return a, nil
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(dctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			a = a.Unmap()
			if a.Is4() {
				return a, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("未找到 %s 的 IPv4 地址", host)
}

func splitServerPort(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		port, perr := strconv.Atoi(p)
		if perr == nil && port > 0 {
			return h, port
		}
		return h, 3478
	}
	return raw, 3478
}

func nonEmpty(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}
