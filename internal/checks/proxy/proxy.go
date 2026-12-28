// Package proxy 检查代理软件（Clash/mihomo/sing-box 的 TUN 模式）与组网工具（Tailscale）是否冲突。
//
// 负责任务：T06（见 docs/tasks/T06-check-proxy.md）。
// 核心判据：用 Platform.RouteTo 问系统"发往某 IP 实际走哪块网卡"（最长前缀匹配的最终结果），
// 不靠肉眼读路由表。
package proxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/proxycfg"
	"github.com/lllujohn/tongle/internal/tsapi"
)

// Config 是检查参数。
type Config struct {
	// Targets 是用户指定要检查的 Tailscale IP；为空时自动从 tailscale status 里取在线设备，
	// 再取不到就只查 100.100.100.100。
	Targets []netip.Addr
}

// Check 实现 engine.Check。
type Check struct {
	cfg         Config
	lookupIP4   func(ctx context.Context, host string) ([]netip.Addr, error)
	auditConfig func() (*proxycfg.AuditSummary, error)
}

// New 创建检查项。
func New(cfg Config) *Check {
	return &Check{
		cfg:       cfg,
		lookupIP4: defaultLookupIP4,
		auditConfig: func() (*proxycfg.AuditSummary, error) {
			return proxycfg.DiscoverAndAudit(runtime.GOOS, "", nil)
		},
	}
}

func (*Check) ID() string    { return "proxy" }
func (*Check) Title() string { return "代理冲突" }

// RouteCheck 记录一次针对特定目标的 RouteTo 查询结果。
type RouteCheck struct {
	Target netip.Addr
	Route  platform.Route
	Err    error
}

// ProxyTUN 记录识别出的代理 TUN 网卡及依据。
type ProxyTUN struct {
	Iface  platform.Interface
	Reason string
}

// ExtraMeshCheck 记录一次针对 EasyTier / ZeroTier / WireGuard 虚拟子网的路由探针。
// 字段全部导出，方便 Analyze 在完全离线的情况下做纯函数测试。
type ExtraMeshCheck struct {
	MeshName string // "EasyTier" / "ZeroTier" / "WireGuard"
	Iface    platform.Interface
	Prefix   netip.Prefix // 如 10.144.144.0/24 或 192.168.192.0/24
	Probe    RouteCheck   // RouteTo(同子网相邻探针 IP) 的结果
}

// MeshPeerProbe 是对组网虚拟子网内相邻地址的一次路由探针结果。
// 与 RouteCheck 同义，保留这个更直观的名字供调用方/测试使用。
type MeshPeerProbe = RouteCheck

// MeshIfaceInfo 描述一块被识别出的组网网卡及其虚拟子网。
type MeshIfaceInfo = ExtraMeshCheck

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	Ifaces           []platform.Interface
	IfacesErr        error
	Default4         platform.Route
	Default4Err      error
	Table4           []platform.Route
	Table4Err        error
	ProxyTUNs        []ProxyTUN
	HasTailscale     bool
	AllOnlineDirect  bool
	TailscaleIfs     []platform.Interface
	TSTargetChecks   []RouteCheck
	EndpointChecks   []RouteCheck
	LANCheck         *RouteCheck
	MagicDNSName     string
	MagicDNSAddrs    []netip.Addr
	FakeIPProbeAddrs []netip.Addr
	OS               string
	UserTargets      []netip.Addr
	ExtraMeshChecks  []ExtraMeshCheck
	ConfigAudit      *proxycfg.AuditSummary
}

const fakeIPProbeHost = "tongle-fakeip-probe.ts.net"

var splitRoutePrefixes = map[netip.Prefix]bool{
	netip.MustParsePrefix("0.0.0.0/1"):     true,
	netip.MustParsePrefix("128.0.0.0/1"):   true,
	netip.MustParsePrefix("1.0.0.0/8"):     true,
	netip.MustParsePrefix("2.0.0.0/7"):     true,
	netip.MustParsePrefix("4.0.0.0/6"):     true,
	netip.MustParsePrefix("8.0.0.0/5"):     true,
	netip.MustParsePrefix("16.0.0.0/4"):    true,
	netip.MustParsePrefix("32.0.0.0/3"):    true,
	netip.MustParsePrefix("64.0.0.0/2"):    true,
	netip.MustParsePrefix("64.0.0.0/3"):    true,
	netip.MustParsePrefix("96.0.0.0/6"):    true,
	netip.MustParsePrefix("100.128.0.0/9"): true,
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	f := Facts{
		OS:          runtime.GOOS,
		UserTargets: append([]netip.Addr(nil), c.cfg.Targets...),
	}

	f.Ifaces, f.IfacesErr = env.Platform.Interfaces(ctx)
	if f.IfacesErr != nil {
		return Analyze(f)
	}
	f.Default4, f.Default4Err = env.Platform.DefaultRoute(ctx, platform.IPv4)
	f.Table4, f.Table4Err = env.Platform.RouteTable(ctx, platform.IPv4)
	f.ProxyTUNs = detectProxyTUNs(f.Ifaces, f.Table4)

	// 准备 EasyTier / ZeroTier / WireGuard 虚拟子网探针。每个子网最多一个探针，
	// 结果按下标写回，保证并发安全且输出顺序完全确定。
	meshPlans := planMeshProbes(f.Ifaces, f.ProxyTUNs)
	f.ExtraMeshChecks = make([]ExtraMeshCheck, len(meshPlans))
	for i, mp := range meshPlans {
		f.ExtraMeshChecks[i] = ExtraMeshCheck{
			MeshName: mp.meshName,
			Iface:    mp.iface,
			Prefix:   mp.prefix,
		}
	}

	for _, it := range f.Ifaces {
		if it.Up && platform.IsTailscale(it) {
			f.HasTailscale = true
			f.TailscaleIfs = append(f.TailscaleIfs, it)
		}
	}

	var status *tsapi.Status
	if cli, err := env.Platform.TailscaleCLI(ctx); err == nil {
		if st, serr := tsapi.GetStatus(ctx, env.Exec, cli); serr == nil {
			status = st
			if st.BackendState == "Running" {
				f.HasTailscale = true
				onlineCount := 0
				allDirect := true
				for _, p := range st.Peers() {
					if !p.Online {
						continue
					}
					onlineCount++
					if p.CurAddr == "" {
						allDirect = false
					}
				}
				f.AllOnlineDirect = onlineCount > 0 && allDirect
			}
		}
	}

	// (A) 准备要查路由的 Tailscale 目标
	tsTargets := c.pickTSTargets(status, f.HasTailscale)
	if len(tsTargets) == 0 && len(f.ProxyTUNs) > 0 {
		// 即使当前没装/没开 Tailscale，也用 100.100.100.100 预判代理 TUN 是否占着 100.64/10
		tsTargets = []netip.Addr{netx.MagicDNS}
	}

	// (B) 准备打洞外层公网端点目标（跳过已直连的 peer，且全部直连时不回退查 1.1.1.1）
	var epTargets []netip.Addr
	if f.HasTailscale && !f.AllOnlineDirect {
		epTargets = pickPublicEndpoints(status)
		if len(epTargets) == 0 && len(f.ProxyTUNs) > 0 {
			// 在线但未直连的 peer 的 Addrs 为空时，用 1.1.1.1（只查内核路由表，不发包）判断公网路由是否走 TUN
			epTargets = []netip.Addr{netip.MustParseAddr("1.1.1.1")}
		}
	}

	// (C) MagicDNS fake-ip 检查目标
	var magicDNSName string
	if status != nil && status.BackendState == "Running" && status.Self != nil && status.Self.DNSName != "" {
		magicDNSName = strings.TrimSuffix(status.Self.DNSName, ".")
		f.MagicDNSName = magicDNSName
	}

	// (D) 局域网网段探针目标
	lanTarget, hasLAN := pickLANProbeAddr(f.Ifaces)

	// 有界并发执行独立查询（最多 3 并发），各自写独立下标或局部变量保证结果确定且零竞态
	f.TSTargetChecks = make([]RouteCheck, len(tsTargets))
	f.EndpointChecks = make([]RouteCheck, len(epTargets))
	var magicDNSAddrs []netip.Addr
	var lanCheck *RouteCheck

	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	runTask := func(fn func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			fn()
		}()
	}

	for i, tgt := range tsTargets {
		i, tgt := i, tgt
		runTask(func() {
			rt, rerr := env.Platform.RouteTo(ctx, tgt)
			f.TSTargetChecks[i] = RouteCheck{Target: tgt, Route: rt, Err: rerr}
		})
	}
	for i, ep := range epTargets {
		i, ep := i, ep
		runTask(func() {
			rt, rerr := env.Platform.RouteTo(ctx, ep)
			f.EndpointChecks[i] = RouteCheck{Target: ep, Route: rt, Err: rerr}
		})
	}
	if magicDNSName != "" {
		lookup := c.lookupIP4
		if lookup == nil {
			lookup = defaultLookupIP4
		}
		runTask(func() {
			if ips, err := lookup(ctx, magicDNSName); err == nil {
				magicDNSAddrs = ips
			}
		})
	}
	if hasLAN {
		runTask(func() {
			rt, rerr := env.Platform.RouteTo(ctx, lanTarget)
			lanCheck = &RouteCheck{Target: lanTarget, Route: rt, Err: rerr}
		})
	}
	for i, mp := range meshPlans {
		i, mp := i, mp
		runTask(func() {
			rt, rerr := env.Platform.RouteTo(ctx, mp.target)
			f.ExtraMeshChecks[i].Probe = RouteCheck{Target: mp.target, Route: rt, Err: rerr}
		})
	}
	wg.Wait()

	f.MagicDNSAddrs = magicDNSAddrs
	if len(f.ProxyTUNs) > 0 && c.auditConfig != nil {
		if audit, err := c.auditConfig(); err == nil {
			f.ConfigAudit = audit
		}
	}
	customFakeIP, _ := customFakeIPPrefix(f.ConfigAudit)
	if len(f.ProxyTUNs) > 0 && (f.MagicDNSName == "" || !containsFakeIP(f.MagicDNSAddrs, customFakeIP)) {
		lookup := c.lookupIP4
		if lookup == nil {
			lookup = defaultLookupIP4
		}
		if ips, err := lookup(ctx, fakeIPProbeHost); err == nil {
			f.FakeIPProbeAddrs = ips
		}
	}
	f.LANCheck = lanCheck
	return Analyze(f)
}

// Analyze 纯函数分析所有代理冲突事实。规则见 docs/RULES.md 的 proxy.* 条目。
func Analyze(f Facts) []finding.Finding {
	if f.IfacesErr != nil {
		return []finding.Finding{
			finding.New("proxy.iface_error", finding.Warn, "读取网卡失败，跳过代理冲突检测").
				WithEvidence("error", f.IfacesErr.Error()),
		}
	}

	// 先检查是否全部 RouteTo 都是未实现/不支持
	if len(f.TSTargetChecks) > 0 {
		allNotImpl := true
		for _, chk := range f.TSTargetChecks {
			if !platform.IsNotImplemented(chk.Err) && !errors.Is(chk.Err, platform.ErrUnsupported) {
				allNotImpl = false
				break
			}
		}
		if allNotImpl {
			return []finding.Finding{
				finding.New("proxy.route_unsupported", finding.Skip, "代理冲突检测需要系统路由查询支持（当前平台尚未实现）"),
			}
		}
	}

	var out []finding.Finding
	proxyNames := make(map[string]bool, len(f.ProxyTUNs))
	for _, pt := range f.ProxyTUNs {
		proxyNames[pt.Iface.Name] = true
	}

	// 汇总额外从 RouteTo 发现的未知隧道网卡
	isProxyIface := func(rt platform.Route) (string, bool) {
		if proxyNames[rt.Iface] {
			if it, ok := platform.FindInterface(f.Ifaces, rt.Iface); ok {
				return it.Label(), true
			}
			return rt.Iface, true
		}
		// Tailscale / ZeroTier / EasyTier / WireGuard 是合法组网网卡，
		// 不能因为它们也是 Tunnel 类型就当成代理 TUN。
		if it, ok := platform.FindInterface(f.Ifaces, rt.Iface); ok {
			if _, isMesh := classifyMeshIface(it); isMesh {
				return "", false
			}
		}
		if rt.Gateway.IsValid() && netx.Classify(rt.Gateway) == netx.ClassFakeIP {
			return rt.Iface, true
		}
		if it, ok := platform.FindInterface(f.Ifaces, rt.Iface); ok {
			if it.Kind == platform.KindTunnel {
				return it.Label(), true
			}
		}
		return "", false
	}

	// 1. 代理 TUN 检测结果
	if len(f.ProxyTUNs) > 0 {
		var desc []string
		for _, pt := range f.ProxyTUNs {
			desc = append(desc, fmt.Sprintf("%s（%s）", pt.Iface.Label(), pt.Reason))
		}
		out = append(out, finding.New("proxy.tun_detected", finding.Info,
			fmt.Sprintf("检测到开启了代理 TUN 网卡：%s", strings.Join(func() []string {
				names := make([]string, len(f.ProxyTUNs))
				for i, p := range f.ProxyTUNs {
					names[i] = p.Iface.Label()
				}
				return names
			}(), "、"))).
			WithDetail("识别依据：%s。", strings.Join(desc, "；")).
			WithEvidence("proxy_tun", strings.Join(desc, "; ")))
	}

	// 2. 未运行 Tailscale 且未指定目标的情况
	if !f.HasTailscale && len(f.UserTargets) == 0 && len(f.ExtraMeshChecks) == 0 {
		if len(f.ProxyTUNs) == 0 {
			out = append(out, finding.New("proxy.no_tun", finding.OK, "没有检测到开启 TUN 模式的代理软件，不会抢占组网路由"))
		}
		hijacked := false
		for _, chk := range f.TSTargetChecks {
			if chk.Err == nil {
				if pLabel, yes := isProxyIface(chk.Route); yes {
					hijacked = true
					fnd := finding.New("proxy.tailscale_absent", finding.Skip,
						fmt.Sprintf("本机当前未运行 Tailscale，但代理 TUN（%s）正在接管 100.64.0.0/10 网段", pLabel)).
						WithDetail("现在虽然没开 Tailscale，但一旦打开，代理的规则（匹配 %s）可能会抢走 Tailscale 流量。提前把排除网段加上可以一步到位避坑。", nonZeroPrefix(chk.Route.Dst)).
						WithFix(mihomoRouteExcludeFix()...).
						WithEvidence("matched_route", chk.Route.Raw)
					out = append(out, fnd)
					break
				}
			}
		}
		if !hijacked {
			out = append(out, finding.New("proxy.tailscale_absent", finding.Skip, "没有检测到正在运行的 Tailscale，跳过组网路由冲突检查"))
		}
		if hf, ok := fakeIPHijackFinding(f); ok {
			out = append(out, hf)
		}
		if cf, ok := configAuditFinding(f); ok {
			out = append(out, cf)
		}
		return out
	}

	// 3. Tailscale 虚拟网路由检查
	if len(f.ProxyTUNs) == 0 {
		// 检查是否意外有某条 RouteTo 走到了没被事前识别的非 Tailscale 隧道
		anyUnknownTUN := false
		for _, chk := range f.TSTargetChecks {
			if chk.Err == nil {
				if _, yes := isProxyIface(chk.Route); yes {
					anyUnknownTUN = true
					break
				}
			}
		}
		if !anyUnknownTUN {
			for _, mc := range f.ExtraMeshChecks {
				if mc.Probe.Err == nil {
					if _, yes := isProxyIface(mc.Probe.Route); yes {
						anyUnknownTUN = true
						break
					}
				}
			}
		}
		if !anyUnknownTUN {
			out = append(out, finding.New("proxy.no_tun", finding.OK, "没有检测到代理 TUN 模式，不存在代理抢占组网流量的问题"))
		}
	}

	var hijackedRoutes []RouteCheck
	var okRoutes []RouteCheck
	for _, chk := range f.TSTargetChecks {
		if chk.Err != nil {
			continue
		}
		if _, yes := isProxyIface(chk.Route); yes {
			hijackedRoutes = append(hijackedRoutes, chk)
			continue
		}
		if it, ok := platform.FindInterface(f.Ifaces, chk.Route.Iface); ok && platform.IsTailscale(it) {
			okRoutes = append(okRoutes, chk)
			continue
		}
		// 本机明明有 Tailscale 网卡，但发往 Tailscale IP 的包却去了物理网卡（例如 en0 / WLAN）
		if len(f.TailscaleIfs) > 0 {
			hijackedRoutes = append(hijackedRoutes, chk)
		}
	}

	if len(hijackedRoutes) > 0 {
		first := hijackedRoutes[0]
		outLabel := first.Route.Iface
		if it, ok := platform.FindInterface(f.Ifaces, first.Route.Iface); ok {
			outLabel = it.Label()
		}
		detail := fmt.Sprintf("发往 Tailscale 地址 %s 的数据包，实际走了 %s（命中路由 %s），而不是 Tailscale 网卡。代理节点在公网上，根本找不到你的私人组网设备，所以会直接连不上或一直转圈超时。",
			first.Target, outLabel, nonZeroPrefix(first.Route.Dst))
		fnd := finding.New("proxy.ts_route_hijacked", finding.Fail,
			fmt.Sprintf("代理软件（%s）抢走了 Tailscale 的组网流量", outLabel)).
			WithDetail("%s", detail).
			WithFix(mihomoRouteExcludeFix()...)
		for _, h := range hijackedRoutes {
			fnd = fnd.WithEvidence("hijacked."+h.Target.String(), fmt.Sprintf("iface=%s dst=%s", h.Route.Iface, nonZeroPrefix(h.Route.Dst)))
		}
		out = append(out, fnd)
	} else if len(okRoutes) > 0 {
		fnd := finding.New("proxy.ts_route_ok", finding.OK, "Tailscale 虚拟网流量（100.64.0.0/10）正常走 Tailscale 网卡，没有被代理抢走")
		for _, okc := range okRoutes {
			fnd = fnd.WithEvidence("ts_route."+okc.Target.String(), okc.Route.Iface)
		}
		out = append(out, fnd)
	}

	// 3.5 EasyTier / ZeroTier / WireGuard 虚拟网路由检查
	var meshHijacked []ExtraMeshCheck
	var meshOK []ExtraMeshCheck
	for _, mc := range f.ExtraMeshChecks {
		if mc.Probe.Err != nil {
			continue
		}
		if _, yes := isProxyIface(mc.Probe.Route); yes {
			meshHijacked = append(meshHijacked, mc)
			continue
		}
		if mc.Probe.Route.Iface == mc.Iface.Name {
			meshOK = append(meshOK, mc)
		}
	}
	if len(meshHijacked) > 0 {
		var excludePrefixes []string
		for _, mc := range meshHijacked {
			excludePrefixes = append(excludePrefixes, mc.Prefix.Masked().String())
		}
		if f.HasTailscale {
			// 同时在线时把 Tailscale 的网段一并带上，避免用户复制后还要再改一次。
			excludePrefixes = append(excludePrefixes, "100.64.0.0/10", "fd7a:115c:a1e0::/48")
		}
		fix := dynamicMeshRouteExcludeFix(excludePrefixes)
		for _, mc := range meshHijacked {
			pLabel, _ := isProxyIface(mc.Probe.Route)
			if pLabel == "" {
				pLabel = mc.Probe.Route.Iface
			}
			out = append(out, finding.New("proxy.mesh_route_hijacked", finding.Fail,
				fmt.Sprintf("代理软件（%s）抢走了 %s 的组网流量（%s）", pLabel, mc.MeshName, mc.Prefix.Masked())).
				WithDetail("发往 %s 虚拟网地址 %s 的数据包实际走了 %s，而不是 %s 组网网卡（命中路由 %s），导致组网设备互访或串流断连。",
					mc.MeshName, mc.Probe.Target, pLabel, mc.MeshName, nonZeroPrefix(mc.Probe.Route.Dst)).
				WithFix(fix...).
				WithEvidence("mesh", mc.MeshName).
				WithEvidence("subnet", mc.Prefix.Masked().String()).
				WithEvidence("route_iface", mc.Probe.Route.Iface).
				WithEvidence("probe", mc.Probe.Target.String()))
		}
	}
	for _, mc := range meshOK {
		out = append(out, finding.New("proxy.mesh_route_ok", finding.OK,
			fmt.Sprintf("%s 虚拟网流量（%s）正常走组网网卡，未被代理抢占", mc.MeshName, mc.Prefix.Masked())).
			WithEvidence("mesh", mc.MeshName).
			WithEvidence("subnet", mc.Prefix.Masked().String()).
			WithEvidence("route_iface", mc.Probe.Route.Iface).
			WithEvidence("probe", mc.Probe.Target.String()))
	}

	// 4. 外层打洞公网端点是否走代理 TUN（区分默认路由真走 TUN vs 仅拆分路由）
	defaultViaProxy := false
	defaultProxyLabel := ""
	if f.Default4Err == nil {
		if l, yes := isProxyIface(f.Default4); yes {
			defaultViaProxy = true
			defaultProxyLabel = l
		}
	}
	var epHijacked []RouteCheck
	for _, chk := range f.EndpointChecks {
		if chk.Err != nil {
			continue
		}
		if _, yes := isProxyIface(chk.Route); yes {
			epHijacked = append(epHijacked, chk)
		}
	}
	switch {
	case defaultViaProxy && !f.AllOnlineDirect:
		fnd := finding.New("proxy.endpoint_via_tun", finding.Warn,
			fmt.Sprintf("系统默认路由已指向代理 TUN（%s），Tailscale 外层打洞流量会走代理", defaultProxyLabel)).
			WithDetail("即使排除了 100.64.0.0/10 虚拟网段，因为当前默认出口就是代理网卡 %s，Tailscale 底层发出的 P2P 打洞包还是会进代理被转手，容易打洞失败退化走中继。", defaultProxyLabel).
			WithFix(endpointViaTUNFix()...).
			WithEvidence("default_route_iface", f.Default4.Iface)
		for _, e := range epHijacked {
			fnd = fnd.WithEvidence("endpoint_route."+e.Target.String(), fmt.Sprintf("iface=%s dst=%s", e.Route.Iface, nonZeroPrefix(e.Route.Dst)))
		}
		out = append(out, fnd)
	case defaultViaProxy:
		fnd := finding.New("proxy.endpoint_via_tun", finding.Info,
			fmt.Sprintf("系统默认路由指向代理 TUN（%s），但当前在线设备均已直连，暂不影响", defaultProxyLabel)).
			WithDetail("当前系统默认出口是代理网卡 %s，按理外层打洞流量可能受影响，但目前所有在线 Tailscale 设备均已成功直连。只有当后续出现走中继时，才需要按下面步骤处理。", defaultProxyLabel).
			WithFix(endpointViaTUNFix()...).
			WithEvidence("default_route_iface", f.Default4.Iface)
		for _, e := range epHijacked {
			fnd = fnd.WithEvidence("endpoint_route."+e.Target.String(), fmt.Sprintf("iface=%s dst=%s", e.Route.Iface, nonZeroPrefix(e.Route.Dst)))
		}
		out = append(out, fnd)
	case len(epHijacked) > 0 && !f.AllOnlineDirect:
		first := epHijacked[0]
		pLabel := first.Route.Iface
		if it, ok := platform.FindInterface(f.Ifaces, first.Route.Iface); ok {
			pLabel = it.Label()
		}
		fnd := finding.New("proxy.endpoint_via_tun", finding.Info,
			fmt.Sprintf("代理 TUN（%s）通过拆分路由接管了公网流量（一般不影响 Tailscale）", pLabel)).
			WithDetail("Tailscale 通常会直接绑定物理网卡（默认出口）绕过代理的拆分路由。只有当你运行 `tongle tailscale --ping` 实测仍走中继时，才需要按下面步骤处理。").
			WithFix(endpointViaTUNFix()...)
		for _, e := range epHijacked {
			fnd = fnd.WithEvidence("endpoint_route."+e.Target.String(), fmt.Sprintf("iface=%s dst=%s", e.Route.Iface, nonZeroPrefix(e.Route.Dst)))
		}
		out = append(out, fnd)
	}

	// 5. MagicDNS fake-ip 检查（未命中时再看主动 fake-ip 探针，避免重复告警）
	customFakeIP, _ := customFakeIPPrefix(f.ConfigAudit)
	magicDNSFakeIPEmitted := false
	for _, a := range f.MagicDNSAddrs {
		if isFakeIPAddr(a, customFakeIP) {
			magicDNSFakeIPEmitted = true
			rangeDesc := "198.18.0.0/15"
			if netx.Classify(a) != netx.ClassFakeIP && customFakeIP.IsValid() {
				rangeDesc = customFakeIP.String()
			}
			out = append(out, finding.New("proxy.magicdns_fakeip", finding.Warn,
				"Tailscale 设备域名被代理 fake-ip 劫持了").
				WithDetail("查询本机 MagicDNS 域名 %s 时返回了代理软件的假地址 %s（%s）。用设备名远程连接时会连到错误地址。", f.MagicDNSName, a, rangeDesc).
				WithFix(magicDNSFakeIPFix()...).
				WithEvidence("magicdns_query", f.MagicDNSName).
				WithEvidence("resolved_ip", a.String()))
			break
		}
	}
	if !magicDNSFakeIPEmitted {
		if hf, ok := fakeIPHijackFinding(f); ok {
			out = append(out, hf)
		}
	}

	// 6. 局域网网段被代理接管检查
	if f.LANCheck != nil && f.LANCheck.Err == nil {
		if pLabel, yes := isProxyIface(f.LANCheck.Route); yes {
			out = append(out, finding.New("proxy.lan_captured", finding.Warn,
				fmt.Sprintf("宿舍局域网流量也被代理软件（%s）接管了", pLabel)).
				WithDetail("访问同网段设备（测试地址 %s）没有直接走校园网卡，而是进了代理 TUN，可能导致宿舍内设备互访失败。", f.LANCheck.Target).
				WithFix("在 Clash Verge / Mihomo / sing-box 的代理设置里打开「绕过局域网（Bypass LAN）」开关。").
				WithEvidence("lan_probe", fmt.Sprintf("%s -> %s", f.LANCheck.Target, f.LANCheck.Route.Iface)))
		}
	}

	if cf, ok := configAuditFinding(f); ok {
		out = append(out, cf)
	}

	return out
}

func (c *Check) pickTSTargets(status *tsapi.Status, hasTS bool) []netip.Addr {
	if len(c.cfg.Targets) > 0 {
		out := make([]netip.Addr, 0, len(c.cfg.Targets))
		for _, a := range c.cfg.Targets {
			if a.IsValid() {
				out = append(out, a.Unmap())
			}
		}
		return out
	}
	var out []netip.Addr
	seen := make(map[netip.Addr]bool)
	add := func(a netip.Addr) {
		a = a.Unmap()
		if a.IsValid() && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	if status != nil {
		count := 0
		for _, p := range status.Peers() {
			if !p.Online {
				continue
			}
			for _, ip := range p.IPs() {
				if ip.Is4() {
					add(ip)
					break
				}
			}
			count++
			if count >= 3 {
				break
			}
		}
	}
	if hasTS || len(out) > 0 {
		add(netx.MagicDNS)
	}
	return out
}

func pickPublicEndpoints(status *tsapi.Status) []netip.Addr {
	if status == nil {
		return nil
	}
	var out []netip.Addr
	seen := make(map[netip.Addr]bool)
	tryAdd := func(ep string) {
		if ep == "" {
			return
		}
		if ap, err := netip.ParseAddrPort(ep); err == nil {
			a := ap.Addr().Unmap()
			if a.Is4() && netx.Classify(a) == netx.ClassPublic && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	for _, p := range status.Peers() {
		if !p.Online || p.CurAddr != "" {
			continue // 已直连的设备说明打洞没被拦，跳过
		}
		for _, a := range p.Addrs {
			tryAdd(a)
			if len(out) >= 2 {
				return out
			}
		}
	}
	return out
}

func pickLANProbeAddr(ifaces []platform.Interface) (netip.Addr, bool) {
	for _, it := range ifaces {
		if !it.Up || !it.Kind.Physical() {
			continue
		}
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if !a.Is4() || netx.Classify(a) == netx.ClassLinkLocal || p.Bits() >= 31 {
				continue
			}
			b := a.As4()
			// 取同网段最后一个字节相邻的 IP 作为探路地址（只查路由表，不发任何包）
			if b[3] == 2 || b[3] == 3 {
				b[3] = 4
			} else if b[3] < 250 {
				b[3]++
			} else {
				b[3]--
			}
			cand := netip.AddrFrom4(b)
			if p.Contains(cand) && cand != a {
				return cand, true
			}
		}
	}
	return netip.Addr{}, false
}

func detectProxyTUNs(ifaces []platform.Interface, table4 []platform.Route) []ProxyTUN {
	splitCount := make(map[string]int)
	fakeGWCount := make(map[string]int)
	for _, r := range table4 {
		if r.Iface == "" {
			continue
		}
		if r.Gateway.IsValid() && netx.Classify(r.Gateway) == netx.ClassFakeIP {
			fakeGWCount[r.Iface]++
		}
		if r.Dst.IsValid() && splitRoutePrefixes[r.Dst.Masked()] {
			splitCount[r.Iface]++
		}
	}

	var out []ProxyTUN
	for _, it := range ifaces {
		if !it.Up {
			continue
		}
		_, isMesh := classifyMeshIface(it)
		isFake := platform.IsFakeIPTUN(it)
		// 合法的组网网卡（Tailscale / ZeroTier / EasyTier / WireGuard）只有
		// 在带 fake-ip 或确实承载了 >=2 条全局拆分路由时才当代理 TUN。
		// 正常的点对点组网子网不会命中。
		if isMesh && !isFake && splitCount[it.Name] < 2 {
			continue
		}
		if it.Kind != platform.KindTunnel && !isFake {
			// 组网网卡即便系统没把它标成 tunnel，拆分路由特征也足以识别。
			if !isMesh || splitCount[it.Name] < 2 {
				continue
			}
		}
		var reasons []string
		if isFake {
			reasons = append(reasons, "带有代理 fake-ip 网段 198.18.0.0/15")
		}
		ln := strings.ToLower(it.Name + " " + it.DisplayName)
		for _, kw := range []string{"clash", "mihomo", "meta", "sing-box", "singbox", "nekoray", "v2ray", "xray"} {
			if strings.Contains(ln, kw) {
				reasons = append(reasons, "网卡名包含 "+kw)
				break
			}
		}
		if splitCount[it.Name] >= 2 {
			reasons = append(reasons, fmt.Sprintf("承载了 %d 条 TUN 拆分路由", splitCount[it.Name]))
		} else if fakeGWCount[it.Name] > 0 && len(reasons) == 0 {
			reasons = append(reasons, "路由表下一跳指向 fake-ip")
		}
		if len(reasons) > 0 {
			out = append(out, ProxyTUN{Iface: it, Reason: strings.Join(reasons, "，")})
		}
	}
	return out
}

func defaultLookupIP4(ctx context.Context, host string) ([]netip.Addr, error) {
	dctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(dctx, "ip4", host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out, nil
}

func nonZeroPrefix(p netip.Prefix) string {
	if !p.IsValid() {
		return "默认/未知网段"
	}
	return p.String()
}

func customFakeIPPrefix(audit *proxycfg.AuditSummary) (netip.Prefix, bool) {
	if audit == nil || audit.FakeIPRange == "" {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(audit.FakeIPRange)
	if err != nil {
		return netip.Prefix{}, false
	}
	p = p.Masked()
	if !p.Addr().Is4() || p.Bits() < 8 {
		return netip.Prefix{}, false
	}
	if netx.CGNAT.Overlaps(p) || p.Contains(netip.MustParseAddr("127.0.0.1")) {
		return netip.Prefix{}, false
	}
	return p, true
}

func isFakeIPAddr(a netip.Addr, custom netip.Prefix) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	return netx.Classify(a) == netx.ClassFakeIP || (custom.IsValid() && custom.Contains(a))
}

func containsFakeIP(addrs []netip.Addr, custom netip.Prefix) bool {
	for _, a := range addrs {
		if isFakeIPAddr(a, custom) {
			return true
		}
	}
	return false
}

func fakeIPHijackFinding(f Facts) (finding.Finding, bool) {
	customFakeIP, _ := customFakeIPPrefix(f.ConfigAudit)
	for _, a := range f.FakeIPProbeAddrs {
		if isFakeIPAddr(a, customFakeIP) {
			goos := f.OS
			if goos == "" {
				goos = runtime.GOOS
			}
			rangeDesc := "198.18.0.0/15"
			if netx.Classify(a) != netx.ClassFakeIP && customFakeIP.IsValid() {
				rangeDesc = customFakeIP.String()
			}
			return finding.New("proxy.dns_fakeip_hijack", finding.Warn,
				"检测到代理 DNS fake-ip 正在劫持组网与内网域名").
				WithDetail("主动探测组网测试域名 %s 时返回了代理软件的假地址 %s（%s）。这会导致 Tailscale MagicDNS、局域网主机名以及 STUN 打洞探测域名解析异常。",
					fakeIPProbeHost, a, rangeDesc).
				WithFix(dnsFakeIPHijackFix(goos)...).
				WithEvidence("probe_host", fakeIPProbeHost).
				WithEvidence("resolved_ip", a.String()), true
		}
	}
	return finding.Finding{}, false
}

func configAuditFinding(f Facts) (finding.Finding, bool) {
	if len(f.ProxyTUNs) == 0 || f.ConfigAudit == nil {
		return finding.Finding{}, false
	}

	// 汇总本机需要的 route-exclude-address（去重并保持顺序）。
	var requiredRoutes []string
	seenReq := make(map[string]bool)
	addReq := func(raw string) {
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return
		}
		norm := p.Masked().String()
		if !seenReq[norm] {
			seenReq[norm] = true
			requiredRoutes = append(requiredRoutes, norm)
		}
	}
	if f.HasTailscale || len(f.TailscaleIfs) > 0 {
		addReq("100.64.0.0/10")
	}
	var extraMeshPrefixes []string
	for _, mc := range f.ExtraMeshChecks {
		if mc.Prefix.IsValid() {
			norm := mc.Prefix.Masked().String()
			addReq(norm)
			extraMeshPrefixes = append(extraMeshPrefixes, norm)
		}
	}

	excludes := make([]netip.Prefix, 0, len(f.ConfigAudit.RouteExcludes))
	for _, raw := range f.ConfigAudit.RouteExcludes {
		if p, err := netip.ParsePrefix(raw); err == nil {
			excludes = append(excludes, p.Masked())
		}
	}

	var missingRoutes []string
	for _, reqStr := range requiredRoutes {
		req := netip.MustParsePrefix(reqStr)
		if !prefixCovered(req, excludes) {
			missingRoutes = append(missingRoutes, reqStr)
		}
	}

	var missingFilters []string
	if f.ConfigAudit.DNSEnhancedMode == "fake-ip" {
		hasTSNet := false
		hasTSCom := false
		hasSTUN := false
		for _, item := range f.ConfigAudit.FakeIPFilters {
			low := strings.ToLower(strings.TrimSpace(item))
			switch low {
			case "+.ts.net", "*.ts.net", ".ts.net":
				hasTSNet = true
			case "+.tailscale.com", "*.tailscale.com", ".tailscale.com":
				hasTSCom = true
			case "stun.*", "+.stun.*", "stun.*.*", "+.stun.*.*", "stun.*.*.*", "+.stun.*.*.*":
				hasSTUN = true
			}
		}
		if (f.HasTailscale || len(f.TailscaleIfs) > 0) && !hasTSNet {
			missingFilters = append(missingFilters, "+.ts.net")
		}
		if (f.HasTailscale || len(f.TailscaleIfs) > 0) && !hasTSCom {
			missingFilters = append(missingFilters, "+.tailscale.com")
		}
		if !hasSTUN {
			missingFilters = append(missingFilters, "stun.*.*")
		}
	}

	missing := make([]string, 0, len(missingRoutes)+len(missingFilters))
	missing = append(missing, missingRoutes...)
	missing = append(missing, missingFilters...)
	if len(missing) == 0 {
		return finding.Finding{}, false
	}

	clientName := f.ConfigAudit.ClientName
	if clientName == "" {
		clientName = "代理客户端"
	}

	var detailParts []string
	if len(missingRoutes) > 0 {
		detailParts = append(detailParts, fmt.Sprintf("缺少 route-exclude-address：%s", strings.Join(missingRoutes, "、")))
	}
	if len(missingFilters) > 0 {
		detailParts = append(detailParts, fmt.Sprintf("缺少 fake-ip-filter：%s", strings.Join(missingFilters, "、")))
	}

	goos := f.OS
	if goos == "" {
		goos = runtime.GOOS
	}

	var fixes []string
	if f.ConfigAudit.Format == "sing-box-json" {
		fixes = append(fixes, "在 sing-box 配置中合入以下 TUN 排除网段与 DNS 直连规则片段，保存并重启 TUN：\n"+
			proxycfg.GenerateSingBoxTUNOverrideJSON(extraMeshPrefixes))
	} else {
		fixes = append(fixes,
			"推荐（无损追加，不覆盖订阅原有白名单）：在 Clash Verge Rev 的「订阅 → 全局扩展脚本（Script.js）」中合入以下脚本并保存：\n"+
				proxycfg.GenerateClashVergeScriptJS(extraMeshPrefixes, goos),
			"备选（独立 Mihomo / 无原白名单时）：在「全局扩展覆写配置（Merge YAML）」或配置文件中加入：\n"+
				proxycfg.GenerateClashVergeMergeYAML(extraMeshPrefixes, goos),
		)
	}

	fnd := finding.New("proxy.config_missing_excludes", finding.Warn,
		fmt.Sprintf("本机 %s 配置缺少 %d 项组网/STUN 排除规则", clientName, len(missing))).
		WithDetail("结构化审计发现当前代理配置%s。补充这些排除规则可避免重启代理或切换网络后再次劫持组网与 STUN 打洞流量（审计不会读取或输出你的节点、订阅或密钥）。", strings.Join(detailParts, "；")).
		WithFix(fixes...).
		WithEvidence("client", clientName).
		WithEvidence("missing_excludes", strings.Join(missing, ", "))
	if f.ConfigAudit.TUNStack != "" {
		fnd = fnd.WithEvidence("tun_stack", f.ConfigAudit.TUNStack)
	}
	return fnd, true
}

func prefixCovered(req netip.Prefix, excludes []netip.Prefix) bool {
	req = req.Masked()
	for _, ex := range excludes {
		ex = ex.Masked()
		if ex.Overlaps(req) && ex.Bits() <= req.Bits() && ex.Contains(req.Addr()) {
			return true
		}
	}
	return false
}
