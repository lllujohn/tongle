package peer

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func mustMAC(s string) net.HardwareAddr {
	hw, err := netx.ParseMAC(s)
	if err != nil {
		panic(err)
	}
	return hw
}

func ids(fs []finding.Finding) map[string]finding.Finding {
	m := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func campusIfaces() []platform.Interface {
	return []platform.Interface{
		{Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi,
			Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun4", Up: true, Kind: platform.KindTunnel,
			Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
		{Name: "utun6", Up: true, Kind: platform.KindTunnel,
			Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
	}
}

func allTimeout() []PortResult {
	return []PortResult{
		{Port: 3389, State: PortTimeout},
		{Port: 22, State: PortTimeout},
		{Port: 445, State: PortTimeout},
		{Port: 5900, State: PortTimeout},
	}
}

func TestAnalyzeProxyARPRealCase(t *testing.T) {
	// 实测复现：macOS arp 输出 40:73:4d:1b:0:2 与网关 Windows 格式 40-73-4D-1B-00-02 一致
	f := Facts{
		Target:       netip.MustParseAddr("10.20.1.88"),
		Ifaces:       campusIfaces(),
		DefaultRoute: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
		RouteTo:      platform.Route{Iface: "en0"},
		TargetNeigh:  platform.Neighbor{IP: netip.MustParseAddr("10.20.1.88"), MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable},
		GatewayNeigh: platform.Neighbor{IP: netip.MustParseAddr("10.20.0.1"), MAC: mustMAC("40-73-4D-1B-00-02"), State: platform.NeighReachable},
		Ports:        allTimeout(),
	}
	got := ids(Analyze(Config{}, f))
	pa, ok := got["peer.proxy_arp"]
	if !ok || pa.Severity != finding.Fail || len(pa.Fix) == 0 {
		t.Fatalf("应精确命中 peer.proxy_arp(Fail)：%+v", got)
	}
	if _, dup := got["peer.port_filtered"]; dup {
		t.Error("已判定 proxy_arp 时不应再重复报 port_filtered")
	}
}

func TestAnalyzeProxyARPWithOpenPortDowngradesToWarn(t *testing.T) {
	f := Facts{
		Target:       netip.MustParseAddr("10.20.1.88"),
		Ifaces:       campusIfaces(),
		DefaultRoute: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
		RouteTo:      platform.Route{Iface: "en0"},
		TargetNeigh:  platform.Neighbor{IP: netip.MustParseAddr("10.20.1.88"), MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable},
		GatewayNeigh: platform.Neighbor{IP: netip.MustParseAddr("10.20.0.1"), MAC: mustMAC("40-73-4D-1B-00-02"), State: platform.NeighReachable},
		Ports:        []PortResult{{Port: 3389, State: PortOpen, RTT: 4 * time.Millisecond}},
	}
	got := ids(Analyze(Config{}, f))
	pa, ok := got["peer.proxy_arp"]
	if !ok || pa.Severity != finding.Warn {
		t.Fatalf("Proxy ARP 但有开放端口时应降级为 Warn：%v", got)
	}
	if strings.Contains(pa.Detail, "局域网直连行不通") {
		t.Errorf("降级后的 Detail 不应包含矛盾表述：%s", pa.Detail)
	}
	if got["peer.port_open"].Severity != finding.OK {
		t.Errorf("开放端口仍应报 port_open(OK)：%v", got)
	}
}

func TestAnalyzeCrossSubnetNoFalseProxyARP(t *testing.T) {
	// 跨网段正常走网关，绝不能误报 peer.proxy_arp
	f := Facts{
		Target:       netip.MustParseAddr("10.30.1.88"),
		Ifaces:       campusIfaces(),
		DefaultRoute: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
		RouteTo:      platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
		TargetNeigh:  platform.Neighbor{MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable},
		GatewayNeigh: platform.Neighbor{MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable},
		Ports:        []PortResult{{Port: 3389, State: PortOpen, RTT: 3 * time.Millisecond}},
	}
	got := ids(Analyze(Config{}, f))
	if _, bad := got["peer.proxy_arp"]; bad {
		t.Fatal("跨网段绝不能误报 peer.proxy_arp")
	}
	if got["peer.not_same_subnet"].Severity != finding.Info {
		t.Errorf("跨网段应报 not_same_subnet：%v", got)
	}
	if got["peer.port_open"].Severity != finding.OK {
		t.Errorf("开放端口应报 port_open：%v", got)
	}
}

func TestAnalyzeL2OKWithFirewallAndRST(t *testing.T) {
	base := Facts{
		Target:       netip.MustParseAddr("10.20.1.88"),
		Ifaces:       campusIfaces(),
		DefaultRoute: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
		RouteTo:      platform.Route{Iface: "en0"},
		TargetNeigh:  platform.Neighbor{MAC: mustMAC("a4:83:e7:11:22:33"), State: platform.NeighReachable},
		GatewayNeigh: platform.Neighbor{MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable},
	}

	// 防火墙拦截
	f1 := base
	f1.Ports = allTimeout()
	got1 := ids(Analyze(Config{}, f1))
	if got1["peer.l2_ok"].Severity != finding.OK || got1["peer.port_filtered"].Severity != finding.Warn {
		t.Fatalf("二层通+全超时应报 l2_ok + port_filtered：%v", got1)
	}
	// 安全红线：Fix 不能建议在校园网直接关防火墙或裸开 3389
	fixAll := strings.Join(got1["peer.port_filtered"].Fix, "\n")
	if !strings.Contains(fixAll, "Tailscale") {
		t.Errorf("防火墙建议应推荐 Tailscale 而非裸开 3389：%s", fixAll)
	}

	// 收到 RST
	f2 := base
	f2.Ports = []PortResult{{Port: 3389, State: PortClosed}, {Port: 22, State: PortTimeout}}
	got2 := ids(Analyze(Config{}, f2))
	if got2["peer.l2_ok"].Severity != finding.OK || got2["peer.port_closed"].Severity != finding.Info {
		t.Fatalf("收到 RST 应报 l2_ok + port_closed：%v", got2)
	}
}

func TestAnalyzeProxyHijackTailscaleAndInvalidTargets(t *testing.T) {
	// 1. 代理 TUN 劫持
	gotProxy := ids(Analyze(Config{}, Facts{
		Target:  netip.MustParseAddr("10.20.1.88"),
		Ifaces:  campusIfaces(),
		RouteTo: platform.Route{Iface: "utun6", Dst: pfx("10.0.0.0/8")},
	}))
	if gotProxy["peer.route_via_tunnel"].Severity != finding.Warn {
		t.Fatalf("走 utun6 应报 route_via_tunnel：%v", gotProxy)
	}

	// 2. Tailscale IP + 端口探测
	gotTS := ids(Analyze(Config{}, Facts{
		Target: netip.MustParseAddr("100.101.1.3"),
		Ifaces: campusIfaces(),
		Ports:  []PortResult{{Port: 3389, State: PortOpen}},
	}))
	if gotTS["peer.target_is_tailscale"].Severity != finding.Info || gotTS["peer.port_open"].Severity != finding.OK {
		t.Fatalf("Tailscale IP 应跳过 ARP 并继续报端口：%v", gotTS)
	}

	// 3. 本机 IP / 回环 / 网关
	for _, badIP := range []string{"127.0.0.1", "10.20.3.4"} {
		gotBad := ids(Analyze(Config{}, Facts{
			Target: netip.MustParseAddr(badIP),
			Ifaces: campusIfaces(),
		}))
		if gotBad["peer.target_invalid"].Severity != finding.Fail {
			t.Errorf("%s 应报 target_invalid：%v", badIP, gotBad)
		}
	}
	gotGW := ids(Analyze(Config{}, Facts{
		Target:       netip.MustParseAddr("10.20.0.1"),
		Ifaces:       campusIfaces(),
		DefaultRoute: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
	}))
	if gotGW["peer.target_is_gateway"].Severity != finding.Info {
		t.Errorf("输入网关应报 target_is_gateway：%v", gotGW)
	}
}

func TestLoopbackTCPProbeOpenAndClosed(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	openPort := ln.Addr().(*net.TCPAddr).Port
	defer ln.Close()

	// 再拿一个端口并立即关闭，保证它处于未监听状态以触发 RST
	ln2, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln2.Addr().(*net.TCPAddr).Port
	_ = ln2.Close()

	res := defaultProbeTCPPorts(context.Background(), netip.MustParseAddr("127.0.0.1"), []int{openPort, closedPort}, time.Second)
	if len(res) != 2 {
		t.Fatalf("期望 2 个端口结果，得到 %d", len(res))
	}
	if res[0].State != PortOpen {
		t.Errorf("监听端口 %d 应为 Open，得到 %s", openPort, res[0].State)
	}
	if res[1].State != PortClosed {
		t.Errorf("已关闭端口 %d 应为 Closed(RST)，得到 %s", closedPort, res[1].State)
	}
}

func TestRunParallelProxyARP(t *testing.T) {
	target := netip.MustParseAddr("10.20.1.88")
	gw := netip.MustParseAddr("10.20.0.1")
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces:    campusIfaces(),
			Default4:  platform.Route{Iface: "en0", Gateway: gw},
			RoutesTo:  map[netip.Addr]platform.Route{target: {Iface: "en0"}},
			Neighbors: map[netip.Addr]platform.Neighbor{target: {IP: target, MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable}, gw: {IP: gw, MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable}},
		},
		Exec: sysexec.NewFake(),
	}
	c := &Check{
		cfg:     Config{Target: target, Ports: []int{3389}},
		pokeUDP: func(context.Context, netip.Addr, time.Duration) {},
		probePorts: func(_ context.Context, _ netip.Addr, ports []int, _ time.Duration) []PortResult {
			return []PortResult{{Port: ports[0], State: PortTimeout}}
		},
	}
	got := ids(c.Run(context.Background(), env))
	if got["peer.proxy_arp"].Severity != finding.Fail {
		t.Fatalf("并发采集后应准确判定 peer.proxy_arp(Fail)：%+v", got)
	}
}

func TestResolveProfilePorts(t *testing.T) {
	cases := []struct {
		profile string
		want    []int
		label   string
	}{
		{"", DefaultPorts, "默认常用服务 (RDP/SSH/SMB/VNC)"},
		{"default", DefaultPorts, "默认常用服务 (RDP/SSH/SMB/VNC)"},
		{"  DEFAULT  ", DefaultPorts, "默认常用服务 (RDP/SSH/SMB/VNC)"},
		{"moonlight", []int{47984, 47989, 47990, 48010}, "Moonlight / Sunshine 游戏串流"},
		{"SunShine", []int{47984, 47989, 47990, 48010}, "Moonlight / Sunshine 游戏串流"},
		{"rdp", []int{3389}, "Windows 远程桌面 (RDP)"},
		{"rustdesk", []int{21115, 21116, 21117, 21118, 21119}, "RustDesk 远控"},
		{"parsec", []int{5900, 27036}, "桌面共享 / Steam 串流"},
		{"ssh", []int{22, 445, 5900}, "SSH / 开发联调"},
	}
	for _, tc := range cases {
		t.Run(tc.profile, func(t *testing.T) {
			ports, label, err := ResolveProfilePorts(tc.profile)
			if err != nil {
				t.Fatalf("ResolveProfilePorts(%q) 返回错误：%v", tc.profile, err)
			}
			if !slices.Equal(ports, tc.want) {
				t.Errorf("ResolveProfilePorts(%q) ports = %v, want %v", tc.profile, ports, tc.want)
			}
			if label != tc.label {
				t.Errorf("ResolveProfilePorts(%q) label = %q, want %q", tc.profile, label, tc.label)
			}
		})
	}

	_, _, err := ResolveProfilePorts("no-such-profile")
	if err == nil {
		t.Fatal("未知预设应返回错误")
	}
	for _, name := range SupportedProfiles() {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("未知预设错误应列出可选预设 %q：%v", name, err)
		}
	}
	if got := SupportedProfiles(); !slices.Equal(got,
		[]string{"default", "moonlight", "rdp", "rustdesk", "parsec", "ssh"}) {
		t.Errorf("SupportedProfiles() = %v", got)
	}
}

func TestNewAppliesProfile(t *testing.T) {
	c := New(Config{Profile: "moonlight"})
	if !slices.Equal(c.cfg.Ports, []int{47984, 47989, 47990, 48010}) {
		t.Errorf("Profile=moonlight 应填充串流端口，得到 %v", c.cfg.Ports)
	}

	c = New(Config{})
	if !slices.Equal(c.cfg.Ports, DefaultPorts) {
		t.Errorf("空配置应保持默认端口，得到 %v", c.cfg.Ports)
	}

	c = New(Config{Ports: []int{1234}, Profile: "rdp"})
	if !slices.Equal(c.cfg.Ports, []int{1234}) {
		t.Errorf("显式 Ports 应优先于 Profile，得到 %v", c.cfg.Ports)
	}
}

func TestPortLabelStreamingPorts(t *testing.T) {
	cases := map[int]string{
		47984: "47984 (Sunshine HTTPS 配对)",
		47989: "47989 (Sunshine HTTP 发现)",
		47990: "47990 (Sunshine Web 控制台)",
		48010: "48010 (Moonlight RTSP 串流握手)",
		21115: "21115 (RustDesk NAT 测试)",
		21116: "21116 (RustDesk ID 注册/心跳)",
		21117: "21117 (RustDesk 中继服务)",
		21118: "21118 (RustDesk Web 客户端)",
		21119: "21119 (RustDesk 中继 Web)",
		27036: "27036 (Steam Remote Play)",
	}
	for port, want := range cases {
		if got := portLabel(port); got != want {
			t.Errorf("portLabel(%d) = %q, want %q", port, got, want)
		}
	}
}

func TestAnalyzeMeshRouteSkipsARPAndAvoidsProxyFalsePositive(t *testing.T) {
	target := netip.MustParseAddr("10.20.1.88")
	gw := netip.MustParseAddr("10.20.0.1")
	gwMAC := mustMAC("40:73:4d:1b:0:2")

	cases := []struct {
		name    string
		ifName  string
		display string
	}{
		{"zerotier", "zt0", "ZeroTier"},
		{"easytier", "easytier0", "EasyTier"},
		{"wireguard", "wg0", "WireGuard"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ifaces := append(campusIfaces(), platform.Interface{
				Name: tc.ifName, DisplayName: tc.display, Up: true, Kind: platform.KindTunnel,
				Addrs: []netip.Prefix{pfx("10.144.0.2/24")},
			})
			f := Facts{
				Target:       target,
				Ifaces:       ifaces,
				DefaultRoute: platform.Route{Iface: "en0", Gateway: gw},
				RouteTo:      platform.Route{Iface: tc.ifName},
				// 故意让目标 MAC 等于网关 MAC：若没跳过 ARP 比对，就会误报 proxy_arp。
				TargetNeigh:  platform.Neighbor{IP: target, MAC: gwMAC, State: platform.NeighReachable},
				GatewayNeigh: platform.Neighbor{IP: gw, MAC: gwMAC, State: platform.NeighReachable},
				Ports:        []PortResult{{Port: 3389, State: PortOpen, RTT: 3 * time.Millisecond}},
			}
			got := ids(Analyze(Config{}, f))
			if got["peer.target_is_mesh"].Severity != finding.Info {
				t.Fatalf("组网网卡路由应报 peer.target_is_mesh(Info)：%+v", got)
			}
			if _, bad := got["peer.proxy_arp"]; bad {
				t.Errorf("组网网卡路由不应误报 peer.proxy_arp：%+v", got)
			}
			if _, bad := got["peer.route_via_tunnel"]; bad {
				t.Errorf("组网网卡路由不应误报代理 TUN 劫持：%+v", got)
			}
			if got["peer.port_open"].Severity != finding.OK {
				t.Errorf("组网路由后仍应继续端口分析：%+v", got)
			}
		})
	}

	meshIfaces := append(campusIfaces(), platform.Interface{
		Name: "zt0", DisplayName: "ZeroTier", Up: true, Kind: platform.KindTunnel,
		Addrs: []netip.Prefix{pfx("10.144.0.2/24")},
	})
	if !isNonProxyMeshIface(platform.Interface{Name: "zt0", Up: true, Kind: platform.KindTunnel}) {
		t.Error("zt0 应被识别为组网虚拟网卡")
	}
	if isNonProxyMeshIface(platform.Interface{Name: "utun6", Up: true, Kind: platform.KindTunnel,
		Addrs: []netip.Prefix{pfx("198.18.0.1/16")}}) {
		t.Error("带 Fake-IP 的代理 TUN 不应被识别为组网虚拟网卡")
	}
	if isProxyTunnelRoute(platform.Route{Iface: "zt0"}, meshIfaces) {
		t.Error("ZeroTier 路由不应被判定为代理 TUN")
	}
	if !isProxyTunnelRoute(platform.Route{Iface: "utun6"}, campusIfaces()) {
		t.Error("带 Fake-IP 的代理 TUN 仍应判定为代理 TUN")
	}
}

func TestAnalyzeStreamPartial(t *testing.T) {
	target := netip.MustParseAddr("10.20.1.88")
	base := Facts{
		Target:       target,
		Ifaces:       campusIfaces(),
		DefaultRoute: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
		RouteTo:      platform.Route{Iface: "en0"},
		TargetNeigh:  platform.Neighbor{IP: target, MAC: mustMAC("a4:83:e7:11:22:33"), State: platform.NeighReachable},
		GatewayNeigh: platform.Neighbor{MAC: mustMAC("40:73:4d:1b:0:2"), State: platform.NeighReachable},
	}

	for _, state := range []PortState{PortTimeout, PortClosed} {
		f := base
		f.Ports = []PortResult{
			{Port: 47989, State: PortOpen, RTT: 3 * time.Millisecond},
			{Port: 48010, State: state},
		}
		got := ids(Analyze(Config{}, f))
		sp, ok := got["peer.stream_partial"]
		if !ok || sp.Severity != finding.Warn {
			t.Fatalf("47989 开放 + 48010 %s 应报 peer.stream_partial(Warn)：%+v", state, got)
		}
		if len(sp.Fix) != 2 {
			t.Errorf("stream_partial 应给出两条合规建议，得到 %d 条", len(sp.Fix))
		}
		if !strings.Contains(strings.Join(sp.Fix, "\n"), "47998") ||
			!strings.Contains(strings.Join(sp.Fix, "\n"), "MTU") {
			t.Errorf("stream_partial 的 Fix 应覆盖 UDP 端口组与 MTU：%v", sp.Fix)
		}
		foundRTSP := false
		for _, ev := range sp.Evidence {
			if ev.Key == "rtsp_48010" && ev.Value == string(state) {
				foundRTSP = true
			}
		}
		if !foundRTSP {
			t.Errorf("stream_partial 应记录 rtsp_48010=%s：%+v", state, sp.Evidence)
		}
	}

	// 没有探测 48010 时不应硬报串流半通。
	f := base
	f.Ports = []PortResult{{Port: 47989, State: PortOpen, RTT: time.Millisecond}}
	if got := ids(Analyze(Config{}, f)); got["peer.stream_partial"].ID != "" {
		t.Errorf("未探测 48010 时不应报 stream_partial：%+v", got)
	}
}

type countingPlatform struct {
	*platform.Fake
	neighborCalls int
}

func (p *countingPlatform) Neighbor(ctx context.Context, ip netip.Addr) (platform.Neighbor, error) {
	p.neighborCalls++
	return p.Fake.Neighbor(ctx, ip)
}

func TestRunMeshRouteSkipsNeighborLookup(t *testing.T) {
	target := netip.MustParseAddr("10.20.1.88")
	gw := netip.MustParseAddr("10.20.0.1")
	gwMAC := mustMAC("40:73:4d:1b:0:2")
	fp := &platform.Fake{
		Ifaces: []platform.Interface{
			{Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi,
				Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
			{Name: "zt0", DisplayName: "ZeroTier", Up: true, Kind: platform.KindTunnel,
				Addrs: []netip.Prefix{pfx("10.144.0.2/24")}},
		},
		Default4: platform.Route{Iface: "en0", Gateway: gw},
		RoutesTo: map[netip.Addr]platform.Route{target: {Iface: "zt0"}},
		Neighbors: map[netip.Addr]platform.Neighbor{
			target: {IP: target, MAC: gwMAC, State: platform.NeighReachable},
			gw:     {IP: gw, MAC: gwMAC, State: platform.NeighReachable},
		},
	}
	p := &countingPlatform{Fake: fp}
	c := &Check{
		cfg:     Config{Target: target, Ports: []int{3389}},
		pokeUDP: func(context.Context, netip.Addr, time.Duration) {},
		probePorts: func(_ context.Context, _ netip.Addr, ports []int, _ time.Duration) []PortResult {
			return []PortResult{{Port: ports[0], State: PortOpen, RTT: 2 * time.Millisecond}}
		},
	}
	got := ids(c.Run(context.Background(), &engine.Env{Platform: p, Exec: sysexec.NewFake()}))
	if p.neighborCalls != 0 {
		t.Errorf("组网网卡路由应跳过 ARP 邻居表查询，实际查询 %d 次", p.neighborCalls)
	}
	if got["peer.target_is_mesh"].Severity != finding.Info || got["peer.port_open"].Severity != finding.OK {
		t.Fatalf("组网路由 Run 应输出 target_is_mesh + port_open：%+v", got)
	}
}
