package peer

import (
	"context"
	"net"
	"net/netip"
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
