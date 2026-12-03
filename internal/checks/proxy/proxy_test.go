package proxy

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }

func ids(fs []finding.Finding) map[string]finding.Finding {
	m := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func TestAnalyzeMacClashHijack(t *testing.T) {
	// 复现 Mac 实测：utun6(Clash 198.18.0.1/16) + utun4(Tailscale 100.101.1.2/32)，64/2 -> utun6
	ifaces := []platform.Interface{
		{Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun6", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
		{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
	}
	table4 := []platform.Route{
		{Dst: pfx("64.0.0.0/2"), Gateway: addr("198.18.0.1"), Iface: "utun6"},
		{Dst: pfx("128.0.0.0/1"), Gateway: addr("198.18.0.1"), Iface: "utun6"},
	}
	f := Facts{
		Ifaces:       ifaces,
		Table4:       table4,
		ProxyTUNs:    detectProxyTUNs(ifaces, table4),
		HasTailscale: true,
		TailscaleIfs: []platform.Interface{ifaces[2]},
		TSTargetChecks: []RouteCheck{
			{Target: addr("100.101.1.3"), Route: platform.Route{Dst: pfx("64.0.0.0/2"), Iface: "utun6"}},
		},
	}
	got := ids(Analyze(f))
	if got["proxy.tun_detected"].Severity != finding.Info {
		t.Fatalf("应识别出代理 TUN：%v", got)
	}
	hijack, ok := got["proxy.ts_route_hijacked"]
	if !ok || hijack.Severity != finding.Fail {
		t.Fatalf("应命中 proxy.ts_route_hijacked(Fail)：%v", got)
	}
	fixText := strings.Join(hijack.Fix, "\n")
	if !strings.Contains(fixText, "100.64.0.0/10") || !strings.Contains(fixText, "fd7a:115c:a1e0::/48") {
		t.Errorf("修复建议缺少关键网段：\n%s", fixText)
	}
}

func TestAnalyzeEndpointViaTUNAndMagicDNSFakeIP(t *testing.T) {
	// 复现：已排除 100.64/10，默认路由在 en0 上但拆分路由把公网 IP 送进 utun1024 → Info（降级提示）
	ifaces := []platform.Interface{
		{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/30")}},
		{Name: "utun6", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.72.42.62/32")}},
	}
	f := Facts{
		Ifaces:       ifaces,
		Default4:     platform.Route{Dst: pfx("0.0.0.0/0"), Iface: "en0", Gateway: addr("10.20.0.1")},
		ProxyTUNs:    detectProxyTUNs(ifaces, nil),
		HasTailscale: true,
		TailscaleIfs: []platform.Interface{ifaces[2]},
		TSTargetChecks: []RouteCheck{
			{Target: addr("100.101.1.3"), Route: platform.Route{Dst: pfx("100.64.0.0/10"), Iface: "utun6"}},
		},
		EndpointChecks: []RouteCheck{
			{Target: addr("114.214.0.10"), Route: platform.Route{Dst: pfx("96.0.0.0/6"), Iface: "utun1024"}},
		},
		MagicDNSName:  "desktop.tail0000.ts.net",
		MagicDNSAddrs: []netip.Addr{addr("198.18.0.55")},
	}
	got := ids(Analyze(f))
	if got["proxy.ts_route_ok"].Severity != finding.OK {
		t.Errorf("100.x 走 utun6 应报 ts_route_ok：%v", got)
	}
	if got["proxy.endpoint_via_tun"].Severity != finding.Info {
		t.Errorf("仅拆分路由命中且默认路由在 en0 时应降级为 Info：%v", got)
	}
	if got["proxy.magicdns_fakeip"].Severity != finding.Warn {
		t.Errorf("MagicDNS 返回 198.18.0.55 应报 magicdns_fakeip：%v", got)
	}
	if !strings.Contains(strings.Join(got["proxy.magicdns_fakeip"].Fix, "\n"), "+.ts.net") {
		t.Error("magicdns_fakeip 修复建议应包含 +.ts.net")
	}

	// 默认路由本身指向代理 TUN（且未全部直连）→ 应报 Warn
	fDefaultTUN := f
	fDefaultTUN.Default4 = platform.Route{Dst: pfx("0.0.0.0/0"), Iface: "utun1024"}
	gotWarn := ids(Analyze(fDefaultTUN))
	if gotWarn["proxy.endpoint_via_tun"].Severity != finding.Warn {
		t.Errorf("默认路由走 utun1024 时应报 Warn：%v", gotWarn)
	}

	// 默认路由本身指向代理 TUN，但所有在线设备都已直连 → 降级为 Info
	fDefaultTUNAllDirect := fDefaultTUN
	fDefaultTUNAllDirect.AllOnlineDirect = true
	gotDefaultInfo := ids(Analyze(fDefaultTUNAllDirect))
	if gotDefaultInfo["proxy.endpoint_via_tun"].Severity != finding.Info {
		t.Errorf("默认路由走 utun1024 但所有在线设备已直连时应降级为 Info：%v", gotDefaultInfo)
	}

	// 默认路由在 en0 且所有在线设备都已直连 → 不误报 endpoint_via_tun
	fAllDirect := f
	fAllDirect.AllOnlineDirect = true
	gotDirect := ids(Analyze(fAllDirect))
	if _, exists := gotDirect["proxy.endpoint_via_tun"]; exists {
		t.Errorf("全部在线设备已直连且默认路由正常时不应报 endpoint_via_tun：%v", gotDirect)
	}
}

func TestAnalyzeCleanTailscaleAndNotImplemented(t *testing.T) {
	ifaces := []platform.Interface{
		{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
	}
	gotClean := ids(Analyze(Facts{
		Ifaces:       ifaces,
		HasTailscale: true,
		TailscaleIfs: []platform.Interface{ifaces[1]},
		TSTargetChecks: []RouteCheck{
			{Target: netx.MagicDNS, Route: platform.Route{Dst: pfx("100.100.100.100/32"), Iface: "utun4"}},
		},
	}))
	if gotClean["proxy.no_tun"].Severity != finding.OK || gotClean["proxy.ts_route_ok"].Severity != finding.OK {
		t.Fatalf("纯 Tailscale 环境应报 no_tun + ts_route_ok：%v", gotClean)
	}

	// 平台未实现 RouteTo 时必须输出 Skip，不可假 OK
	c := &Check{lookupIP4: func(context.Context, string) ([]netip.Addr, error) { return nil, nil }}
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces:     ifaces,
			RouteToErr: platform.ErrNotImplemented,
		},
		Exec: sysexec.NewFake(),
	}
	gotSkip := ids(c.Run(context.Background(), env))
	if gotSkip["proxy.route_unsupported"].Severity != finding.Skip {
		t.Fatalf("RouteTo 未实现时应报 Skip：%v", gotSkip)
	}
}
