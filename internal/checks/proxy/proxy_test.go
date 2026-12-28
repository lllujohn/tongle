package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/proxycfg"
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

func TestClassifyMeshIface(t *testing.T) {
	cases := []struct {
		name     string
		it       platform.Interface
		wantKind string
		wantOK   bool
	}{
		{
			name:     "tailscale",
			it:       platform.Interface{Name: "utun4", Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
			wantKind: "Tailscale",
			wantOK:   true,
		},
		{
			name:     "zerotier 短名",
			it:       platform.Interface{Name: "zt3f9a", Kind: platform.KindTunnel},
			wantKind: "ZeroTier",
			wantOK:   true,
		},
		{
			name:     "zerotier 展示名",
			it:       platform.Interface{Name: "en7", DisplayName: "ZeroTier One", Kind: platform.KindTunnel},
			wantKind: "ZeroTier",
			wantOK:   true,
		},
		{
			name:     "easytier 前缀",
			it:       platform.Interface{Name: "easytier0", Kind: platform.KindTunnel},
			wantKind: "EasyTier",
			wantOK:   true,
		},
		{
			name:     "easytier et_ 前缀",
			it:       platform.Interface{Name: "et_lan", Kind: platform.KindTunnel},
			wantKind: "EasyTier",
			wantOK:   true,
		},
		{
			name:     "wireguard 前缀",
			it:       platform.Interface{Name: "wg0", Kind: platform.KindTunnel},
			wantKind: "WireGuard",
			wantOK:   true,
		},
		{
			name:     "wireguard 展示名",
			it:       platform.Interface{Name: "utun9", DisplayName: "WireGuard", Kind: platform.KindTunnel},
			wantKind: "WireGuard",
			wantOK:   true,
		},
		{
			name:   "fake-ip 必是代理 TUN",
			it:     platform.Interface{Name: "zt3f9a", Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
			wantOK: false,
		},
		{
			name:   "代理关键词优先于组网关键词",
			it:     platform.Interface{Name: "wg-clash", Kind: platform.KindTunnel},
			wantOK: false,
		},
		{
			name:   "普通隧道不算组网",
			it:     platform.Interface{Name: "utun6", Kind: platform.KindTunnel},
			wantOK: false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotKind, gotOK := classifyMeshIface(tc.it)
			if gotOK != tc.wantOK || gotKind != tc.wantKind {
				t.Fatalf("classifyMeshIface(%s) = (%q, %v)，期望 (%q, %v)", tc.it.Name, gotKind, gotOK, tc.wantKind, tc.wantOK)
			}
		})
	}
}

func TestRunEasyTierHijackedByClashTUN(t *testing.T) {
	// 仅运行 EasyTier + Clash TUN，10.144.144.2 被 utun1024 抢走。
	ifaces := []platform.Interface{
		{Name: "easytier0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("10.144.144.1/24")}},
		{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
	}
	fake := &platform.Fake{
		Ifaces: ifaces,
		Table4: []platform.Route{
			{Dst: pfx("0.0.0.0/1"), Gateway: addr("198.18.0.1"), Iface: "utun1024"},
			{Dst: pfx("128.0.0.0/1"), Gateway: addr("198.18.0.1"), Iface: "utun1024"},
		},
		RoutesTo: map[netip.Addr]platform.Route{
			addr("10.144.144.2"): {Dst: pfx("64.0.0.0/2"), Gateway: addr("198.18.0.1"), Iface: "utun1024"},
		},
	}
	env := &engine.Env{Platform: fake, Exec: sysexec.NewFake()}
	c := &Check{
		lookupIP4: func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("offline")
		},
	}
	got := ids(c.Run(context.Background(), env))

	hijack, ok := got["proxy.mesh_route_hijacked"]
	if !ok || hijack.Severity != finding.Fail {
		t.Fatalf("EasyTier 子网被 Clash TUN 抢走时应报 proxy.mesh_route_hijacked(Fail)：%v", got)
	}
	if !strings.Contains(hijack.Title, "EasyTier") || !strings.Contains(hijack.Title, "10.144.144.0/24") {
		t.Errorf("结论标题应包含组网名和子网：%s", hijack.Title)
	}
	if !strings.Contains(hijack.Detail, "10.144.144.2") {
		t.Errorf("说明里应指出实际探针地址：%s", hijack.Detail)
	}
	fixText := strings.Join(hijack.Fix, "\n")
	for _, want := range []string{"10.144.144.0/24", "route-exclude-address", "route_exclude_address"} {
		if !strings.Contains(fixText, want) {
			t.Errorf("动态修复片段缺少 %q：\n%s", want, fixText)
		}
	}
	if _, exists := got["proxy.mesh_route_ok"]; exists {
		t.Errorf("被劫持时不应同时报 mesh_route_ok：%v", got)
	}

	tun, ok := got["proxy.tun_detected"]
	if !ok || strings.Contains(tun.Title, "easytier0") {
		t.Fatalf("只应把 utun1024 识别为代理 TUN，不能误报 easytier0：%v", tun)
	}
	for _, pt := range detectProxyTUNs(ifaces, fake.Table4) {
		if pt.Iface.Name == "easytier0" {
			t.Fatalf("detectProxyTUNs 不应把 EasyTier 当成代理 TUN：%v", pt)
		}
	}
}

func TestRunZeroTierNotMisdetectedAndRouteOK(t *testing.T) {
	// ZeroTier + Clash TUN，但 Clash 已排除 192.168.192.0/24，探针应走 zt3f9a。
	ifaces := []platform.Interface{
		{Name: "zt3f9a", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("192.168.192.10/24")}},
		{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
	}
	fake := &platform.Fake{
		Ifaces: ifaces,
		RoutesTo: map[netip.Addr]platform.Route{
			addr("192.168.192.11"): {Dst: pfx("192.168.192.0/24"), Iface: "zt3f9a"},
		},
	}
	env := &engine.Env{Platform: fake, Exec: sysexec.NewFake()}
	got := ids(New(Config{}).Run(context.Background(), env))

	if _, exists := got["proxy.mesh_route_hijacked"]; exists {
		t.Fatalf("已经排除 ZeroTier 网段时不应报劫持：%v", got)
	}
	okFinding, exists := got["proxy.mesh_route_ok"]
	if !exists || okFinding.Severity != finding.OK {
		t.Fatalf("ZeroTier 子网正常走 zt3f9a 时应报 proxy.mesh_route_ok(OK)：%v", got)
	}
	if !strings.Contains(okFinding.Title, "ZeroTier") || !strings.Contains(okFinding.Title, "192.168.192.0/24") {
		t.Errorf("结论标题应包含组网名和子网：%s", okFinding.Title)
	}

	for _, pt := range detectProxyTUNs(ifaces, nil) {
		if pt.Iface.Name == "zt3f9a" {
			t.Fatalf("detectProxyTUNs 不应把 ZeroTier 当成代理 TUN：%v", pt)
		}
	}
	if tun, exists := got["proxy.tun_detected"]; exists && strings.Contains(tun.Title, "zt3f9a") {
		t.Fatalf("proxy.tun_detected 不应包含 zt3f9a：%v", tun)
	}
}

func TestRunTailscaleAndEasyTierNoProxy(t *testing.T) {
	// Tailscale 与 EasyTier 同时在线，且没有代理 TUN。
	ifaces := []platform.Interface{
		{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
		{Name: "easytier0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("10.144.144.1/24")}},
	}
	fake := &platform.Fake{
		Ifaces: ifaces,
		RoutesTo: map[netip.Addr]platform.Route{
			netx.MagicDNS:        {Dst: pfx("100.100.100.100/32"), Iface: "utun4"},
			addr("10.144.144.2"): {Dst: pfx("10.144.144.0/24"), Iface: "easytier0"},
		},
	}
	env := &engine.Env{Platform: fake, Exec: sysexec.NewFake()}
	got := ids(New(Config{}).Run(context.Background(), env))

	for id, want := range map[string]finding.Severity{
		"proxy.no_tun":        finding.OK,
		"proxy.ts_route_ok":   finding.OK,
		"proxy.mesh_route_ok": finding.OK,
	} {
		fnd, exists := got[id]
		if !exists || fnd.Severity != want {
			t.Fatalf("应输出 %s(%s)：%v", id, want, got)
		}
	}
	if _, exists := got["proxy.mesh_route_hijacked"]; exists {
		t.Fatalf("没有代理 TUN 时不应报组网劫持：%v", got)
	}
}

func TestFakeIPActiveProbeAndNoDoubleEmit(t *testing.T) {
	ifaces := []platform.Interface{
		{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
	}
	var queried []string
	c := &Check{
		lookupIP4: func(_ context.Context, host string) ([]netip.Addr, error) {
			queried = append(queried, host)
			if host == fakeIPProbeHost {
				return []netip.Addr{addr("198.18.0.88")}, nil
			}
			return nil, nil
		},
	}
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: ifaces,
			RoutesTo: map[netip.Addr]platform.Route{
				netx.MagicDNS: {Dst: pfx("100.64.0.0/10"), Iface: "utun1024"},
			},
		},
		Exec: sysexec.NewFake(),
	}
	got := ids(c.Run(context.Background(), env))
	if len(queried) != 1 || queried[0] != fakeIPProbeHost {
		t.Fatalf("无 MagicDNS 且存在代理 TUN 时应主动探测 %s，实际查询：%v", fakeIPProbeHost, queried)
	}
	hijack, ok := got["proxy.dns_fakeip_hijack"]
	if !ok || hijack.Severity != finding.Warn {
		t.Fatalf("主动探针返回 fake-ip 时应报 proxy.dns_fakeip_hijack(Warn)：%v", got)
	}
	fixText := strings.Join(hijack.Fix, "\n")
	for _, want := range []string{"+.ts.net", "+.home.arpa", "+.lan", "+.local", "stun.*", "PROCESS-NAME"} {
		if !strings.Contains(fixText, want) {
			t.Errorf("fake-ip 修复建议缺少 %q：\n%s", want, fixText)
		}
	}

	// Windows 规则片段应使用 .exe 进程名
	gotWin := ids(Analyze(Facts{
		OS:               "windows",
		Ifaces:           ifaces,
		ProxyTUNs:        detectProxyTUNs(ifaces, nil),
		FakeIPProbeAddrs: []netip.Addr{addr("198.18.0.99")},
	}))
	winFix := strings.Join(gotWin["proxy.dns_fakeip_hijack"].Fix, "\n")
	for _, want := range []string{"tailscaled.exe", "easytier-core.exe", "zerotier-one_x64.exe", "sunshine.exe", "Moonlight.exe"} {
		if !strings.Contains(winFix, want) {
			t.Errorf("Windows 修复建议缺少 %q：\n%s", want, winFix)
		}
	}

	// macOS 规则片段应包含 IPNExtension 与 clash-script 无损追加提示
	gotMac := ids(Analyze(Facts{
		OS:               "darwin",
		Ifaces:           ifaces,
		ProxyTUNs:        detectProxyTUNs(ifaces, nil),
		FakeIPProbeAddrs: []netip.Addr{addr("198.18.0.99")},
	}))
	macFix := strings.Join(gotMac["proxy.dns_fakeip_hijack"].Fix, "\n")
	for _, want := range []string{"IPNExtension", "Tailscale", "Moonlight", "clash-script"} {
		if !strings.Contains(macFix, want) {
			t.Errorf("macOS 修复建议缺少 %q：\n%s", want, macFix)
		}
	}

	// 若 proxy.magicdns_fakeip 已触发，则不应重复触发 proxy.dns_fakeip_hijack
	gotBoth := ids(Analyze(Facts{
		OS:               "windows",
		Ifaces:           ifaces,
		ProxyTUNs:        detectProxyTUNs(ifaces, nil),
		HasTailscale:     true,
		MagicDNSName:     "pc.tail1234.ts.net",
		MagicDNSAddrs:    []netip.Addr{addr("198.18.0.55")},
		FakeIPProbeAddrs: []netip.Addr{addr("198.18.0.99")},
	}))
	if _, ok := gotBoth["proxy.magicdns_fakeip"]; !ok {
		t.Fatalf("应触发 proxy.magicdns_fakeip：%v", gotBoth)
	}
	if _, dup := gotBoth["proxy.dns_fakeip_hijack"]; dup {
		t.Fatalf("已触发 proxy.magicdns_fakeip 时不应重复触发 proxy.dns_fakeip_hijack：%v", gotBoth)
	}

	// 无代理 TUN 时不应主动探测 fakeIPProbeHost
	queried = nil
	cNoTUN := &Check{
		lookupIP4: func(_ context.Context, host string) ([]netip.Addr, error) {
			queried = append(queried, host)
			return []netip.Addr{addr("198.18.0.88")}, nil
		},
	}
	envNoTUN := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
			},
		},
		Exec: sysexec.NewFake(),
	}
	_ = cNoTUN.Run(context.Background(), envNoTUN)
	if len(queried) != 0 {
		t.Fatalf("无代理 TUN 时不应发起 fake-ip 主动探针，实际查询：%v", queried)
	}
}

func TestConfigAuditFindingsAndPrivacy(t *testing.T) {
	ifaces := []platform.Interface{
		{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
		{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
		{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
	}
	secrets := []string{
		"secret.node.example",
		"SUPER_SECRET_PASS",
		"SECRET_UUID_9999",
		"https://sub.secret.example/token_abc123",
		"token_abc123",
		"ADMIN_SECRET_42",
	}
	assertClean := func(t *testing.T, fs []finding.Finding, extraForbidden ...string) {
		t.Helper()
		raw, err := json.Marshal(fs)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		for _, sec := range append(append([]string(nil), secrets...), extraForbidden...) {
			if sec != "" && strings.Contains(text, sec) {
				t.Fatalf("Analyze 输出泄露了敏感信息 %q：\n%s", sec, text)
			}
		}
	}

	// 1. 通过真实 fixture 跑 DiscoverAndAudit + Check.Run，验证缺项告警与零泄漏。
	dir := filepath.Join(t.TempDir(), "io.github.clash-verge-rev.clash-verge-rev")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	fixtureBytes, err := os.ReadFile(filepath.Join("..", "..", "proxycfg", "testdata", "mihomo_partial.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "clash-verge.yaml")
	if err := os.WriteFile(cfgPath, fixtureBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	auditCalls := 0
	c := &Check{
		lookupIP4: func(context.Context, string) ([]netip.Addr, error) { return nil, nil },
		auditConfig: func() (*proxycfg.AuditSummary, error) {
			auditCalls++
			return proxycfg.DiscoverAndAudit("darwin", "", []string{dir})
		},
	}
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: ifaces,
			RoutesTo: map[netip.Addr]platform.Route{
				netx.MagicDNS: {Dst: pfx("100.64.0.0/10"), Iface: "utun4"},
			},
		},
		Exec: sysexec.NewFake(),
	}
	fs := c.Run(context.Background(), env)
	if auditCalls != 1 {
		t.Fatalf("存在代理 TUN 时应调用一次 auditConfig，实际 %d 次", auditCalls)
	}
	assertClean(t, fs, dir, cfgPath, "clash-verge.yaml")
	got := ids(fs)
	miss, ok := got["proxy.config_missing_excludes"]
	if !ok || miss.Severity != finding.Warn {
		t.Fatalf("应命中 proxy.config_missing_excludes(Warn)：%v", got)
	}
	if !strings.Contains(miss.Title, "Clash Verge Rev") || !strings.Contains(miss.Title, "3 项") {
		t.Errorf("标题不符合预期：%s", miss.Title)
	}
	evidenceMap := func(f finding.Finding) map[string]string {
		m := make(map[string]string, len(f.Evidence))
		for _, ev := range f.Evidence {
			m[ev.Key] = ev.Value
		}
		return m
	}
	missEv := evidenceMap(miss)
	for _, want := range []string{"+.ts.net", "+.tailscale.com", "stun.*.*"} {
		if !strings.Contains(miss.Detail, want) {
			t.Errorf("detail 缺少 %q：%s", want, miss.Detail)
		}
		if !strings.Contains(missEv["missing_excludes"], want) {
			t.Errorf("evidence.missing_excludes 缺少 %q：%v", want, miss.Evidence)
		}
	}
	if missEv["client"] != "Clash Verge Rev" || missEv["tun_stack"] != "mixed" {
		t.Errorf("evidence 不符合预期：%v", miss.Evidence)
	}
	if len(miss.Fix) < 2 || !strings.Contains(miss.Fix[0], "function main(") || !strings.Contains(miss.Fix[1], "route-exclude-address:") {
		t.Errorf("Fix 应同时包含 Script.js 与 Merge YAML 两种方案：%v", miss.Fix)
	}

	// 2. 完整配置（含超网 100.0.0.0/8 覆盖 100.64.0.0/10、EasyTier 子网、fake-ip-filter）不应报缺项。
	completeFS := Analyze(Facts{
		OS:           "darwin",
		Ifaces:       ifaces,
		ProxyTUNs:    detectProxyTUNs(ifaces, nil),
		HasTailscale: true,
		TailscaleIfs: []platform.Interface{ifaces[2]},
		ExtraMeshChecks: []ExtraMeshCheck{
			{MeshName: "EasyTier", Prefix: pfx("10.144.144.0/24")},
		},
		ConfigAudit: &proxycfg.AuditSummary{
			ClientName:      "Clash Verge Rev",
			Format:          "mihomo-yaml",
			TUNStack:        "gvisor",
			RouteExcludes:   []string{"100.0.0.0/8", "10.144.144.0/24"},
			DNSEnhancedMode: "fake-ip",
			FakeIPFilters:   []string{"+.ts.net", "+.tailscale.com", "+.stun.*"},
		},
	})
	if _, exists := ids(completeFS)["proxy.config_missing_excludes"]; exists {
		t.Fatalf("完整排除配置不应报 proxy.config_missing_excludes：%v", completeFS)
	}

	// 2b. stun.*.* / +.stun.*.* 形式也应视为已覆盖 STUN 排除。
	stunWildcardFS := Analyze(Facts{
		OS:           "darwin",
		Ifaces:       ifaces,
		ProxyTUNs:    detectProxyTUNs(ifaces, nil),
		HasTailscale: true,
		TailscaleIfs: []platform.Interface{ifaces[2]},
		ConfigAudit: &proxycfg.AuditSummary{
			ClientName:      "Clash Verge Rev",
			Format:          "mihomo-yaml",
			TUNStack:        "gvisor",
			RouteExcludes:   []string{"100.64.0.0/10"},
			DNSEnhancedMode: "fake-ip",
			FakeIPFilters:   []string{"+.ts.net", "+.tailscale.com", "stun.*.*"},
		},
	})
	if _, exists := ids(stunWildcardFS)["proxy.config_missing_excludes"]; exists {
		t.Fatalf("stun.*.* 应视为已覆盖 STUN fake-ip-filter：%v", stunWildcardFS)
	}

	// 2c. 自定义 fake-ip-range（如 28.0.0.0/8）命中 MagicDNS / 主动探针时应报劫持。
	customRangeFS := Analyze(Facts{
		OS:               "darwin",
		Ifaces:           ifaces,
		ProxyTUNs:        detectProxyTUNs(ifaces, nil),
		HasTailscale:     true,
		TailscaleIfs:     []platform.Interface{ifaces[2]},
		MagicDNSName:     "mac.tail0000.ts.net",
		MagicDNSAddrs:    []netip.Addr{addr("28.0.0.4")},
		FakeIPProbeAddrs: []netip.Addr{addr("28.0.0.5")},
		ConfigAudit: &proxycfg.AuditSummary{
			ClientName:      "Clash Verge Rev",
			Format:          "mihomo-yaml",
			TUNStack:        "gvisor",
			RouteExcludes:   []string{"100.64.0.0/10"},
			DNSEnhancedMode: "fake-ip",
			FakeIPRange:     "28.0.0.0/8",
			FakeIPFilters:   []string{"+.ts.net", "+.tailscale.com", "stun.*.*"},
		},
	})
	if gotCR := ids(customRangeFS); gotCR["proxy.magicdns_fakeip"].Severity != finding.Warn || !strings.Contains(gotCR["proxy.magicdns_fakeip"].Detail, "28.0.0.0/8") {
		t.Fatalf("自定义 fake-ip-range 28.0.0.0/8 应触发 magicdns_fakeip：%v", gotCR)
	}

	// 3. 部分缺失（缺 EasyTier 子网、+.tailscale.com 和 stun.*.*）+ sing-box JSON 覆写片段验证。
	partialSB := Analyze(Facts{
		OS:           "linux",
		Ifaces:       ifaces,
		ProxyTUNs:    detectProxyTUNs(ifaces, nil),
		HasTailscale: true,
		TailscaleIfs: []platform.Interface{ifaces[2]},
		ExtraMeshChecks: []ExtraMeshCheck{
			{MeshName: "EasyTier", Prefix: pfx("10.144.144.0/24")},
		},
		ConfigAudit: &proxycfg.AuditSummary{
			ClientName:      "sing-box",
			Format:          "sing-box-json",
			TUNStack:        "system",
			RouteExcludes:   []string{"100.64.0.0/10"},
			DNSEnhancedMode: "fake-ip",
			FakeIPFilters:   []string{"*.ts.net"},
		},
	})
	assertClean(t, partialSB)
	sbMiss, ok := ids(partialSB)["proxy.config_missing_excludes"]
	if !ok || sbMiss.Severity != finding.Warn {
		t.Fatalf("sing-box 部分缺失应报 Warn：%v", partialSB)
	}
	if !strings.Contains(sbMiss.Detail, "10.144.144.0/24") || !strings.Contains(sbMiss.Detail, "stun.*.*") || !strings.Contains(sbMiss.Detail, "+.tailscale.com") {
		t.Errorf("detail 应列出 10.144.144.0/24、+.tailscale.com 和 stun.*.*：%s", sbMiss.Detail)
	}
	sbMissEv := evidenceMap(sbMiss)
	if strings.Contains(sbMissEv["missing_excludes"], "100.64.0.0/10") || strings.Contains(sbMissEv["missing_excludes"], "+.ts.net") {
		t.Errorf("已覆盖的项不应出现在 missing_excludes：%v", sbMiss.Evidence)
	}
	fixJoin := strings.Join(sbMiss.Fix, "\n")
	if !strings.Contains(fixJoin, `"route_exclude_address"`) || !strings.Contains(fixJoin, "10.144.144.0/24") {
		t.Errorf("sing-box Fix 应附带 JSON 覆写片段：%s", fixJoin)
	}

	// 4. 无代理 TUN 时不应调用 auditConfig。
	auditCalls = 0
	noTUNEnv := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}},
			},
		},
		Exec: sysexec.NewFake(),
	}
	_ = c.Run(context.Background(), noTUNEnv)
	if auditCalls != 0 {
		t.Fatalf("无代理 TUN 时不应调用 auditConfig，实际 %d 次", auditCalls)
	}
}
