package netinfo

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func ids(fs []finding.Finding) map[string]finding.Severity {
	m := map[string]finding.Severity{}
	for _, f := range fs {
		m[f.ID] = f.Severity
	}
	return m
}

func TestAnalyzeCampusWiFiWithTailscale(t *testing.T) {
	f := Facts{
		Ifaces: []platform.Interface{
			{Name: "lo0", Up: true, Kind: platform.KindLoopback, Addrs: []netip.Prefix{pfx("127.0.0.1/8")}},
			{Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi,
				Addrs: []netip.Prefix{pfx("fe80::1/64"), pfx("10.20.3.4/22"), pfx("2001:da8:1:2::3/64")}},
			{Name: "utun6", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
			{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{pfx("100.101.1.2/32")}},
		},
		Default4: platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")},
	}
	got := ids(Analyze(f))
	for id, sev := range map[string]finding.Severity{
		"netinfo.online":      finding.OK,
		"netinfo.ifaces":      finding.Info,
		"netinfo.ipv6_public": finding.OK,
	} {
		if got[id] != sev {
			t.Errorf("%s = %v，期望 %v（全部结果：%v）", id, got[id], sev, got)
		}
	}
	if _, bad := got["netinfo.cgnat_conflict"]; bad {
		t.Error("Tailscale 隧道网卡上的 100.x 不应触发 cgnat_conflict")
	}
}

func TestAnalyzeCGNATCampusNoGateway(t *testing.T) {
	f := Facts{
		Ifaces: []platform.Interface{
			{Name: "WLAN", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("100.70.8.9/16")}},
		},
		Default4Err: platform.ErrNotImplemented,
	}
	got := ids(Analyze(f))
	if got["netinfo.cgnat_conflict"] != finding.Warn {
		t.Errorf("校园网 100.64/10 地址应触发 cgnat_conflict：%v", got)
	}
	if got["netinfo.gateway"] != finding.Skip {
		t.Errorf("未实现的网关检测应为 Skip：%v", got)
	}
	if got["netinfo.ipv6_none"] != finding.Info {
		t.Errorf("无 IPv6 应为 Info：%v", got)
	}
}

func TestAnalyzeOffline(t *testing.T) {
	f := Facts{Default4Err: platform.ErrNoRoute}
	got := ids(Analyze(f))
	if got["netinfo.no_default_route"] != finding.Fail || got["netinfo.offline"] != finding.Fail {
		t.Errorf("断网应报 Fail：%v", got)
	}
}

func TestAnalyzeIPv6ProbeAndMultiUplink(t *testing.T) {
	ifaces := []platform.Interface{
		{Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi,
			Addrs: []netip.Prefix{pfx("10.20.3.4/22"), pfx("2001:da8:1:2::3/64")}},
		{Name: "en5", DisplayName: "USB 10/100/1000 LAN", Up: true, Kind: platform.KindEthernet,
			Addrs: []netip.Prefix{pfx("10.21.3.4/22")}},
	}
	defRoute := platform.Route{Iface: "en0", Gateway: netip.MustParseAddr("10.20.0.1")}

	// 1. 有公网 IPv6 地址但外网不通
	fsUnreach := Analyze(Facts{
		Ifaces:      ifaces,
		Default4:    defRoute,
		V6Probed:    true,
		V6Reachable: false,
		V6ProbeErr:  "i/o timeout",
	})
	gotUnreach := ids(fsUnreach)
	if gotUnreach["netinfo.ipv6_unreachable"] != finding.Warn {
		t.Errorf("假 IPv6 应报 ipv6_unreachable(Warn)：%v", gotUnreach)
	}
	if _, bad := gotUnreach["netinfo.ipv6_public"]; bad {
		t.Error("IPv6 不通时不应同时报 ipv6_public")
	}
	if gotUnreach["netinfo.multi_uplink"] != finding.Info {
		t.Errorf("双物理网卡应报 multi_uplink：%v", gotUnreach)
	}
	var multiDetail string
	for _, f := range fsUnreach {
		if f.ID == "netinfo.multi_uplink" {
			multiDetail = f.Detail
		}
		if f.ID == "netinfo.ipv6_unreachable" && len(f.Fix) == 0 {
			t.Error("Warn 必须提供 Fix")
		}
	}
	if !strings.Contains(multiDetail, "有线网") {
		t.Errorf("走 Wi-Fi 但同时插有线时应提示有线网更稳：%s", multiDetail)
	}

	// 2. 有公网 IPv6 且外网连通（通过注入 Run 验证无真网请求）
	chk := &Check{probeV6: func(context.Context) error { return nil }}
	env := &engine.Env{
		Platform: &platform.Fake{Ifaces: ifaces, Default4: defRoute},
		Exec:     sysexec.NewFake(),
	}
	gotReach := ids(chk.Run(context.Background(), env))
	if gotReach["netinfo.ipv6_public"] != finding.OK {
		t.Errorf("IPv6 探测通时应报 ipv6_public：%v", gotReach)
	}

	// 3. 无 IPv6 地址时不调用 probeV6
	called := false
	chkNoV6 := &Check{probeV6: func(context.Context) error {
		called = true
		return errors.New("should not be called")
	}}
	envNoV6 := &engine.Env{
		Platform: &platform.Fake{
			Ifaces:   []platform.Interface{{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{pfx("10.20.3.4/22")}}},
			Default4: defRoute,
		},
		Exec: sysexec.NewFake(),
	}
	chkNoV6.Run(context.Background(), envNoV6)
	if called {
		t.Error("没有公网 IPv6 地址时不应调用 probeV6")
	}
}
