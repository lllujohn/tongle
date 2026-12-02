package netinfo

import (
	"net/netip"
	"testing"

	"github.com/yuehan/tongle/internal/finding"
	"github.com/yuehan/tongle/internal/platform"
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
