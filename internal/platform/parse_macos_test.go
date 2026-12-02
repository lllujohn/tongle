package platform

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func readDarwinFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "darwin", name))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败：%v", name, err)
	}
	return b
}

func TestParseHardwarePortsAndMerge(t *testing.T) {
	b := readDarwinFixture(t, "hardwareports.txt")
	ports := parseHardwarePorts(b)
	if ports["en0"] != "Wi-Fi" || ports["bridge0"] != "Thunderbolt Bridge" || ports["en5"] != "USB 10/100/1000 LAN" {
		t.Fatalf("hardwareports 解析异常：%+v", ports)
	}

	ifs := []Interface{
		{Name: "en0", Up: true, Kind: KindUnknown},
		{Name: "en1", Up: true, Kind: KindUnknown},
		{Name: "en5", Up: true, Kind: KindUnknown},
		{Name: "bridge0", Up: true, Kind: KindVirtual},
		{Name: "utun6", Up: true, Kind: KindTunnel},
	}
	merged := mergeMacHardwarePorts(ifs, ports)
	want := map[string]IfKind{
		"en0":     KindWiFi,
		"en1":     KindVirtual,
		"en5":     KindEthernet,
		"bridge0": KindVirtual,
		"utun6":   KindTunnel,
	}
	for _, it := range merged {
		if it.Kind != want[it.Name] {
			t.Errorf("%s Kind = %s，期望 %s", it.Name, it.Kind, want[it.Name])
		}
	}
	if merged[0].Label() != "Wi-Fi（en0）" {
		t.Errorf("Label = %q，期望 Wi-Fi（en0）", merged[0].Label())
	}
}

func TestParseRouteGet(t *testing.T) {
	r, err := parseRouteGet(readDarwinFixture(t, "route_get_default.txt"), IPv4)
	if err != nil {
		t.Fatalf("解析默认路由失败：%v", err)
	}
	if r.Iface != "en0" || r.Gateway != netip.MustParseAddr("10.20.0.1") || r.Dst != netip.MustParsePrefix("0.0.0.0/0") {
		t.Fatalf("默认路由解析错误：%+v", r)
	}

	r2, err := parseRouteGet(readDarwinFixture(t, "route_get_clash_hijack.txt"), IPv4)
	if err != nil {
		t.Fatalf("解析 Clash 路由失败：%v", err)
	}
	if r2.Iface != "utun6" || r2.Gateway.IsValid() || r2.Dst != netip.MustParsePrefix("64.0.0.0/2") {
		t.Fatalf("Clash 路由解析错误：%+v", r2)
	}

	_, err = parseRouteGet(readDarwinFixture(t, "route_get_not_found.txt"), IPv4)
	if !errors.Is(err, ErrNoRoute) {
		t.Fatalf("无路由应返回 ErrNoRoute，得到：%v", err)
	}
}

func TestParseBSDPrefix(t *testing.T) {
	v4Cases := map[string]string{
		"default":    "0.0.0.0/0",
		"0/1":        "0.0.0.0/1",
		"128/1":      "128.0.0.0/1",
		"1":          "1.0.0.0/8",
		"64/2":       "64.0.0.0/2",
		"10.20/22":   "10.20.0.0/22",
		"100.64/10":  "100.64.0.0/10",
		"198.18/15":  "198.18.0.0/15",
		"192.168.1":  "192.168.1.0/24",
		"172.16":     "172.16.0.0/16",
		"10.20.3.88": "10.20.3.88/32",
	}
	for in, want := range v4Cases {
		p, ok := parseBSDPrefix(in, IPv4)
		if !ok || p.String() != want {
			t.Errorf("parseBSDPrefix(%q, IPv4) = (%v, %v)，期望 %s", in, p, ok, want)
		}
	}

	v6Cases := map[string]string{
		"default":              "::/0",
		"::1":                  "::1/128",
		"2001:da8:1035:1::/64": "2001:da8:1035:1::/64",
		"fe80::%en0/64":        "fe80::/64",
	}
	for in, want := range v6Cases {
		p, ok := parseBSDPrefix(in, IPv6)
		if !ok || p.String() != want {
			t.Errorf("parseBSDPrefix(%q, IPv6) = (%v, %v)，期望 %s", in, p, ok, want)
		}
	}
}

func TestParseNetstatTable(t *testing.T) {
	routes4 := parseNetstatTable(readDarwinFixture(t, "netstat_rn_inet.txt"), IPv4)
	if len(routes4) != 17 {
		t.Fatalf("期望解析出 17 条 IPv4 路由，实际 %d 条", len(routes4))
	}
	var sawClash64, sawTS bool
	for _, r := range routes4 {
		if r.Dst == netip.MustParsePrefix("64.0.0.0/2") && r.Iface == "utun6" {
			sawClash64 = true
		}
		if r.Dst == netip.MustParsePrefix("100.64.0.0/10") && r.Iface == "utun4" && !r.Gateway.IsValid() {
			sawTS = true
		}
	}
	if !sawClash64 || !sawTS {
		t.Fatalf("关键路由缺失：sawClash64=%v sawTS=%v", sawClash64, sawTS)
	}

	routes6 := parseNetstatTable(readDarwinFixture(t, "netstat_rn_inet6.txt"), IPv6)
	if len(routes6) != 6 {
		t.Fatalf("期望解析出 6 条 IPv6 路由，实际 %d 条", len(routes6))
	}
	if routes6[0].Gateway != netip.MustParseAddr("fe80::4273:4dff:fe1b:2") || routes6[0].Iface != "en0" {
		t.Fatalf("IPv6 默认路由解析异常：%+v", routes6[0])
	}
}

func TestParseARPAndNDP(t *testing.T) {
	n, err := parseARP(readDarwinFixture(t, "arp_proxy_gateway.txt"), netip.MustParseAddr("10.20.3.88"))
	if err != nil {
		t.Fatalf("parseARP proxy 失败：%v", err)
	}
	if n.MAC.String() != "40:73:4d:1b:00:02" || n.State != NeighReachable || n.Iface != "en0" {
		t.Fatalf("ARP 代答解析结果异常：%+v", n)
	}

	inc, err := parseARP(readDarwinFixture(t, "arp_incomplete.txt"), netip.MustParseAddr("10.20.3.99"))
	if err != nil {
		t.Fatalf("parseARP incomplete 失败：%v", err)
	}
	if inc.MAC != nil || inc.State != NeighIncomplete || inc.Iface != "en0" {
		t.Fatalf("ARP incomplete 解析结果异常：%+v", inc)
	}

	_, err = parseARP([]byte("192.0.2.1 (192.0.2.1) -- no entry\n"), netip.MustParseAddr("192.0.2.1"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("no entry 应返回 ErrNotFound，得到：%v", err)
	}

	ndp, err := parseNDP(readDarwinFixture(t, "ndp_neighbor.txt"), netip.MustParseAddr("fe80::4273:4dff:fe1b:2"))
	if err != nil {
		t.Fatalf("parseNDP 失败：%v", err)
	}
	if ndp.MAC.String() != "40:73:4d:1b:00:02" || ndp.State != NeighReachable || ndp.Iface != "en0" {
		t.Fatalf("NDP 解析异常：%+v", ndp)
	}
}
