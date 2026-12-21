package platform

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func readLinuxFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "linux", name))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败：%v", name, err)
	}
	return b
}

func TestLinuxDefaultRoute(t *testing.T) {
	r, err := parseLinuxDefaultRoute(readLinuxFixture(t, "ip_route.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Dst != netip.MustParsePrefix("0.0.0.0/0") {
		t.Errorf("Dst = %s，期望 0.0.0.0/0", r.Dst)
	}
	if r.Gateway != netip.MustParseAddr("100.64.0.1") {
		t.Errorf("Gateway = %s，期望 100.64.0.1", r.Gateway)
	}
	if r.Iface != "wg0" || r.Metric != 50 {
		t.Errorf("多条默认路由未选 metric 最小的一条：%+v", r)
	}
	if r.Raw == "" {
		t.Error("Raw 不应为空")
	}

	for _, in := range []string{"", "[]", "null", "  \n"} {
		if _, err := parseLinuxDefaultRoute([]byte(in)); !errors.Is(err, ErrNoRoute) {
			t.Errorf("输入 %q 应返回 ErrNoRoute，得到：%v", in, err)
		}
	}

	// 没有 dst=default 的普通路由不算默认路由。
	if _, err := parseLinuxDefaultRoute([]byte(`[{"dst":"10.20.0.0/22","dev":"eth0"}]`)); !errors.Is(err, ErrNoRoute) {
		t.Errorf("没有默认路由时应返回 ErrNoRoute，得到：%v", err)
	}

	// parseLinuxDefaultRoute 没有 fam 参数，IPv6 默认路由从网关推断。
	v6, err := parseLinuxDefaultRoute([]byte(`[{"dst":"default","gateway":"fe80::1","dev":"eth0","metric":100}]`))
	if err != nil {
		t.Fatal(err)
	}
	if v6.Dst != netip.MustParsePrefix("::/0") || v6.Gateway != netip.MustParseAddr("fe80::1") {
		t.Errorf("IPv6 默认路由解析异常：%+v", v6)
	}
}

func TestLinuxRouteTableClashSplit(t *testing.T) {
	routes, err := parseLinuxRouteTable(readLinuxFixture(t, "ip_route_split.json"), IPv4)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 4 {
		t.Fatalf("路由条数 = %d，期望 4：%+v", len(routes), routes)
	}

	got := make(map[netip.Prefix]Route, len(routes))
	for _, r := range routes {
		got[r.Dst] = r
	}
	for _, dst := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		p := netip.MustParsePrefix(dst)
		r, ok := got[p]
		if !ok {
			t.Fatalf("缺少 Clash TUN 拆分路由 %s：%+v", dst, routes)
		}
		if r.Iface != "utun1024" || r.Gateway.IsValid() {
			t.Errorf("%s 应直连 utun1024，得到：%+v", dst, r)
		}
	}

	direct, ok := got[netip.MustParsePrefix("10.20.0.0/22")]
	if !ok || direct.Iface != "eth0" || direct.Gateway.IsValid() {
		t.Errorf("直连路由解析异常：%+v", direct)
	}

	// 传 IPv6 时不应把 IPv4 路由混进来。
	v6, err := parseLinuxRouteTable(readLinuxFixture(t, "ip_route_split.json"), IPv6)
	if err != nil {
		t.Fatal(err)
	}
	if len(v6) != 0 {
		t.Errorf("IPv6 路由表不应包含 IPv4 路由：%+v", v6)
	}
}

func TestLinuxRouteGet(t *testing.T) {
	r, err := parseLinuxRouteGet(readLinuxFixture(t, "ip_route_get.json"))
	if err != nil {
		t.Fatal(err)
	}
	if r.Dst != netip.MustParsePrefix("100.64.0.2/32") {
		t.Errorf("裸 IP 应转成 /32，得到：%s", r.Dst)
	}
	if r.Gateway != netip.MustParseAddr("10.20.0.1") || r.Iface != "eth0" {
		t.Errorf("带网关的 RouteTo 解析异常：%+v", r)
	}
	if r.Raw == "" {
		t.Error("Raw 不应为空")
	}

	direct, err := parseLinuxRouteGet(readLinuxFixture(t, "ip_route_get_direct.json"))
	if err != nil {
		t.Fatal(err)
	}
	if direct.Gateway.IsValid() {
		t.Errorf("直连路由不应有网关：%+v", direct)
	}
	if direct.Iface != "eth0" || direct.Dst != netip.MustParsePrefix("10.20.0.9/32") {
		t.Errorf("直连 RouteTo 解析异常：%+v", direct)
	}

	if _, err := parseLinuxRouteGet([]byte("[]")); !errors.Is(err, ErrNoRoute) {
		t.Errorf("空数组应返回 ErrNoRoute，得到：%v", err)
	}
	if _, err := parseLinuxRouteGet([]byte(`[{"dst":"10.20.0.9"}]`)); !errors.Is(err, ErrNoRoute) {
		t.Errorf("dev 为空应返回 ErrNoRoute，得到：%v", err)
	}

	v6, err := parseLinuxRouteGet([]byte(`[{"dst":"2001:db8::10","gateway":"fe80::1","dev":"eth0"}]`))
	if err != nil {
		t.Fatal(err)
	}
	if v6.Dst != netip.MustParsePrefix("2001:db8::10/128") || v6.Gateway != netip.MustParseAddr("fe80::1") {
		t.Errorf("IPv6 RouteTo 解析异常：%+v", v6)
	}
}

func TestLinuxNeighbor(t *testing.T) {
	n, err := parseLinuxNeighbor(readLinuxFixture(t, "ip_neigh.json"), netip.MustParseAddr("10.20.0.9"))
	if err != nil {
		t.Fatal(err)
	}
	if n.MAC.String() != "02:00:5e:10:00:01" || n.State != NeighReachable || n.Iface != "eth0" {
		t.Errorf("REACHABLE 邻居解析异常：%+v", n)
	}

	inc, err := parseLinuxNeighbor(readLinuxFixture(t, "ip_neigh.json"), netip.MustParseAddr("10.20.0.10"))
	if err != nil {
		t.Fatal(err)
	}
	if inc.MAC != nil || inc.State != NeighIncomplete {
		t.Errorf("INCOMPLETE 邻居解析异常：%+v", inc)
	}

	stale, err := parseLinuxNeighbor(readLinuxFixture(t, "ip_neigh.json"), netip.MustParseAddr("10.20.0.11"))
	if err != nil {
		t.Fatal(err)
	}
	if stale.State != NeighStale {
		t.Errorf("STALE 邻居映射异常：%+v", stale)
	}

	perm, err := parseLinuxNeighbor(readLinuxFixture(t, "ip_neigh.json"), netip.MustParseAddr("10.20.0.12"))
	if err != nil {
		t.Fatal(err)
	}
	if perm.State != NeighPermanent {
		t.Errorf("PERMANENT 邻居映射异常：%+v", perm)
	}

	if _, err := parseLinuxNeighbor([]byte("[]"), netip.MustParseAddr("10.20.0.9")); !errors.Is(err, ErrNotFound) {
		t.Errorf("空数组应返回 ErrNotFound，得到：%v", err)
	}
	if _, err := parseLinuxNeighbor(readLinuxFixture(t, "ip_neigh.json"), netip.MustParseAddr("10.20.0.99")); !errors.Is(err, ErrNotFound) {
		t.Errorf("不存在的 IP 应返回 ErrNotFound，得到：%v", err)
	}
}

func TestEnrichLinuxInterfaces(t *testing.T) {
	links, err := parseLinuxLinks(readLinuxFixture(t, "ip_link.json"))
	if err != nil {
		t.Fatal(err)
	}
	ifs := []Interface{
		{Name: "lo", Index: 1, Kind: KindLoopback},
		{Name: "eth0", Index: 2, Kind: KindUnknown},
		{Name: "wlp2s0", Index: 3, Kind: KindUnknown},
		{Name: "enp0s3", Index: 4, Kind: KindUnknown},
		{Name: "wg0", Index: 5, Kind: KindUnknown},
		{Name: "tun0", Index: 6, Kind: KindUnknown},
		{Name: "veth1234", Index: 7, Kind: KindUnknown},
		{Name: "virbr0", Index: 8, Kind: KindUnknown},
		{Name: "docker0", Index: 9, Kind: KindUnknown},
		{Name: "sit0", Index: 10, Kind: KindUnknown},
	}
	merged := enrichLinuxInterfaces(ifs, links)
	want := map[string]IfKind{
		"lo":       KindLoopback,
		"eth0":     KindEthernet,
		"wlp2s0":   KindWiFi,
		"enp0s3":   KindEthernet,
		"wg0":      KindTunnel,
		"tun0":     KindTunnel,
		"veth1234": KindVirtual,
		"virbr0":   KindVirtual,
		"docker0":  KindVirtual,
		"sit0":     KindTunnel,
	}
	for _, it := range merged {
		if it.Kind != want[it.Name] {
			t.Errorf("%s Kind = %s，期望 %s", it.Name, it.Kind, want[it.Name])
		}
	}

	// 不认识的网卡保留原判断，不能被清空。
	other := enrichLinuxInterfaces([]Interface{{Name: "mystery0", Kind: KindUnknown}}, links)
	if other[0].Kind != KindUnknown {
		t.Errorf("未知网卡应保留 KindUnknown，得到 %s", other[0].Kind)
	}
}
