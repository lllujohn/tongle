package platform

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

func readWinFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "windows", name))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败：%v", name, err)
	}
	return b
}

func TestDecodePSJSONShapes(t *testing.T) {
	empty, err := decodePSJSON[psRoute]([]byte("  \r\n "))
	if err != nil || len(empty) != 0 {
		t.Fatalf("空串应返回 nil：%v %v", empty, err)
	}

	single, err := decodePSJSON[psRoute](append([]byte{0xEF, 0xBB, 0xBF}, readWinFixture(t, "route_default_single.json")...))
	if err != nil || len(single) != 1 || single[0].InterfaceAlias != "WLAN" {
		t.Fatalf("单对象 JSON 解码异常：%+v err=%v", single, err)
	}

	multi, err := decodePSJSON[psRoute](readWinFixture(t, "route_default_multi.json"))
	if err != nil || len(multi) != 2 {
		t.Fatalf("数组 JSON 解码异常：%+v err=%v", multi, err)
	}
}

func TestWinAdapters(t *testing.T) {
	adapters, err := parseWinAdapters(readWinFixture(t, "adapters.json"))
	if err != nil {
		t.Fatal(err)
	}
	ifs := []Interface{
		{Name: "WLAN", Index: 12, Up: true, Kind: KindWiFi},
		{Name: "Tailscale", Index: 18, Up: true, Kind: KindTunnel},
		{Name: "Mihomo", Index: 22, Up: true, Kind: KindTunnel},
		{Name: "以太网", Index: 8, Up: true, Kind: KindEthernet},
		{Name: "vEthernet (Default Switch)", Index: 25, Up: true, Kind: KindVirtual},
	}
	merged := mergeWinAdapters(ifs, adapters)
	want := map[string]IfKind{
		"WLAN":                       KindWiFi,
		"Tailscale":                  KindTunnel,
		"Mihomo":                     KindTunnel,
		"以太网":                        KindEthernet,
		"vEthernet (Default Switch)": KindVirtual,
	}
	for _, it := range merged {
		if it.Kind != want[it.Name] {
			t.Errorf("%s Kind = %s，期望 %s", it.Name, it.Kind, want[it.Name])
		}
	}
}

func TestWinDefaultAndRouteTo(t *testing.T) {
	r, err := selectWinDefaultRoute(readWinFixture(t, "route_default_multi.json"), IPv4)
	if err != nil {
		t.Fatal(err)
	}
	if r.Iface != "以太网" || r.Metric != 25 || r.Gateway != netip.MustParseAddr("10.21.0.1") {
		t.Fatalf("多默认路由未选最小跃点数：%+v", r)
	}

	_, err = selectWinDefaultRoute([]byte(""), IPv4)
	if !errors.Is(err, ErrNoRoute) {
		t.Fatalf("空结果应返回 ErrNoRoute，得到：%v", err)
	}

	rt, err := selectWinRouteTo(readWinFixture(t, "find_route_clash.json"), netip.MustParseAddr("100.101.1.3"))
	if err != nil {
		t.Fatal(err)
	}
	if rt.Iface != "Mihomo" || rt.Dst != netip.MustParsePrefix("64.0.0.0/2") || rt.Gateway.IsValid() {
		t.Fatalf("Find-NetRoute 解析异常：%+v", rt)
	}

	tbl, err := parseWinRoutes(readWinFixture(t, "route_table4.json"))
	if err != nil || len(tbl) != 3 {
		t.Fatalf("路由表解析异常：len=%d err=%v", len(tbl), err)
	}
}

func TestWinNeighbors(t *testing.T) {
	n, err := parseWinNeighbors(readWinFixture(t, "neighbor_proxy.json"), netip.MustParseAddr("10.20.3.88"))
	if err != nil {
		t.Fatal(err)
	}
	if n.MAC.String() != "40:73:4d:1b:00:02" || n.State != NeighReachable || n.Iface != "WLAN" {
		t.Fatalf("代理 ARP 邻居解析异常：%+v", n)
	}

	inc, err := parseWinNeighbors(readWinFixture(t, "neighbor_unreachable.json"), netip.MustParseAddr("10.20.3.99"))
	if err != nil {
		t.Fatal(err)
	}
	if inc.MAC != nil || inc.State != NeighIncomplete {
		t.Fatalf("全零 MAC 未判为 NeighIncomplete：%+v", inc)
	}

	_, err = parseWinNeighbors([]byte(""), netip.MustParseAddr("10.20.3.100"))
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("空邻居应返回 ErrNotFound，得到：%v", err)
	}
}
