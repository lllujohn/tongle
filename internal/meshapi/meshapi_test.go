package meshapi

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/lllujohn/tongle/internal/sysexec"
)

func readTestdata(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("读取 %s 失败: %v", name, err)
	}
	return b
}

func TestParseEasyTierNodeAndPeers(t *testing.T) {
	node, err := ParseEasyTierNode(readTestdata(t, "easytier_node.json"))
	if err != nil {
		t.Fatalf("ParseEasyTierNode 失败: %v", err)
	}
	if node.Hostname != "laptop-self" || node.IPv4 != "10.144.144.1/24" || node.NATType != "PortRestricted" || node.PeerID != "111111111" {
		t.Fatalf("node 字段异常: %+v", node)
	}

	peers, err := ParseEasyTierPeers(readTestdata(t, "easytier_peers.json"))
	if err != nil {
		t.Fatalf("ParseEasyTierPeers 失败: %v", err)
	}
	if len(peers) != 3 {
		t.Fatalf("预期 3 条 peer，实际 %d", len(peers))
	}
	byName := map[string]EasyTierPeer{}
	for _, p := range peers {
		byName[p.Name()] = p
	}
	if !byName["laptop-self"].IsLocal() || byName["laptop-self"].IsDirect() {
		t.Errorf("laptop-self 应判定为 Local 且非 Direct: %+v", byName["laptop-self"])
	}
	if !byName["dorm-pc"].IsDirect() || !byName["dorm-pc"].HasLat || byName["dorm-pc"].LatMS != 12.4 || byName["dorm-pc"].TunnelProto != "udp" {
		t.Errorf("dorm-pc 应判定为 Direct 且延迟 12.4ms: %+v", byName["dorm-pc"])
	}
	if byName["home-nas"].IsDirect() || byName["home-nas"].NextHopHostname != "public-relay-cn" || byName["home-nas"].Cost != "relay(2)" {
		t.Errorf("home-nas 应判定为中继: %+v", byName["home-nas"])
	}

	wrapped, err := ParseEasyTierPeers(readTestdata(t, "easytier_peers_wrapped.json"))
	if err != nil || len(wrapped) != 1 || !wrapped[0].IsDirect() || wrapped[0].TunnelProto != "wg" || wrapped[0].IPv4 != "10.144.144.9" {
		t.Fatalf("包装格式/camelCase 解析失败: err=%v peers=%+v", err, wrapped)
	}
}

func TestParseZeroTierAndRunners(t *testing.T) {
	nets, err := ParseZeroTierNetworks(readTestdata(t, "zerotier_networks.json"))
	if err != nil {
		t.Fatalf("ParseZeroTierNetworks 失败: %v", err)
	}
	if len(nets) != 2 || nets[0].NWID != "8056c2e21c000001" || nets[1].Status != "ACCESS_DENIED" {
		t.Fatalf("networks 解析异常: %+v", nets)
	}

	peers, err := ParseZeroTierPeers(readTestdata(t, "zerotier_peers.json"))
	if err != nil {
		t.Fatalf("ParseZeroTierPeers 失败: %v", err)
	}
	if len(peers) != 3 {
		t.Fatalf("预期 3 条 peer，实际 %d", len(peers))
	}
	byAddr := map[string]ZeroTierPeer{}
	for _, p := range peers {
		byAddr[p.Address] = p
	}
	if path, ok := byAddr["a1b2c3d4e5"].ActivePath(); !ok || path.Address != "198.51.100.20/9993" {
		t.Errorf("a1b2c3d4e5 应有有效直连路径: %+v", byAddr["a1b2c3d4e5"])
	}
	if _, ok := byAddr["f0e1d2c3b4"].ActivePath(); ok {
		t.Errorf("过期路径不应被判定为 ActivePath")
	}

	fake := sysexec.NewFake()
	fake.Paths["easytier-cli"] = "/usr/local/bin/easytier-cli"
	fake.Paths["zerotier-cli"] = "/usr/local/bin/zerotier-cli"
	fake.Set(string(readTestdata(t, "easytier_node.json")), "/usr/local/bin/easytier-cli", "-o", "json", "node")
	fake.Set(string(readTestdata(t, "easytier_peers.json")), "/usr/local/bin/easytier-cli", "-o", "json", "peer")
	fake.Set(string(readTestdata(t, "zerotier_info.json")), "/usr/local/bin/zerotier-cli", "-j", "info")
	fake.Set(string(readTestdata(t, "zerotier_networks.json")), "/usr/local/bin/zerotier-cli", "-j", "listnetworks")
	fake.Set(string(readTestdata(t, "zerotier_peers.json")), "/usr/local/bin/zerotier-cli", "-j", "peers")

	etCLI, err := FindCLI(context.Background(), fake, "easytier-cli")
	if err != nil {
		t.Fatalf("FindCLI easytier-cli 失败: %v", err)
	}
	etSt, err := GetEasyTierStatus(context.Background(), fake, etCLI)
	if err != nil || etSt.SelfName() != "laptop-self" || len(etSt.Peers) != 3 {
		t.Fatalf("GetEasyTierStatus 失败: err=%v st=%+v", err, etSt)
	}

	ztCLI, err := FindCLI(context.Background(), fake, "zerotier-cli")
	if err != nil {
		t.Fatalf("FindCLI zerotier-cli 失败: %v", err)
	}
	ztSt, err := GetZeroTierStatus(context.Background(), fake, ztCLI)
	if err != nil || ztSt.SelfName() != "0123456789" || len(ztSt.Networks) != 2 || len(ztSt.Peers) != 3 {
		t.Fatalf("GetZeroTierStatus 失败: err=%v st=%+v", err, ztSt)
	}
}
