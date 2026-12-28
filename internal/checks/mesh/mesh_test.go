package mesh

import (
	"context"
	"net/netip"
	"testing"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/meshapi"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func byID(fs []finding.Finding) map[string]finding.Finding {
	m := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func evMap(f finding.Finding) map[string]string {
	m := make(map[string]string, len(f.Evidence))
	for _, e := range f.Evidence {
		m[e.Key] = e.Value
	}
	return m
}

func TestNotDetectedAndNICActive(t *testing.T) {
	// 无网卡无 CLI -> Skip
	got := byID(New().Run(context.Background(), &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/22")}},
			},
		},
		Exec: sysexec.NewFake(),
	}))
	if f, ok := got["mesh.not_detected"]; !ok || f.Severity != finding.Skip {
		t.Fatalf("预期 mesh.not_detected(Skip)，实际: %+v", got)
	}

	// 仅 WireGuard 网卡 -> mesh.nic_active(Info)
	gotWG := byID(New().Run(context.Background(), &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "wg0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.8.0.2/24")}},
			},
		},
		Exec: sysexec.NewFake(),
	}))
	if f, ok := gotWG["mesh.nic_active"]; !ok || f.Severity != finding.Info {
		t.Fatalf("仅有 WireGuard 网卡时应报 mesh.nic_active(Info)，实际: %+v", gotWG)
	}
	if _, hasSkip := gotWG["mesh.not_detected"]; hasSkip {
		t.Errorf("存在 WireGuard 网卡时不应报 mesh.not_detected")
	}

	// EasyTier 网卡存在但无 CLI -> mesh.nic_active(Info)
	gotET := byID(New().Run(context.Background(), &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "et_dorm", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.144.144.5/24")}},
			},
		},
		Exec: sysexec.NewFake(),
	}))
	if f, ok := gotET["mesh.nic_active"]; !ok || f.Severity != finding.Info || evMap(f)["mesh"] != "EasyTier" {
		t.Fatalf("EasyTier 无 CLI 时应报 mesh.nic_active(Info)，实际: %+v", gotET)
	}
}

func TestAnalyzeEasyTierDirectAndRelay(t *testing.T) {
	st := &meshapi.EasyTierStatus{
		Node: &meshapi.EasyTierNode{
			PeerID:   "1",
			Hostname: "laptop-self",
			IPv4:     "10.144.144.1/24",
			Version:  "2.2.0",
		},
		Peers: []meshapi.EasyTierPeer{
			{Hostname: "laptop-self", Cost: "Local", IPv4: "10.144.144.1"},
			{Hostname: "dorm-pc", Cost: "p2p", LatMS: 12.4, HasLat: true, TunnelProto: "udp"},
			{Hostname: "home-nas", Cost: "relay(2)", NextHopHostname: "public-relay-cn"},
		},
	}
	got := byID(Analyze(Facts{EasyTierCLI: "/usr/bin/easytier-cli", EasyTier: st}))

	if self, ok := got["mesh.easytier_self"]; !ok || self.Severity != finding.Info || evMap(self)["self_name"] != "laptop-self" {
		t.Fatalf("easytier_self 异常: %+v", got["mesh.easytier_self"])
	}
	direct, ok := got["mesh.easytier_direct"]
	if !ok || direct.Severity != finding.OK {
		t.Fatalf("easytier_direct 异常: %+v", got)
	}
	evD := evMap(direct)
	if evD["peer"] != "dorm-pc" || evD["rtt_ms"] != "12" || evD["proto"] != "udp" {
		t.Errorf("easytier_direct evidence 不符合预期: %+v", evD)
	}
	relay, ok := got["mesh.easytier_relay"]
	if !ok || relay.Severity != finding.Warn || len(relay.Fix) == 0 {
		t.Fatalf("easytier_relay 异常: %+v", got)
	}
	evR := evMap(relay)
	if evR["peer"] != "home-nas" || evR["cost"] != "relay(2)" || evR["next_hop"] != "public-relay-cn" {
		t.Errorf("easytier_relay evidence 不符合预期: %+v", evR)
	}
}

func TestAnalyzeZeroTierAndRun(t *testing.T) {
	fakeExec := sysexec.NewFake()
	fakeExec.Paths["zerotier-cli"] = "/usr/bin/zerotier-cli"
	fakeExec.Set(`{"address":"0123456789","online":true,"version":"1.14.0"}`, "/usr/bin/zerotier-cli", "-j", "info")
	fakeExec.Set(`[{"nwid":"8056c2e21c000001","status":"REQUESTING_CONFIGURATION","portDeviceName":"zt1234"}]`, "/usr/bin/zerotier-cli", "-j", "listnetworks")
	fakeExec.Set(`[
		{"address":"62f865ae71","latency":120,"role":"PLANET","paths":[{"active":true,"address":"203.0.113.1/9993","expired":false,"preferred":true}]},
		{"address":"a1b2c3d4e5","latency":15,"role":"LEAF","paths":[{"active":true,"address":"198.51.100.20/9993","expired":false,"preferred":true}]},
		{"address":"f0e1d2c3b4","latency":-1,"role":"LEAF","paths":[]}
	]`, "/usr/bin/zerotier-cli", "-j", "peers")

	got := byID(New().Run(context.Background(), &engine.Env{
		Platform: &platform.Fake{},
		Exec:     fakeExec,
	}))

	if self, ok := got["mesh.zerotier_self"]; !ok || self.Severity != finding.Info || evMap(self)["self_name"] != "0123456789" {
		t.Fatalf("zerotier_self 异常: %+v", got)
	}
	unauth, ok := got["mesh.zerotier_network_unauth"]
	if !ok || unauth.Severity != finding.Warn || len(unauth.Fix) == 0 {
		t.Fatalf("zerotier_network_unauth 异常: %+v", got)
	}
	if evMap(unauth)["nwid"] != "8056c2e21c000001" || evMap(unauth)["status"] != "REQUESTING_CONFIGURATION" {
		t.Errorf("zerotier_network_unauth evidence 异常: %+v", unauth.Evidence)
	}
	direct, ok := got["mesh.zerotier_direct"]
	if !ok || direct.Severity != finding.OK {
		t.Fatalf("zerotier_direct 异常: %+v", got)
	}
	if evMap(direct)["peer"] != "a1b2c3d4e5" || evMap(direct)["rtt_ms"] != "15" || evMap(direct)["path"] != "198.51.100.20/9993" {
		t.Errorf("zerotier_direct evidence 异常: %+v", direct.Evidence)
	}
	relay, ok := got["mesh.zerotier_relay"]
	if !ok || relay.Severity != finding.Warn || len(relay.Fix) == 0 {
		t.Fatalf("zerotier_relay 异常: %+v", got)
	}
	if evMap(relay)["peer"] != "f0e1d2c3b4" || evMap(relay)["role"] != "LEAF" {
		t.Errorf("zerotier_relay evidence 异常: %+v", relay.Evidence)
	}
}
