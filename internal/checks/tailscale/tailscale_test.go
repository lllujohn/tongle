package tailscale

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
	"github.com/lllujohn/tongle/internal/tsapi"
)

func loadSampleStatus(t *testing.T) *tsapi.Status {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "tsapi", "testdata", "status_running.json"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := tsapi.ParseStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func byID(fs []finding.Finding) map[string][]finding.Finding {
	m := make(map[string][]finding.Finding)
	for _, f := range fs {
		m[f.ID] = append(m[f.ID], f)
	}
	return m
}

func TestAnalyzeStatusRunningAndSameLANRelay(t *testing.T) {
	st := loadSampleStatus(t)
	ifaces := []platform.Interface{
		{Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi,
			Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/16")}},
	}
	fs := Analyze(Facts{Status: st, Ifaces: ifaces})
	m := byID(fs)

	if len(m["tailscale.self"]) != 1 || m["tailscale.self"][0].Severity != finding.Info {
		t.Fatalf("应输出 tailscale.self：%v", m)
	}
	if !hasEvidence(m["tailscale.self"][0], "self_name", "yuehan-mbp") {
		t.Errorf("tailscale.self 应附带 self_name 证据：%+v", m["tailscale.self"][0].Evidence)
	}

	// desktop-463i93p 候选 10.20.5.6:41641 与本机 10.20.3.4/16 同网段却走 hkg → peer_relay_lan
	lanRelays := m["tailscale.peer_relay_lan"]
	if len(lanRelays) != 1 || lanRelays[0].Severity != finding.Warn {
		t.Fatalf("应精确命中 1 条 tailscale.peer_relay_lan：%v", m)
	}
	fixStr := strings.Join(lanRelays[0].Fix, "\n")
	if !strings.Contains(fixStr, "tongle peer 10.20.5.6") {
		t.Errorf("peer_relay_lan 应推荐运行 tongle peer 10.20.5.6：\n%s", fixStr)
	}

	// ipad 走 IPv6 直连
	directs := m["tailscale.peer_direct"]
	if len(directs) != 1 || directs[0].Severity != finding.OK || !strings.Contains(directs[0].Title, "IPv6 直连") {
		t.Fatalf("ipad 应报 IPv6 直连：%v", directs)
	}

	// iphone-15-pro-max 空闲归并
	if len(m["tailscale.peer_idle"]) != 1 || !strings.Contains(m["tailscale.peer_idle"][0].Detail, "iphone-15-pro-max") {
		t.Fatalf("空闲设备归并异常：%v", m["tailscale.peer_idle"])
	}

	// azure-pacific 离线归并
	if len(m["tailscale.peer_offline"]) != 1 || !strings.Contains(m["tailscale.peer_offline"][0].Title, "azure-pacific") {
		t.Fatalf("离线设备归并异常：%v", m["tailscale.peer_offline"])
	}
	if !hasEvidence(m["tailscale.peer_offline"][0], "offline_peer", "azure-pacific") {
		t.Errorf("peer_offline 应附带 offline_peer 证据：%+v", m["tailscale.peer_offline"][0].Evidence)
	}
}

func hasEvidence(f finding.Finding, k, v string) bool {
	for _, ev := range f.Evidence {
		if ev.Key == k && ev.Value == v {
			return true
		}
	}
	return false
}

func TestAnalyzeStoppedAndNeedsLogin(t *testing.T) {
	for _, state := range []string{"Stopped", "NeedsLogin"} {
		fs := Analyze(Facts{Status: &tsapi.Status{BackendState: state}})
		if len(fs) != 1 || fs[0].ID != "tailscale.not_running" || fs[0].Severity != finding.Warn || len(fs[0].Fix) == 0 {
			t.Errorf("%s 应输出 tailscale.not_running(Warn)：%+v", state, fs)
		}
	}
}

func TestRunWithPingOverride(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "tsapi", "testdata", "status_running.json"))
	if err != nil {
		t.Fatal(err)
	}
	fk := sysexec.NewFake()
	fk.Set(string(b), "tailscale", "status", "--json")
	fk.Set("pong from desktop-463i93p (100.101.1.3) via DERP(hkg) in 68ms\npong from desktop-463i93p (100.101.1.3) via 10.20.5.6:41641 in 2ms\n",
		"tailscale", "ping", "--c", "3", "--timeout", "2s", "100.101.1.3")
	fk.Set("pong from ipad (100.101.1.4) via [2001:da8:1:2::9]:41641 in 4ms\n",
		"tailscale", "ping", "--c", "3", "--timeout", "2s", "100.101.1.4")
	fk.Set("timed out\n",
		"tailscale", "ping", "--c", "3", "--timeout", "2s", "100.101.1.5")

	env := &engine.Env{
		Platform: &platform.Fake{
			TailscalePath: "tailscale",
			Ifaces: []platform.Interface{
				{Name: "en0", Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/16")}},
			},
		},
		Exec: fk,
	}
	fs := New(Config{Ping: true, PingTimeout: 5 * time.Second}).Run(context.Background(), env)
	m := byID(fs)
	if len(m["tailscale.peer_direct"]) != 2 {
		t.Fatalf("Ping 覆盖后应有 2 台直连设备（含打洞成功）：%+v", m["tailscale.peer_direct"])
	}
	if len(m["tailscale.peer_idle"]) != 1 || !strings.Contains(m["tailscale.peer_idle"][0].Detail, "ping 超时") {
		t.Fatalf("iPhone ping 超时应标注超时：%v", m["tailscale.peer_idle"])
	}
}

func TestAnalyzeSelfStatusWording(t *testing.T) {
	cases := []struct {
		name      string
		online    bool
		health    []string
		version   string
		wantSub   string
		forbidSub string
	}{
		{
			name:      "offline with health warning (logged out)",
			online:    false,
			health:    []string{"You are logged out."},
			version:   "1.104.7-t123",
			wantSub:   "当前离线或未登录",
			forbidSub: "当前运行正常",
		},
		{
			name:      "offline without health warning",
			online:    false,
			version:   "1.104.7-t123",
			wantSub:   "当前处于离线状态",
			forbidSub: "当前运行正常",
		},
		{
			name:      "online with health warning",
			online:    true,
			health:    []string{"some warning"},
			version:   "1.104.7-t123",
			wantSub:   "当前存在异常提示",
			forbidSub: "当前运行正常",
		},
		{
			name:    "online healthy",
			online:  true,
			version: "1.104.7-t123",
			wantSub: "当前运行正常",
		},
		{
			name:      "empty version offline",
			online:    false,
			wantSub:   "当前处于离线状态",
			forbidSub: "当前运行正常",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := &tsapi.Status{
				Version:      tc.version,
				BackendState: "Running",
				Health:       tc.health,
				Self: &tsapi.PeerStatus{
					HostName: "win-laptop",
					Online:   tc.online,
				},
			}
			m := byID(Analyze(Facts{Status: st}))
			self := m["tailscale.self"]
			if len(self) != 1 {
				t.Fatalf("期望 1 条 tailscale.self，得到 %d", len(self))
			}
			if !strings.Contains(self[0].Detail, tc.wantSub) {
				t.Errorf("Detail = %q，期望包含 %q", self[0].Detail, tc.wantSub)
			}
			if tc.forbidSub != "" && strings.Contains(self[0].Detail, tc.forbidSub) {
				t.Errorf("Detail = %q，不应包含 %q", self[0].Detail, tc.forbidSub)
			}
		})
	}
}
