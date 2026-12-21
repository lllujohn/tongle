package stream

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func ids(fs []finding.Finding) map[string]finding.Finding {
	m := make(map[string]finding.Finding, len(fs))
	for _, f := range fs {
		m[f.ID] = f
	}
	return m
}

func openSet(ports ...int) map[int]bool {
	m := make(map[int]bool, len(ports))
	for _, p := range ports {
		m[p] = true
	}
	return m
}

func wifiIface() platform.Interface {
	return platform.Interface{
		Name: "en0", DisplayName: "Wi-Fi", Up: true, Kind: platform.KindWiFi,
		Addrs: []netip.Prefix{pfx("192.168.1.10/24")},
	}
}

func TestCheckMetadata(t *testing.T) {
	var _ engine.Check = New()
	c := New()
	if c.ID() != "stream" {
		t.Errorf("ID() = %q", c.ID())
	}
	if c.Title() != "远控与串流宿主" {
		t.Errorf("Title() = %q", c.Title())
	}
	if !slices.Equal(HostPorts, []int{3389, 47984, 47989, 47990, 48010, 21118, 5900, 22}) {
		t.Errorf("HostPorts = %v", HostPorts)
	}
}

func TestAnalyzeSunshineReadyWithMeshProtection(t *testing.T) {
	f := Facts{
		OS: "windows",
		Ifaces: []platform.Interface{
			wifiIface(),
			{Name: "tailscale0", DisplayName: "Tailscale", Up: true, Kind: platform.KindTunnel,
				Addrs: []netip.Prefix{pfx("100.101.2.3/32")}},
		},
		OpenPorts: openSet(47984, 47989, 48010),
	}
	got := ids(Analyze(f))

	ready, ok := got["stream.sunshine_ready"]
	if !ok || ready.Severity != finding.OK {
		t.Fatalf("完整 Sunshine 应报 stream.sunshine_ready(OK)：%+v", got)
	}
	for _, want := range []string{"47984", "47989", "48010", "UDP 47998"} {
		if !strings.Contains(ready.Detail, want) {
			t.Errorf("sunshine_ready Detail 缺少 %q：%s", want, ready.Detail)
		}
	}

	protected, ok := got["stream.mesh_protected"]
	if !ok || protected.Severity != finding.OK {
		t.Fatalf("已有组网地址应报 stream.mesh_protected(OK)：%+v", got)
	}
	if !strings.Contains(protected.Detail, "100.101.2.3") ||
		!strings.Contains(protected.Detail, "Tailscale") {
		t.Errorf("mesh_protected Detail 应列出虚拟组网地址：%s", protected.Detail)
	}
	if _, bad := got["stream.sunshine_partial"]; bad {
		t.Errorf("完整 Sunshine 不应报半就绪：%+v", got)
	}
	if _, bad := got["stream.exposure_notice"]; bad {
		t.Errorf("已有组网保护不应报暴露面提醒：%+v", got)
	}
}

func TestAnalyzeSunshinePartialMissing48010(t *testing.T) {
	f := Facts{
		OS:        "windows",
		Ifaces:    []platform.Interface{wifiIface()},
		OpenPorts: openSet(47989),
	}
	got := ids(Analyze(f))
	partial, ok := got["stream.sunshine_partial"]
	if !ok || partial.Severity != finding.Warn {
		t.Fatalf("缺 48010 应报 stream.sunshine_partial(Warn)：%+v", got)
	}
	if len(partial.Fix) == 0 {
		t.Error("Warn 结论必须带 Fix")
	}
	if !strings.Contains(strings.Join(partial.Fix, "\n"), "Sunshine") {
		t.Errorf("sunshine_partial 的 Fix 应提示检查 Sunshine 服务：%v", partial.Fix)
	}
	if _, bad := got["stream.sunshine_ready"]; bad {
		t.Errorf("48010 未就绪不应报 ready：%+v", got)
	}
}

func TestAnalyzeRDPWithoutMeshTriggersExposureNotice(t *testing.T) {
	f := Facts{
		OS:        "windows",
		Ifaces:    []platform.Interface{wifiIface()},
		OpenPorts: openSet(3389),
	}
	got := ids(Analyze(f))
	if got["stream.rdp_ready"].Severity != finding.OK {
		t.Fatalf("3389 开放应报 stream.rdp_ready(OK)：%+v", got)
	}
	notice, ok := got["stream.exposure_notice"]
	if !ok || notice.Severity != finding.Warn {
		t.Fatalf("RDP 开放但无组网应报 stream.exposure_notice(Warn)：%+v", got)
	}
	if len(notice.Fix) == 0 {
		t.Error("exposure_notice 必须带 Fix")
	}
	fix := strings.Join(notice.Fix, "\n")
	if !strings.Contains(fix, "Tailscale") || !strings.Contains(fix, "防火墙") {
		t.Errorf("exposure_notice 的 Fix 应建议组网并限制防火墙网卡：%v", notice.Fix)
	}
	if _, bad := got["stream.mesh_protected"]; bad {
		t.Errorf("没有组网网卡不应报 mesh_protected：%+v", got)
	}
}

func TestAnalyzeClientMode(t *testing.T) {
	f := Facts{
		OS:        "windows",
		Ifaces:    []platform.Interface{wifiIface()},
		OpenPorts: map[int]bool{},
	}
	fs := Analyze(f)
	got := ids(fs)
	if len(fs) != 1 {
		t.Fatalf("纯客户端模式只应输出一条结论：%+v", got)
	}
	if got["stream.client_mode"].Severity != finding.Info {
		t.Fatalf("应报 stream.client_mode(Info)：%+v", got)
	}
	if !strings.Contains(got["stream.client_mode"].Title, "作为控制端无需开启") {
		t.Errorf("client_mode 标题不符合预期：%s", got["stream.client_mode"].Title)
	}
}

func TestAnalyzeFakeIPTUNIsNotMeshProtection(t *testing.T) {
	f := Facts{
		OS: "windows",
		Ifaces: []platform.Interface{
			wifiIface(),
			{Name: "utun6", Up: true, Kind: platform.KindTunnel,
				Addrs: []netip.Prefix{pfx("198.18.0.1/16")}},
		},
		OpenPorts: openSet(3389),
	}
	got := ids(Analyze(f))
	if _, bad := got["stream.mesh_protected"]; bad {
		t.Error("带 Fake-IP 的代理 TUN 不应被当成组网保护")
	}
	if got["stream.exposure_notice"].Severity != finding.Warn {
		t.Errorf("只有代理 TUN 时应仍然提示暴露风险：%+v", got)
	}
}

func TestAnalyzeMeshVariants(t *testing.T) {
	cases := []struct {
		name       string
		display    string
		addr       string
		wantInText string
	}{
		{"zt0", "ZeroTier", "10.144.0.2/24", "ZeroTier: 10.144.0.2"},
		{"easytier0", "EasyTier", "10.144.1.2/24", "EasyTier: 10.144.1.2"},
		{"wg0", "WireGuard", "10.10.0.2/24", "WireGuard: 10.10.0.2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := Facts{
				Ifaces: []platform.Interface{
					wifiIface(),
					{Name: tc.name, DisplayName: tc.display, Up: true, Kind: platform.KindTunnel,
						Addrs: []netip.Prefix{pfx(tc.addr)}},
				},
				OpenPorts: openSet(48010),
			}
			got := ids(Analyze(f))
			protected, ok := got["stream.mesh_protected"]
			if !ok || protected.Severity != finding.OK {
				t.Fatalf("%s 应被识别为组网保护：%+v", tc.name, got)
			}
			if !strings.Contains(protected.Detail, tc.wantInText) {
				t.Errorf("mesh_protected Detail 缺少 %q：%s", tc.wantInText, protected.Detail)
			}
		})
	}
}

func TestAnalyzeIfaceError(t *testing.T) {
	got := ids(Analyze(Facts{
		IfacesErr: errors.New("读取网卡失败"),
		OpenPorts: openSet(3389),
	}))
	if len(got) != 1 {
		t.Fatalf("网卡读取失败应只返回 iface_error：%+v", got)
	}
	fnd := got["stream.iface_error"]
	if fnd.Severity != finding.Warn || len(fnd.Fix) == 0 {
		t.Errorf("iface_error 应为带 Fix 的 Warn：%+v", fnd)
	}
}

func TestRunUsesInjectedLocalProbe(t *testing.T) {
	called := false
	c := &Check{
		probeLocal: func(_ context.Context, ports []int) map[int]bool {
			called = true
			if !slices.Equal(ports, HostPorts) {
				t.Errorf("探针端口清单 = %v", ports)
			}
			return openSet(47989, 48010)
		},
	}
	env := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "tailscale0", DisplayName: "Tailscale", Up: true, Kind: platform.KindTunnel,
					Addrs: []netip.Prefix{pfx("100.101.2.3/32")}},
			},
		},
		Exec: sysexec.NewFake(),
	}
	got := ids(c.Run(context.Background(), env))
	if !called {
		t.Fatal("Run 应使用注入的 probeLocal")
	}
	if got["stream.sunshine_ready"].Severity != finding.OK ||
		got["stream.mesh_protected"].Severity != finding.OK {
		t.Fatalf("Run 应产出串流就绪 + 组网保护：%+v", got)
	}
}
