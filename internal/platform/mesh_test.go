package platform

import (
	"net/netip"
	"testing"
)

func TestDetectMesh(t *testing.T) {
	cases := []struct {
		name  string
		iface Interface
		want  MeshKind
	}{
		{
			name:  "Tailscale",
			iface: Interface{Name: "tailscale0", Kind: KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.64.0.2/32")}},
			want:  MeshTailscale,
		},
		{
			name:  "Tailscale 按地址识别",
			iface: Interface{Name: "tun9", Kind: KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("fd7a:115c:a1e0::1/128")}},
			want:  MeshTailscale,
		},
		{
			name:  "ZeroTier",
			iface: Interface{Name: "zt3a2b1c", Kind: KindTunnel},
			want:  MeshZeroTier,
		},
		{
			name:  "ZeroTier 显示名",
			iface: Interface{Name: "tun8", DisplayName: "ZeroTier One", Kind: KindTunnel},
			want:  MeshZeroTier,
		},
		{
			name:  "EasyTier",
			iface: Interface{Name: "easytier0", Kind: KindTunnel},
			want:  MeshEasyTier,
		},
		{
			name:  "EasyTier et_ 前缀",
			iface: Interface{Name: "et_lan", Kind: KindTunnel},
			want:  MeshEasyTier,
		},
		{
			name:  "WireGuard",
			iface: Interface{Name: "wg0", Kind: KindTunnel},
			want:  MeshWireGuard,
		},
		{
			name:  "WireGuard 显示名",
			iface: Interface{Name: "tun7", DisplayName: "WireGuard", Kind: KindTunnel},
			want:  MeshWireGuard,
		},
		{
			name:  "Clash fake-ip 不能误判",
			iface: Interface{Name: "utun1024", Kind: KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/16")}},
			want:  MeshNone,
		},
		{
			name:  "Clash 名字优先排除",
			iface: Interface{Name: "clash0", Kind: KindTunnel},
			want:  MeshNone,
		},
		{
			name:  "sing-box 名字优先排除",
			iface: Interface{Name: "sing-box0", Kind: KindTunnel},
			want:  MeshNone,
		},
		{
			name:  "普通有线网卡",
			iface: Interface{Name: "eth0", Kind: KindEthernet},
			want:  MeshNone,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := DetectMesh(c.iface); got != c.want {
				t.Fatalf("DetectMesh(%q) = %q，期望 %q", c.iface.Name, got, c.want)
			}
			wantMesh := c.want != MeshNone
			if got := IsMeshTunnel(c.iface); got != wantMesh {
				t.Fatalf("IsMeshTunnel(%q) = %v，期望 %v", c.iface.Name, got, wantMesh)
			}
		})
	}
}

func TestMeshDisplayName(t *testing.T) {
	cases := map[MeshKind]string{
		MeshNone:      "",
		MeshTailscale: "Tailscale",
		MeshZeroTier:  "ZeroTier",
		MeshEasyTier:  "EasyTier",
		MeshWireGuard: "WireGuard",
	}
	for k, want := range cases {
		if got := MeshDisplayName(k); got != want {
			t.Errorf("MeshDisplayName(%q) = %q，期望 %q", k, got, want)
		}
	}
}
