package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

func startFakeSTUNServer(t *testing.T, replyAddr netip.AddrPort) (Target, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, rerr := pc.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			if n < stunHeaderSize || binary.BigEndian.Uint16(buf[0:2]) != stunBindingRequest {
				continue
			}
			// 构造 RFC 5389 Binding Success Response，带 XOR-MAPPED-ADDRESS 属性
			resp := make([]byte, 32)
			binary.BigEndian.PutUint16(resp[0:2], stunBindingResponse)
			binary.BigEndian.PutUint16(resp[2:4], 12) // 4 bytes header + 8 bytes value
			binary.BigEndian.PutUint32(resp[4:8], stunMagicCookie)
			copy(resp[8:20], buf[8:20])

			binary.BigEndian.PutUint16(resp[20:22], attrXORMappedAddr)
			binary.BigEndian.PutUint16(resp[22:24], 8)
			resp[24] = 0
			resp[25] = 0x01 // IPv4
			binary.BigEndian.PutUint16(resp[26:28], replyAddr.Port()^uint16(stunMagicCookie>>16))
			var cookie [4]byte
			binary.BigEndian.PutUint32(cookie[:], stunMagicCookie)
			ip4 := replyAddr.Addr().As4()
			for i := 0; i < 4; i++ {
				resp[28+i] = ip4[i] ^ cookie[i]
			}
			_, _ = pc.WriteToUDP(resp, from)
		}
	}()

	uaddr := pc.LocalAddr().(*net.UDPAddr)
	tgt := Target{
		Host: "fake.stun.local",
		Port: uaddr.Port,
		IP:   netip.AddrFrom4([4]byte{127, 0, 0, 1}),
	}
	return tgt, func() {
		_ = pc.Close()
		<-done
	}
}

func TestLoopbackSTUNSingleSocketAndCodec(t *testing.T) {
	want1 := netip.MustParseAddrPort("114.214.1.2:41641")
	want2 := netip.MustParseAddrPort("114.214.1.2:41641")
	t1, stop1 := startFakeSTUNServer(t, want1)
	defer stop1()
	t2, stop2 := startFakeSTUNServer(t, want2)
	defer stop2()
	t1.Host = "s1"
	t2.Host = "s2"

	samples, err := (udpProber{}).Probe(context.Background(), []Target{t1, t2}, time.Second)
	if err != nil {
		t.Fatalf("Probe 失败：%v", err)
	}
	if len(samples) != 2 {
		t.Fatalf("期望 2 个响应样本，得到 %d", len(samples))
	}
	if samples[0].Mapped != want1 || samples[1].Mapped != want2 {
		t.Fatalf("XOR-MAPPED-ADDRESS 解析错误：%+v", samples)
	}

	// 验证也兼容老的 MAPPED-ADDRESS 属性 (0x0001)
	var txID [12]byte
	txID[0] = 0xab
	pkt := make([]byte, 32)
	binary.BigEndian.PutUint16(pkt[0:2], stunBindingResponse)
	binary.BigEndian.PutUint16(pkt[2:4], 12)
	binary.BigEndian.PutUint32(pkt[4:8], stunMagicCookie)
	copy(pkt[8:20], txID[:])
	binary.BigEndian.PutUint16(pkt[20:22], attrMappedAddress)
	binary.BigEndian.PutUint16(pkt[22:24], 8)
	pkt[25] = 0x01
	binary.BigEndian.PutUint16(pkt[26:28], 54321)
	copy(pkt[28:32], []byte{1, 2, 3, 4})
	got, err := parseBindingResponse(pkt, txID)
	if err != nil || got != netip.MustParseAddrPort("1.2.3.4:54321") {
		t.Fatalf("MAPPED-ADDRESS 回退解析失败：got=%v err=%v", got, err)
	}
}

func TestAnalyzeAllBranches(t *testing.T) {
	ap1 := netip.MustParseAddrPort("114.214.1.2:41641")
	ap2DiffPort := netip.MustParseAddrPort("114.214.1.2:52001")
	ap3DiffPool := netip.MustParseAddrPort("114.214.9.8:52002")

	// 1. 代理预检拦截
	fs := Analyze(Facts{ViaProxy: true, ProxyIface: "utun1024", ProxyDetail: "走了代理"})
	if len(fs) != 1 || fs[0].ID != "nat.via_proxy" || fs[0].Severity != finding.Warn || len(fs[0].Fix) == 0 {
		t.Fatalf("via_proxy 结论错误：%+v", fs)
	}

	// 2. DNS 全失败
	fs = Analyze(Facts{ResolvedCount: 0, FailedHosts: []string{"stun.miwifi.com"}})
	if fs[0].ID != "nat.dns_failed" || fs[0].Severity != finding.Warn {
		t.Fatalf("dns_failed 结论错误：%+v", fs)
	}

	// 3. UDP 被封
	fs = Analyze(Facts{ResolvedCount: 2, Samples: nil})
	if fs[0].ID != "nat.udp_blocked" || fs[0].Severity != finding.Fail {
		t.Fatalf("udp_blocked 结论错误：%+v", fs)
	}

	// 4. 公网 IPv4 无 NAT
	fs = Analyze(Facts{
		ResolvedCount: 2,
		LocalIPv4s:    []netip.Addr{netip.MustParseAddr("114.214.1.2")},
		Samples: []Sample{
			{Target: Target{Host: "miwifi"}, Mapped: ap1, RTT: 12 * time.Millisecond},
		},
	})
	if fs[0].ID != "nat.no_nat" || fs[0].Severity != finding.OK {
		t.Fatalf("no_nat 结论错误：%+v", fs)
	}

	// 5. 仅 1 台服务器响应
	fs = Analyze(Facts{
		ResolvedCount: 2,
		LocalIPv4s:    []netip.Addr{netip.MustParseAddr("10.20.3.4")},
		Samples: []Sample{
			{Target: Target{Host: "miwifi"}, Mapped: ap1, RTT: 10 * time.Millisecond},
		},
	})
	if fs[0].ID != "nat.single_server" || fs[0].Severity != finding.Info {
		t.Fatalf("single_server 结论错误：%+v", fs)
	}

	// 6. NAT 易打洞
	fs = Analyze(Facts{
		ResolvedCount: 2,
		LocalIPv4s:    []netip.Addr{netip.MustParseAddr("10.20.3.4")},
		Samples: []Sample{
			{Target: Target{Host: "miwifi"}, Mapped: ap1, RTT: 10 * time.Millisecond},
			{Target: Target{Host: "bili"}, Mapped: ap1, RTT: 15 * time.Millisecond},
		},
	})
	if fs[0].ID != "nat.easy" || fs[0].Severity != finding.OK || len(fs[0].Evidence) != 2 {
		t.Fatalf("nat.easy 结论错误：%+v", fs)
	}

	// 7a. 仅端口变化（对称 NAT）
	fs = Analyze(Facts{
		ResolvedCount: 2,
		LocalIPv4s:    []netip.Addr{netip.MustParseAddr("10.20.3.4")},
		Samples: []Sample{
			{Target: Target{Host: "miwifi"}, Mapped: ap1, RTT: 10 * time.Millisecond},
			{Target: Target{Host: "bili"}, Mapped: ap2DiffPort, RTT: 15 * time.Millisecond},
		},
	})
	if fs[0].ID != "nat.hard" || fs[0].Severity != finding.Warn || len(fs[0].Fix) < 2 {
		t.Fatalf("nat.hard (端口变化) 结论错误：%+v", fs)
	}

	// 7b. 多出口公网 IP 池 + 端口都变
	fs = Analyze(Facts{
		ResolvedCount: 2,
		LocalIPv4s:    []netip.Addr{netip.MustParseAddr("10.20.3.4")},
		Samples: []Sample{
			{Target: Target{Host: "miwifi"}, Mapped: ap1},
			{Target: Target{Host: "qq"}, Mapped: ap3DiffPool},
		},
	})
	if fs[0].ID != "nat.hard" || fs[0].Severity != finding.Warn {
		t.Fatalf("nat.hard (多出口池) 结论错误：%+v", fs)
	}
}

func TestRunProxyPrecheck(t *testing.T) {
	// Fake-IP 拦截：绝不调用 prober
	fakeProber := &stubProber{}
	c := &Check{
		cfg:    Config{Servers: []string{"stun.miwifi.com:3478"}, Timeout: time.Second},
		prober: fakeProber,
		resolveIP4: func(context.Context, string) (netip.Addr, error) {
			return netip.MustParseAddr("198.18.0.22"), nil
		},
	}
	env := &engine.Env{Platform: &platform.Fake{}, Exec: sysexec.NewFake()}
	fs := c.Run(context.Background(), env)
	if fs[0].ID != "nat.via_proxy" || fakeProber.called {
		t.Fatalf("命中 fake-ip 应提前结束且不发包：%+v called=%v", fs, fakeProber.called)
	}

	// 路由指向代理 TUN：也应提前拦截
	fakeProber2 := &stubProber{}
	ip1 := netip.MustParseAddr("120.92.1.1")
	c2 := &Check{
		cfg:    Config{Servers: []string{"stun.miwifi.com:3478"}, Timeout: time.Second},
		prober: fakeProber2,
		resolveIP4: func(_ context.Context, host string) (netip.Addr, error) {
			if host == "stun.miwifi.com" {
				return ip1, nil
			}
			return netip.Addr{}, errors.New("dns fail")
		},
	}
	env2 := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}},
			},
			RoutesTo: map[netip.Addr]platform.Route{
				ip1: {Dst: netip.MustParsePrefix("96.0.0.0/6"), Iface: "utun1024", Gateway: netip.MustParseAddr("198.18.0.1")},
			},
		},
		Exec: sysexec.NewFake(),
	}
	fs2 := c2.Run(context.Background(), env2)
	if fs2[0].ID != "nat.via_proxy" || fakeProber2.called {
		t.Fatalf("路由走代理 TUN 应提前返回 nat.via_proxy：%+v called=%v", fs2, fakeProber2.called)
	}
}

type stubProber struct{ called bool }

func (s *stubProber) Probe(context.Context, []Target, time.Duration) ([]Sample, error) {
	s.called = true
	return nil, nil
}

func TestAttachSampleEvidenceKeyDedup(t *testing.T) {
	ap := netip.MustParseAddrPort("114.214.1.2:22826")
	samples := []Sample{
		{Target: Target{Host: "stun.chat.bilibili.com"}, Mapped: ap, RTT: 33 * time.Millisecond},
		{Target: Target{Host: "STUN.Cloudflare.com"}, Mapped: ap, RTT: 147 * time.Millisecond},
		{Target: Target{Host: "miwifi"}, Mapped: ap, RTT: 12 * time.Millisecond},
		{Target: Target{IP: netip.MustParseAddr("120.92.1.1")}, Mapped: ap, RTT: 15 * time.Millisecond},
	}
	fnd := attachSampleEvidence(finding.New("nat.easy", finding.OK, "ok"), samples)
	wantKeys := []string{
		"stun.chat.bilibili.com",
		"STUN.Cloudflare.com",
		"stun.miwifi",
		"stun.120.92.1.1",
	}
	if len(fnd.Evidence) != len(wantKeys) {
		t.Fatalf("Evidence 数量异常：%d vs %d", len(fnd.Evidence), len(wantKeys))
	}
	for i, want := range wantKeys {
		if fnd.Evidence[i].Key != want {
			t.Errorf("Evidence[%d].Key = %q，期望 %q", i, fnd.Evidence[i].Key, want)
		}
	}
}

func TestMultiMeshTunnelsNotViaProxy(t *testing.T) {
	ip1 := netip.MustParseAddr("120.92.1.1")
	ip2 := netip.MustParseAddr("120.92.1.2")
	ap := netip.MustParseAddrPort("114.214.1.2:41641")

	cases := []platform.Interface{
		{Name: "easytier0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.144.144.2/24")}},
		{Name: "zt0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("172.27.0.2/16")}},
		{Name: "wg0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.66.66.2/32")}},
	}

	for _, meshIface := range cases {
		t.Run(meshIface.Name, func(t *testing.T) {
			called := false
			c := &Check{
				cfg: Config{Servers: []string{"s1.test:3478", "s2.test:3478"}, Timeout: time.Second},
				prober: funcProber(func(context.Context, []Target, time.Duration) ([]Sample, error) {
					called = true
					return []Sample{
						{Target: Target{Host: "s1.test", IP: ip1}, Mapped: ap, RTT: 10 * time.Millisecond},
						{Target: Target{Host: "s2.test", IP: ip2}, Mapped: ap, RTT: 12 * time.Millisecond},
					}, nil
				}),
				resolveIP4: func(_ context.Context, host string) (netip.Addr, error) {
					if host == "s1.test" {
						return ip1, nil
					}
					return ip2, nil
				},
			}
			env := &engine.Env{
				Platform: &platform.Fake{
					Ifaces: []platform.Interface{
						{Name: "en0", DisplayName: "Wi-Fi", Index: 5, Up: true, Kind: platform.KindWiFi, Addrs: []netip.Prefix{netip.MustParsePrefix("10.20.3.4/24")}},
						meshIface,
					},
					Default4: platform.Route{Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: "en0"},
					RoutesTo: map[netip.Addr]platform.Route{
						ip1: {Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: meshIface.Name},
					},
				},
				Exec: sysexec.NewFake(),
			}
			fs := c.Run(context.Background(), env)
			if !called || len(fs) != 1 || fs[0].ID != "nat.easy" {
				t.Fatalf("组网隧道 %s 不应被误判为代理 TUN：called=%v findings=%+v", meshIface.Name, called, fs)
			}
		})
	}

	// 若带有 fake-ip 地址，即使叫 wg0 也仍应识别为代理 TUN
	fakeProber := &stubProber{}
	cFake := &Check{
		cfg:    Config{Servers: []string{"s1.test:3478"}, Timeout: time.Second},
		prober: fakeProber,
		resolveIP4: func(context.Context, string) (netip.Addr, error) {
			return ip1, nil
		},
	}
	envFake := &engine.Env{
		Platform: &platform.Fake{
			Ifaces: []platform.Interface{
				{Name: "wg0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}},
			},
			RoutesTo: map[netip.Addr]platform.Route{
				ip1: {Dst: netip.MustParsePrefix("96.0.0.0/6"), Iface: "wg0"},
			},
		},
		Exec: sysexec.NewFake(),
	}
	fs := cFake.Run(context.Background(), envFake)
	if len(fs) != 1 || fs[0].ID != "nat.via_proxy" || fakeProber.called {
		t.Fatalf("带 fake-ip 的隧道仍应判定为代理 TUN：%+v called=%v", fs, fakeProber.called)
	}
}

type funcProber func(ctx context.Context, targets []Target, timeout time.Duration) ([]Sample, error)

func (f funcProber) Probe(ctx context.Context, targets []Target, timeout time.Duration) ([]Sample, error) {
	return f(ctx, targets, timeout)
}

func TestPhysicalBypassFakeIPAndTUN(t *testing.T) {
	phys := platform.Interface{
		Name:        "en0",
		DisplayName: "Wi-Fi",
		Index:       11,
		Up:          true,
		Kind:        platform.KindWiFi,
		Addrs:       []netip.Prefix{netip.MustParsePrefix("10.20.3.4/24")},
	}
	ip1 := netip.MustParseAddr("120.92.1.1")
	ip2 := netip.MustParseAddr("120.92.1.2")
	ap := netip.MustParseAddrPort("114.214.1.2:41641")

	t.Run("fake-ip bypass resolves all servers and emits bypassed + easy", func(t *testing.T) {
		var resolvedHosts []string
		var gotTargets []Target
		portalCalled := false
		c := &Check{
			cfg:    Config{Servers: []string{"s1.test:3478", "s2.test:3478", "s3-dup.test:3478"}, Timeout: time.Second},
			prober: &stubProber{},
			resolveIP4: func(context.Context, string) (netip.Addr, error) {
				return netip.MustParseAddr("198.18.0.22"), nil
			},
			directResolveIP4: func(_ context.Context, iface platform.Interface, host string) (netip.Addr, error) {
				if iface.Name != "en0" {
					t.Errorf("directResolveIP4 期望绑定 en0，实际 %s", iface.Name)
				}
				resolvedHosts = append(resolvedHosts, host)
				if host == "s2.test" {
					return ip2, nil
				}
				return ip1, nil // s1.test 和 s3-dup.test 返回相同 IP 验证去重
			},
			boundProber: func(_ context.Context, iface platform.Interface, targets []Target, _ time.Duration) ([]Sample, bool, error) {
				gotTargets = targets
				return []Sample{
					{Target: targets[0], Mapped: ap, RTT: 11 * time.Millisecond},
					{Target: targets[1], Mapped: ap, RTT: 14 * time.Millisecond},
				}, true, nil
			},
			checkPortal: func(context.Context, *platform.Interface) PortalResult {
				portalCalled = true
				return PortalResult{}
			},
		}
		env := &engine.Env{
			Platform: &platform.Fake{
				Ifaces:   []platform.Interface{phys},
				Default4: platform.Route{Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: "en0"},
			},
			Exec: sysexec.NewFake(),
		}
		fs := c.Run(context.Background(), env)
		if len(resolvedHosts) != 3 {
			t.Fatalf("命中 fake-ip 后应重新直连解析全部 3 个域名，实际：%v", resolvedHosts)
		}
		if len(gotTargets) != 2 {
			t.Fatalf("直连解析 IP 去重后应有 2 个目标，实际：%d", len(gotTargets))
		}
		if portalCalled {
			t.Fatalf("已成功拿到 STUN 样本时不应发起 captive portal HTTP 请求")
		}
		if len(fs) != 2 || fs[0].ID != "nat.bypassed_proxy_tun" || fs[0].Severity != finding.Info || fs[1].ID != "nat.easy" {
			t.Fatalf("绕过结果异常：%+v", fs)
		}
		if evidenceVal(fs[0], "proxy_iface") != "Fake-IP DNS" || evidenceVal(fs[0], "phys_iface") != phys.Label() {
			t.Fatalf("bypassed_proxy_tun 依据异常：%+v", fs[0].Evidence)
		}
	})

	t.Run("split-route TUN bypass", func(t *testing.T) {
		c := &Check{
			cfg:    Config{Servers: []string{"s1.test:3478", "s2.test:3478"}, Timeout: time.Second},
			prober: &stubProber{},
			resolveIP4: func(_ context.Context, host string) (netip.Addr, error) {
				if host == "s1.test" {
					return ip1, nil
				}
				return ip2, nil
			},
			boundProber: func(_ context.Context, iface platform.Interface, targets []Target, _ time.Duration) ([]Sample, bool, error) {
				if iface.Name != "en0" || len(targets) != 2 {
					t.Errorf("boundProber 参数异常：iface=%s targets=%d", iface.Name, len(targets))
				}
				return []Sample{
					{Target: targets[0], Mapped: ap, RTT: 9 * time.Millisecond},
					{Target: targets[1], Mapped: ap, RTT: 10 * time.Millisecond},
				}, true, nil
			},
		}
		env := &engine.Env{
			Platform: &platform.Fake{
				Ifaces: []platform.Interface{
					phys,
					{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}},
				},
				Default4: platform.Route{Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: "en0"},
				RoutesTo: map[netip.Addr]platform.Route{
					ip1: {Dst: netip.MustParsePrefix("96.0.0.0/6"), Iface: "utun1024"},
				},
			},
			Exec: sysexec.NewFake(),
		}
		fs := c.Run(context.Background(), env)
		if len(fs) != 2 || fs[0].ID != "nat.bypassed_proxy_tun" || fs[1].ID != "nat.easy" {
			t.Fatalf("拆分路由 TUN 绕过结论异常：%+v", fs)
		}
		if evidenceVal(fs[0], "proxy_iface") != "utun1024" {
			t.Fatalf("期望 proxy_iface=utun1024，实际：%q", evidenceVal(fs[0], "proxy_iface"))
		}
	})

	t.Run("boundOK false falls back to nat.via_proxy", func(t *testing.T) {
		c := &Check{
			cfg:    Config{Servers: []string{"s1.test:3478"}, Timeout: time.Second},
			prober: &stubProber{},
			resolveIP4: func(context.Context, string) (netip.Addr, error) {
				return netip.MustParseAddr("198.18.0.22"), nil
			},
			directResolveIP4: func(context.Context, platform.Interface, string) (netip.Addr, error) {
				return ip1, nil
			},
			boundProber: func(context.Context, platform.Interface, []Target, time.Duration) ([]Sample, bool, error) {
				return nil, false, nil
			},
		}
		env := &engine.Env{
			Platform: &platform.Fake{
				Ifaces:   []platform.Interface{phys},
				Default4: platform.Route{Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: "en0"},
			},
			Exec: sysexec.NewFake(),
		}
		fs := c.Run(context.Background(), env)
		if len(fs) != 1 || fs[0].ID != "nat.via_proxy" {
			t.Fatalf("绑定失败时应诚实回退 nat.via_proxy：%+v", fs)
		}
	})

	t.Run("fake-ip with zero direct targets falls back to nat.via_proxy", func(t *testing.T) {
		c := &Check{
			cfg:    Config{Servers: []string{"s1.test:3478"}, Timeout: time.Second},
			prober: &stubProber{},
			resolveIP4: func(context.Context, string) (netip.Addr, error) {
				return netip.MustParseAddr("198.18.0.22"), nil
			},
			directResolveIP4: func(context.Context, platform.Interface, string) (netip.Addr, error) {
				return netip.Addr{}, errors.New("dns timeout")
			},
			boundProber: func(context.Context, platform.Interface, []Target, time.Duration) ([]Sample, bool, error) {
				t.Fatal("无直连目标时不应调用 boundProber")
				return nil, false, nil
			},
		}
		env := &engine.Env{
			Platform: &platform.Fake{
				Ifaces:   []platform.Interface{phys},
				Default4: platform.Route{Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: "en0"},
			},
			Exec: sysexec.NewFake(),
		}
		fs := c.Run(context.Background(), env)
		if len(fs) != 1 || fs[0].ID != "nat.via_proxy" {
			t.Fatalf("Fake-IP 下直连 DNS 全失败应回退 nat.via_proxy：%+v", fs)
		}
	})

	t.Run("bypass zero samples still checks captive portal", func(t *testing.T) {
		c := &Check{
			cfg:    Config{Servers: []string{"s1.test:3478"}, Timeout: time.Second},
			prober: &stubProber{},
			resolveIP4: func(context.Context, string) (netip.Addr, error) {
				return ip1, nil
			},
			boundProber: func(context.Context, platform.Interface, []Target, time.Duration) ([]Sample, bool, error) {
				return nil, true, nil
			},
			checkPortal: func(context.Context, *platform.Interface) PortalResult {
				return PortalResult{Detected: true, RedirectHost: "http://10.0.0.1", StatusCode: 302}
			},
		}
		env := &engine.Env{
			Platform: &platform.Fake{
				Ifaces: []platform.Interface{
					phys,
					{Name: "utun1024", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("198.18.0.1/30")}},
				},
				Default4: platform.Route{Dst: netip.MustParsePrefix("0.0.0.0/0"), Iface: "en0"},
				RoutesTo: map[netip.Addr]platform.Route{
					ip1: {Dst: netip.MustParsePrefix("96.0.0.0/6"), Iface: "utun1024"},
				},
			},
			Exec: sysexec.NewFake(),
		}
		fs := c.Run(context.Background(), env)
		if len(fs) != 2 || fs[0].ID != "nat.bypassed_proxy_tun" || fs[1].ID != "nat.captive_portal" {
			t.Fatalf("绕过代理但无样本时应检测并报告 captive portal：%+v", fs)
		}
	})

	t.Run("defaultBoundProbe returns false on invalid iface without panicking", func(t *testing.T) {
		samples, boundOK, err := defaultBoundProbe(context.Background(), platform.Interface{}, []Target{{Host: "x", Port: 3478, IP: ip1}}, 100*time.Millisecond)
		if boundOK || err != nil || len(samples) != 0 {
			t.Fatalf("空网卡信息时绑定应返回 (nil, false, nil)：samples=%v ok=%v err=%v", samples, boundOK, err)
		}
	})
}

func evidenceVal(f finding.Finding, key string) string {
	for _, ev := range f.Evidence {
		if ev.Key == key {
			return ev.Value
		}
	}
	return ""
}

func startMockDNSServer(t *testing.T, handler func(req []byte) [][]byte) (string, func()) {
	t.Helper()
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 1500)
		for {
			n, from, rerr := pc.ReadFromUDP(buf)
			if rerr != nil {
				return
			}
			for _, resp := range handler(buf[:n]) {
				_, _ = pc.WriteToUDP(resp, from)
			}
		}
	}()
	return pc.LocalAddr().String(), func() {
		_ = pc.Close()
		<-done
	}
}

func buildMockDNSResponse(req []byte, txID uint16, rcode uint16, addCNAME bool, ips []netip.Addr) []byte {
	// 复制 Question 段（假定单问题）
	qEnd := dnsHeaderSize
	for qEnd < len(req) && req[qEnd] != 0 {
		qEnd += 1 + int(req[qEnd])
	}
	if qEnd+5 > len(req) {
		return nil
	}
	question := req[dnsHeaderSize : qEnd+5]

	var pkt []byte
	hdr := make([]byte, dnsHeaderSize)
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180|rcode) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)
	anCount := len(ips)
	if addCNAME {
		anCount++
	}
	binary.BigEndian.PutUint16(hdr[6:8], uint16(anCount))
	pkt = append(pkt, hdr...)
	pkt = append(pkt, question...)

	// 使用 0xC0 0x0C 压缩指针指向 Question 中的 QNAME（偏移 12）。
	namePtr := []byte{0xC0, 0x0C}
	if addCNAME {
		cnameData := []byte{3, 'c', 'd', 'n', 0xC0, 0x0C} // "cdn." + ptr to QNAME
		cnameOffset := len(pkt) + 2 + 10
		pkt = append(pkt, namePtr...)
		rr := make([]byte, 10)
		binary.BigEndian.PutUint16(rr[0:2], 5) // CNAME
		binary.BigEndian.PutUint16(rr[2:4], dnsClassIN)
		binary.BigEndian.PutUint32(rr[4:8], 60)
		binary.BigEndian.PutUint16(rr[8:10], uint16(len(cnameData)))
		pkt = append(pkt, rr...)
		pkt = append(pkt, cnameData...)
		// 下一条 A 记录的名字直接指针指向 CNAME RDATA 内的偏移。
		namePtr = []byte{byte(0xC0 | (cnameOffset >> 8)), byte(cnameOffset & 0xFF)}
	}
	for _, ip := range ips {
		ip4 := ip.As4()
		pkt = append(pkt, namePtr...)
		rr := make([]byte, 10)
		binary.BigEndian.PutUint16(rr[0:2], dnsTypeA)
		binary.BigEndian.PutUint16(rr[2:4], dnsClassIN)
		binary.BigEndian.PutUint32(rr[4:8], 60)
		binary.BigEndian.PutUint16(rr[8:10], 4)
		pkt = append(pkt, rr...)
		pkt = append(pkt, ip4[:]...)
	}
	return pkt
}

func TestDirectDNSCodecAndMockServer(t *testing.T) {
	wantIP := netip.MustParseAddr("120.92.1.1")
	fakeIP := netip.MustParseAddr("198.18.0.99")

	// server1: 先发错 txID 的噪声包，再返回仅 fake-ip 的响应（应跳过噪声并回退到 server2）
	srv1, stop1 := startMockDNSServer(t, func(req []byte) [][]byte {
		txID := binary.BigEndian.Uint16(req[0:2])
		bad := buildMockDNSResponse(req, txID^0x00FF, 0, false, []netip.Addr{netip.MustParseAddr("1.2.3.4")})
		fake := buildMockDNSResponse(req, txID, 0, false, []netip.Addr{fakeIP})
		return [][]byte{bad, fake}
	})
	defer stop1()

	// server2: 先回 CNAME，再用 0xC0 压缩指针回 A 记录（先 fake-ip 后真实 IP）
	srv2, stop2 := startMockDNSServer(t, func(req []byte) [][]byte {
		txID := binary.BigEndian.Uint16(req[0:2])
		bad := buildMockDNSResponse(req, txID^0x1234, 0, false, []netip.Addr{netip.MustParseAddr("9.9.9.9")})
		good := buildMockDNSResponse(req, txID, 0, true, []netip.Addr{fakeIP, wantIP})
		return [][]byte{bad, good}
	})
	defer stop2()

	got, err := resolveIP4DirectWithServers(context.Background(), nil, []string{srv1, srv2}, "stun.miwifi.com", time.Second)
	if err != nil || got != wantIP {
		t.Fatalf("直连 DNS 解析失败：got=%v err=%v want=%v", got, err, wantIP)
	}

	// bindFn 返回 false 时应立刻报错，不回退不发包。
	_, err = resolveIP4DirectWithServers(context.Background(), func(*net.UDPConn) bool { return false }, []string{srv2}, "stun.miwifi.com", time.Second)
	if !errors.Is(err, errDirectBindFailed) {
		t.Fatalf("绑定失败应返回 errDirectBindFailed，实际：%v", err)
	}

	// 非法压缩指针（自指/前向指针）应被拒绝。
	q, err := encodeDNSQuery(0x1234, "stun.miwifi.com")
	if err != nil {
		t.Fatal(err)
	}
	malformed := append([]byte(nil), q...)
	binary.BigEndian.PutUint16(malformed[2:4], 0x8180)
	binary.BigEndian.PutUint16(malformed[6:8], 1)
	malformed = append(malformed, 0xC0, byte(len(malformed))) // 自指指针
	malformed = append(malformed, 0, 1, 0, 1, 0, 0, 0, 10, 0, 4, 1, 2, 3, 4)
	if _, err := parseDNSAResponse(malformed, 0x1234); err == nil {
		t.Fatalf("非法自指压缩指针应解析失败")
	}
}

func TestPortalDetector(t *testing.T) {
	t.Run("302 strips path query and userinfo", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "https://alice:secret@portal.campus.edu.cn:8443/eportal/login?wlanuserip=10.1.2.3&mac=aa:bb:cc&token=topsecret#frag")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		res := checkPortalURLs(context.Background(), nil, []string{srv.URL}, time.Second)
		if !res.Detected || res.StatusCode != 302 || res.RedirectHost != "https://portal.campus.edu.cn:8443" {
			t.Fatalf("302 portal 识别异常：%+v", res)
		}
		if strings.Contains(res.RedirectHost, "token") || strings.Contains(res.RedirectHost, "secret") || strings.Contains(res.RedirectHost, "mac") {
			t.Fatalf("RedirectHost 不应泄露敏感字段：%q", res.RedirectHost)
		}
	})

	t.Run("302 relative location resolves to scheme://host only", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Location", "/login.php?token=leak")
			w.WriteHeader(http.StatusFound)
		}))
		defer srv.Close()

		res := checkPortalURLs(context.Background(), nil, []string{srv.URL}, time.Second)
		if !res.Detected || res.RedirectHost != srv.URL {
			t.Fatalf("相对路径 302 识别异常：got=%+v wantHost=%s", res, srv.URL)
		}
	})

	t.Run("200 HTML portal page", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<!doctype html><html><head><meta http-equiv="refresh" content="0;url=/auth"></head><body>Campus Portal</body></html>`))
		}))
		defer srv.Close()

		res := checkPortalURLs(context.Background(), nil, []string{srv.URL}, time.Second)
		if !res.Detected || res.StatusCode != 200 || res.RedirectHost != "" {
			t.Fatalf("200 HTML portal 识别异常：%+v", res)
		}
	})

	t.Run("204 no content is negative", func(t *testing.T) {
		calledFallback := false
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNoContent)
		}))
		defer srv.Close()
		fallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calledFallback = true
			w.WriteHeader(http.StatusFound)
		}))
		defer fallback.Close()

		res := checkPortalURLs(context.Background(), nil, []string{srv.URL, fallback.URL}, time.Second)
		if res.Detected || res.StatusCode != 204 || calledFallback {
			t.Fatalf("204 应直接判定无 captive portal 且不请求回退 URL：res=%+v fallback=%v", res, calledFallback)
		}
	})

	t.Run("200 plain ok is negative", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		}))
		defer srv.Close()

		res := checkPortalURLs(context.Background(), nil, []string{srv.URL}, time.Second)
		if res.Detected {
			t.Fatalf("普通 200 ok 不应误报 captive portal：%+v", res)
		}
	})
}

func TestAnalyzeCaptivePortalBranch(t *testing.T) {
	fs := Analyze(Facts{
		CaptivePortal: true,
		PortalHost:    "http://10.0.0.1",
		PortalStatus:  302,
		ResolvedCount: 0,
	})
	if len(fs) != 1 || fs[0].ID != "nat.captive_portal" || fs[0].Severity != finding.Fail || len(fs[0].Fix) == 0 {
		t.Fatalf("captive_portal 结论异常：%+v", fs)
	}
	if evidenceVal(fs[0], "portal_host") != "http://10.0.0.1" || evidenceVal(fs[0], "status_code") != "302" {
		t.Fatalf("captive_portal 依据异常：%+v", fs[0].Evidence)
	}

	fs2 := Analyze(Facts{
		BypassedProxy:   true,
		BypassPhysIface: "Wi-Fi（en0）",
		ProxyIface:      "utun1024",
		CaptivePortal:   true,
		PortalStatus:    200,
		ResolvedCount:   2,
	})
	if len(fs2) != 2 || fs2[0].ID != "nat.bypassed_proxy_tun" || fs2[1].ID != "nat.captive_portal" {
		t.Fatalf("绕过代理后命中 captive_portal 应同时返回两条结论：%+v", fs2)
	}
}
