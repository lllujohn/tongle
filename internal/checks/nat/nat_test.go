package nat

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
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
