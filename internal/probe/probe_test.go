package probe

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
)

func findFinding(fs []finding.Finding, id string) (finding.Finding, bool) {
	for _, f := range fs {
		if f.ID == id {
			return f, true
		}
	}
	return finding.Finding{}, false
}

func findEvidence(f finding.Finding, key string) (string, bool) {
	for _, e := range f.Evidence {
		if e.Key == key {
			return e.Value, true
		}
	}
	return "", false
}

func TestParsePairingCode(t *testing.T) {
	tok, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken failed: %v", err)
	}
	if len(tok) != 12 {
		t.Fatalf("expected 12 hex chars, got %d (%q)", len(tok), tok)
	}

	valid := []struct {
		raw      string
		wantHost string
		wantPort int
		wantTok  string
		wantStr  string
	}{
		{"100.64.1.2:49152#" + tok, "100.64.1.2", 49152, tok, "100.64.1.2:49152#" + tok},
		{"tongle://192.168.1.5:8080#AbCd1234", "192.168.1.5", 8080, "AbCd1234", "192.168.1.5:8080#AbCd1234"},
		{"TONGLE://[::1]:50000#" + tok, "::1", 50000, tok, "[::1]:50000#" + tok},
		{"  [fd7a:115c:a1e0::1]:49152#deadbeef  ", "fd7a:115c:a1e0::1", 49152, "deadbeef", "[fd7a:115c:a1e0::1]:49152#deadbeef"},
	}
	for _, tc := range valid {
		got, err := ParsePairingCode(tc.raw)
		if err != nil {
			t.Errorf("ParsePairingCode(%q) unexpected error: %v", tc.raw, err)
			continue
		}
		if got.Host != tc.wantHost || got.Port != tc.wantPort || got.Token != tc.wantTok {
			t.Errorf("ParsePairingCode(%q) = %+v", tc.raw, got)
		}
		if got.String() != tc.wantStr {
			t.Errorf("String() = %q, want %q", got.String(), tc.wantStr)
		}
	}

	invalid := []string{
		"",
		"127.0.0.1:49152",
		"127.0.0.1:49152#short",
		"127.0.0.1:49152#" + strings.Repeat("a", 65),
		"127.0.0.1:49152#bad-token!",
		"127.0.0.1:49152#abcd1234#extra",
		"127.0.0.1:0#abcd1234",
		"127.0.0.1:65536#abcd1234",
		"127.0.0.1:abc#abcd1234",
		"127.0.0.1:+80#abcd1234",
		"not-an-ip:49152#abcd1234",
		"0.0.0.0:49152#abcd1234",
		"::1:49152#abcd1234",
	}
	for _, raw := range invalid {
		if _, err := ParsePairingCode(raw); err == nil {
			t.Errorf("ParsePairingCode(%q) expected error, got nil", raw)
		}
	}
}

func TestCandidateCodesFiltering(t *testing.T) {
	tok := "abcdef012345"
	ifaces := []platform.Interface{
		{
			Name:        "utun9",
			DisplayName: "Clash TUN",
			Up:          true,
			Kind:        platform.KindTunnel,
			Addrs:       []netip.Prefix{netip.MustParsePrefix("198.18.0.1/16")},
		},
		{
			Name:        "utun6",
			DisplayName: "Tailscale",
			Up:          true,
			Kind:        platform.KindTunnel,
			Addrs:       []netip.Prefix{netip.MustParsePrefix("100.64.12.34/32")},
		},
		{
			Name:        "en0",
			DisplayName: "Wi-Fi",
			Up:          true,
			Kind:        platform.KindWiFi,
			Addrs:       []netip.Prefix{netip.MustParsePrefix("192.168.10.20/24")},
		},
	}

	// Specific loopback bind.
	lo := CandidateCodes(ifaces, &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 49152}, tok, false)
	if len(lo) != 1 || lo[0].Scope != "loopback" || lo[0].Code != "127.0.0.1:49152#"+tok {
		t.Fatalf("unexpected loopback candidates: %+v", lo)
	}

	// Unspecified with mesh and allowLAN=false: only Tailscale, no Fake-IP, no LAN.
	meshOnly := CandidateCodes(ifaces, &net.UDPAddr{Port: 49152}, tok, false)
	if len(meshOnly) != 1 || meshOnly[0].Scope != "mesh" || meshOnly[0].IP != "100.64.12.34" {
		t.Fatalf("unexpected meshOnly candidates: %+v", meshOnly)
	}

	// Unspecified with mesh and allowLAN=true: mesh first, then LAN, never Fake-IP.
	both := CandidateCodes(ifaces, &net.UDPAddr{Port: 49152}, tok, true)
	if len(both) != 2 || both[0].Scope != "mesh" || both[1].Scope != "lan" || both[1].IP != "192.168.10.20" {
		t.Fatalf("unexpected mesh+lan candidates: %+v", both)
	}

	// Unspecified without mesh and allowLAN=false: fallback to LAN, never Fake-IP.
	noMesh := []platform.Interface{ifaces[0], ifaces[2]}
	fallback := CandidateCodes(noMesh, &net.UDPAddr{Port: 49152}, tok, false)
	if len(fallback) != 1 || fallback[0].Scope != "lan" || fallback[0].IP != "192.168.10.20" {
		t.Fatalf("unexpected fallback candidates: %+v", fallback)
	}
	for _, c := range append(append(meshOnly, both...), fallback...) {
		if strings.HasPrefix(c.IP, "198.18.") {
			t.Fatalf("Fake-IP address leaked into candidates: %+v", c)
		}
	}

	// Source guard unit check.
	hasMesh, prefixes := collectMeshPrefixes(ifaces)
	if !hasMesh {
		t.Fatal("expected hasMesh=true")
	}
	if !isTrustedSource(netip.MustParseAddr("127.0.0.1"), prefixes) {
		t.Fatal("loopback should be trusted")
	}
	if !isTrustedSource(netip.MustParseAddr("100.64.99.1"), prefixes) {
		t.Fatal("CGNAT should be trusted")
	}
	if !isTrustedSource(netip.MustParseAddr("fd7a:115c:a1e0::2"), prefixes) {
		t.Fatal("ULA should be trusted")
	}
	if isTrustedSource(netip.MustParseAddr("203.0.113.5"), prefixes) {
		t.Fatal("public IP should not be trusted when guard active")
	}
}

func TestLoopbackBenchAndOnceAutoExit(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    10 * time.Second,
		Once:   true,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	code := ln.PrimaryCode()
	target, err := ParsePairingCode(code)
	if err != nil {
		t.Fatalf("ParsePairingCode(%q) failed: %v", code, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := RunBench(ctx, BenchConfig{
		Target:      target,
		Duration:    200 * time.Millisecond,
		BitrateMbps: 10,
	})
	if err != nil {
		t.Fatalf("RunBench failed: %v", err)
	}
	if !res.Reachable {
		t.Fatalf("expected Reachable=true, got %+v", res)
	}
	if res.MaxPayloadBytes < 1200 || res.PathMTU < 1228 {
		t.Fatalf("unexpected loopback MTU: payload=%d mtu=%d", res.MaxPayloadBytes, res.PathMTU)
	}
	if res.SentPackets == 0 || res.RecvPackets == 0 {
		t.Fatalf("expected burst packets, got sent=%d recv=%d", res.SentPackets, res.RecvPackets)
	}
	if res.AchievedMbps <= 0 {
		t.Fatalf("expected AchievedMbps > 0, got %v", res.AchievedMbps)
	}
	if len(res.FrameRTTMS) == 0 || len(res.FrameRTTMS) > 120 {
		t.Fatalf("unexpected FrameRTTMS len=%d", len(res.FrameRTTMS))
	}

	if err := ln.Wait(); err != nil {
		t.Fatalf("Wait returned error after Once completion: %v", err)
	}
	stats := ln.Stats()
	if stats.Active {
		t.Fatal("expected listener inactive after Once exit")
	}
	if stats.RunsCompleted != 1 {
		t.Fatalf("expected RunsCompleted=1, got %d", stats.RunsCompleted)
	}
	if stats.PacketsServed == 0 {
		t.Fatal("expected PacketsServed > 0")
	}
}

func TestWrongTokenTimeout(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	wrongTarget, err := ParsePairingCode(net.JoinHostPort("127.0.0.1", strconv.Itoa(ln.BoundAddr().Port)) + "#deadbeef0000")
	if err != nil {
		t.Fatalf("ParsePairingCode failed: %v", err)
	}

	res, err := RunBench(context.Background(), BenchConfig{
		Target:   wrongTarget,
		Duration: 150 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("RunBench returned error on wrong token: %v", err)
	}
	if res.Reachable {
		t.Fatal("expected Reachable=false for wrong token")
	}
	fs := AnalyzeBench(res)
	f, ok := findFinding(fs, "probe.udp_unreachable")
	if !ok || f.Severity != finding.Fail || len(f.Fix) == 0 {
		t.Fatalf("unexpected unreachable finding: %+v", fs)
	}
	if targetVal, ok := findEvidence(f, "target"); !ok || targetVal == "" {
		t.Fatalf("missing target evidence on unreachable finding: %+v", f)
	}
}

func TestAntiAmplificationAndInvalidDrops(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	conn, err := net.DialUDP("udp4", nil, ln.BoundAddr())
	if err != nil {
		t.Fatalf("DialUDP failed: %v", err)
	}
	defer conn.Close()

	tok := ln.Token()
	tx := make([]byte, 256)
	rx := make([]byte, 256)

	// Valid requests: 36, 40, 47 -> 36B; 48, 100 -> 48B; always len(resp) <= len(req).
	cases := []struct {
		reqLen  int
		wantLen int
	}{
		{36, 36},
		{40, 36},
		{47, 36},
		{48, 48},
		{100, 48},
	}
	for i, tc := range cases {
		pkt, err := EncodePacket(tx, Header{
			Type:               TypeMTUProbe,
			Seq:                uint32(i + 1),
			ClientSendUnixNano: time.Now().UnixNano(),
		}, tc.reqLen, tok)
		if err != nil {
			t.Fatalf("EncodePacket(%d) failed: %v", tc.reqLen, err)
		}
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("Write(%d) failed: %v", tc.reqLen, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, err := conn.Read(rx)
		if err != nil {
			t.Fatalf("Read for reqLen=%d failed: %v", tc.reqLen, err)
		}
		if n > tc.reqLen {
			t.Fatalf("AMPLIFICATION for reqLen=%d: got respLen=%d", tc.reqLen, n)
		}
		if n != tc.wantLen {
			t.Fatalf("reqLen=%d: got respLen=%d, want %d", tc.reqLen, n, tc.wantLen)
		}
		hdr, ack, err := DecodeAck(rx[:n], tok)
		if err != nil || hdr.Type != TypeMTUAck {
			t.Fatalf("DecodeAck failed for reqLen=%d: hdr=%+v err=%v", tc.reqLen, hdr, err)
		}
		if tc.reqLen >= AckFullSize && (!ack.HasBody || ack.ReceivedLen != uint32(tc.reqLen)) {
			t.Fatalf("unexpected ack body for reqLen=%d: %+v", tc.reqLen, ack)
		}
		if tc.reqLen < AckFullSize && ack.HasBody {
			t.Fatalf("expected truncated 36B ack for reqLen=%d", tc.reqLen)
		}
	}

	// Invalid packets must receive 0 bytes.
	badMagic, _ := EncodePacket(tx, Header{Type: TypeHello, Seq: 99}, 48, tok)
	badMagicCopy := append([]byte(nil), badMagic...)
	badMagicCopy[0] = 'X'

	badVer := append([]byte(nil), badMagic...)
	badVer[4] = 9

	badMAC := append([]byte(nil), badMagic...)
	badMAC[35] ^= 0xff

	invalidPkts := [][]byte{
		[]byte("short"),
		make([]byte, 35),
		badMagicCopy,
		badVer,
		badMAC,
	}
	for i, pkt := range invalidPkts {
		if _, err := conn.Write(pkt); err != nil {
			t.Fatalf("Write invalid[%d] failed: %v", i, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(80 * time.Millisecond))
		n, err := conn.Read(rx)
		if err == nil {
			t.Fatalf("invalid[%d] unexpectedly got %d byte response", i, n)
		}
	}
}

func TestSimulatedMTUBlackhole1280(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    5 * time.Second,
		Once:   true,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	target, err := ParsePairingCode(ln.PrimaryCode())
	if err != nil {
		t.Fatalf("ParsePairingCode failed: %v", err)
	}

	res, err := RunBench(context.Background(), BenchConfig{
		Target:      target,
		Duration:    160 * time.Millisecond,
		BitrateMbps: 8,
		PacketDropHook: func(msgType uint8, wireSize int, _ uint32) bool {
			return msgType == TypeMTUProbe && wireSize+IPv4Overhead > 1280
		},
	})
	if err != nil {
		t.Fatalf("RunBench failed: %v", err)
	}
	if !res.Reachable {
		t.Fatal("expected Reachable=true")
	}
	if res.PathMTU > 1280 || res.PathMTU < 1200 {
		t.Fatalf("expected PathMTU in [1200,1280], got %d (payload=%d)", res.PathMTU, res.MaxPayloadBytes)
	}

	fs := AnalyzeBench(res)
	f, ok := findFinding(fs, "probe.mtu_blackhole")
	if !ok || f.Severity != finding.Warn || len(f.Fix) == 0 {
		t.Fatalf("expected Warn probe.mtu_blackhole with Fix, got %+v", fs)
	}
	if _, ok := findEvidence(f, "sunshine_packet_size"); !ok {
		t.Fatalf("missing sunshine_packet_size evidence: %+v", f)
	}
}

func TestAnalyzeBenchTiersAndEvidence(t *testing.T) {
	// Excellent tier + healthy MTU.
	good := BenchResult{
		Target:          "100.64.0.1:49152#abcdef012345",
		Reachable:       true,
		DFEnforced:      true,
		MaxPayloadBytes: 1472,
		PathMTU:         1500,
		SentPackets:     200,
		RecvPackets:     200,
		LossPct:         0.0,
		ReorderPct:      0.0,
		RTTP50MS:        3.2,
		RTTP95MS:        6.5,
		RTTP99MS:        8.1,
		JitterMS:        1.2,
		AchievedMbps:    24.0,
		FrameRTTMS:      []float64{3.14, 4.25, 5.91},
	}
	fs := AnalyzeBench(good)
	if f, ok := findFinding(fs, "probe.mtu_ok"); !ok || f.Severity != finding.OK {
		t.Fatalf("expected OK probe.mtu_ok, got %+v", fs)
	}
	if f, ok := findFinding(fs, "probe.jitter_excellent"); !ok || f.Severity != finding.OK {
		t.Fatalf("expected OK probe.jitter_excellent, got %+v", fs)
	}
	presc, ok := findFinding(fs, "probe.stream_prescription")
	if !ok || presc.Severity != finding.OK {
		t.Fatalf("expected OK probe.stream_prescription, got %+v", fs)
	}
	requiredKeys := []string{
		"path_mtu", "rtt_p50_ms", "rtt_p95_ms", "rtt_p99_ms",
		"jitter_ms", "loss_pct", "reorder_pct", "achieved_mbps",
		"recommended_mbps", "recommended_res", "sunshine_packet_size",
		"df_enforced", "frame_rtts_csv",
	}
	for _, k := range requiredKeys {
		if _, ok := findEvidence(presc, k); !ok {
			t.Errorf("missing evidence key %q in prescription", k)
		}
	}
	if csv, _ := findEvidence(presc, "frame_rtts_csv"); csv != "3.1,4.2,5.9" && csv != "3.1,4.3,5.9" {
		t.Errorf("unexpected frame_rtts_csv: %q", csv)
	}

	// Moderate tier + Warn MTU.
	mod := good
	mod.MaxPayloadBytes = 1252
	mod.PathMTU = 1280
	mod.LossPct = 2.5
	mod.JitterMS = 10.0
	mod.RTTP95MS = 35.0
	mfs := AnalyzeBench(mod)
	if f, ok := findFinding(mfs, "probe.mtu_blackhole"); !ok || f.Severity != finding.Warn || len(f.Fix) == 0 {
		t.Fatalf("expected Warn probe.mtu_blackhole, got %+v", mfs)
	}
	if f, ok := findFinding(mfs, "probe.jitter_moderate"); !ok || f.Severity != finding.Warn || len(f.Fix) == 0 {
		t.Fatalf("expected Warn probe.jitter_moderate, got %+v", mfs)
	}
	if f, ok := findFinding(mfs, "probe.stream_prescription"); !ok || f.Severity != finding.Info {
		t.Fatalf("expected Info probe.stream_prescription, got %+v", mfs)
	}

	// Severe tier + Fail MTU (< 1200).
	sev := good
	sev.MaxPayloadBytes = 1100
	sev.PathMTU = 1128
	sev.LossPct = 8.0
	sev.JitterMS = 25.0
	sev.RTTP95MS = 140.0
	sfs := AnalyzeBench(sev)
	if f, ok := findFinding(sfs, "probe.mtu_blackhole"); !ok || f.Severity != finding.Fail || len(f.Fix) == 0 {
		t.Fatalf("expected Fail probe.mtu_blackhole, got %+v", sfs)
	}
	if f, ok := findFinding(sfs, "probe.jitter_severe"); !ok || f.Severity != finding.Fail || len(f.Fix) == 0 {
		t.Fatalf("expected Fail probe.jitter_severe, got %+v", sfs)
	}
	if f, ok := findFinding(sfs, "probe.stream_prescription"); !ok || f.Severity != finding.Info {
		t.Fatalf("expected Info probe.stream_prescription, got %+v", sfs)
	}
}

func TestTTLAutoClose(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		done <- ln.Wait()
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("expected nil error on TTL close, got %v", err)
		}
	case <-time.After(2 * time.Second):
		_ = ln.Close()
		t.Fatal("listener did not auto-close after TTL")
	}
	if ln.Stats().Active {
		t.Fatal("expected Active=false after TTL close")
	}
}

func TestLoopbackDownlinkBenchAndPrescription(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    10 * time.Second,
		Once:   true,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	target, err := ParsePairingCode(ln.PrimaryCode())
	if err != nil {
		t.Fatalf("ParsePairingCode failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	res, err := RunBench(ctx, BenchConfig{
		Target:      target,
		Direction:   "downlink",
		Duration:    250 * time.Millisecond,
		BitrateMbps: 20,
	})
	if err != nil {
		t.Fatalf("RunBench downlink failed: %v", err)
	}
	if !res.Reachable {
		t.Fatalf("expected Reachable=true, got %+v", res)
	}
	if res.Direction != "downlink" {
		t.Fatalf("expected Direction=downlink, got %q", res.Direction)
	}
	if res.PathMTU < 1380 {
		t.Fatalf("expected PathMTU >= 1380, got %d (payload=%d)", res.PathMTU, res.MaxPayloadBytes)
	}
	if res.RecvPackets <= 0 {
		t.Fatalf("expected RecvPackets > 0, got sent=%d recv=%d", res.SentPackets, res.RecvPackets)
	}
	if res.LossPct >= 5.0 {
		t.Fatalf("expected LossPct < 5, got %.2f%% (sent=%d recv=%d)", res.LossPct, res.SentPackets, res.RecvPackets)
	}
	if len(res.FrameRTTMS) <= 5 {
		t.Fatalf("expected len(FrameRTTMS) > 5, got %d", len(res.FrameRTTMS))
	}
	if res.AchievedMbps <= 0 {
		t.Fatalf("expected AchievedMbps > 0, got %v", res.AchievedMbps)
	}

	fs := AnalyzeBench(res)
	presc, ok := findFinding(fs, "probe.stream_prescription")
	if !ok {
		t.Fatalf("missing probe.stream_prescription finding: %+v", fs)
	}
	dirVal, ok := findEvidence(presc, "direction")
	if !ok || dirVal != "downlink" {
		t.Fatalf("expected direction=downlink evidence, got %q (ok=%v)", dirVal, ok)
	}
	if !strings.Contains(presc.Detail, "下行推流（被控端→本机）") {
		t.Fatalf("expected downlink label in detail, got %q", presc.Detail)
	}

	if err := ln.Wait(); err != nil {
		t.Fatalf("Wait returned error: %v", err)
	}
	stats := ln.Stats()
	if stats.RunsCompleted != 1 {
		t.Fatalf("expected RunsCompleted=1 (no double-count / no premature exit), got %d", stats.RunsCompleted)
	}
}

func TestInvalidDirectionError(t *testing.T) {
	target, err := ParsePairingCode("127.0.0.1:49152#abcdef012345")
	if err != nil {
		t.Fatalf("ParsePairingCode failed: %v", err)
	}
	if _, err := RunBench(context.Background(), BenchConfig{
		Target:    target,
		Direction: "sideways",
	}); err == nil {
		t.Fatal("expected error for invalid direction")
	}
}

func TestForgedCookieDownlinkDropped(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    5 * time.Second,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	tok := ln.Token()
	conn1, err := net.DialUDP("udp4", nil, ln.BoundAddr())
	if err != nil {
		t.Fatalf("DialUDP conn1 failed: %v", err)
	}
	defer conn1.Close()

	conn2, err := net.DialUDP("udp4", nil, ln.BoundAddr())
	if err != nil {
		t.Fatalf("DialUDP conn2 failed: %v", err)
	}
	defer conn2.Close()

	tx := make([]byte, 128)
	rx := make([]byte, 2048)

	// 先发 HelloV2（64B）验证拿到 56B Ack + Cookie。
	helloPkt, err := EncodePacket(tx, Header{
		Type:               TypeHello,
		Seq:                1,
		ClientSendUnixNano: time.Now().UnixNano(),
	}, HelloV2Size, tok)
	if err != nil {
		t.Fatalf("EncodePacket hello failed: %v", err)
	}
	if _, err := conn1.Write(helloPkt); err != nil {
		t.Fatalf("Write hello failed: %v", err)
	}
	_ = conn1.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, err := conn1.Read(rx)
	if err != nil {
		t.Fatalf("Read hello ack failed: %v", err)
	}
	if n != HelloAckV2Size || n > len(helloPkt) {
		t.Fatalf("expected 56B HelloAckV2 (<= 64B), got %d", n)
	}
	_, _, goodCookie, hasCookie, err := DecodeHelloAckCookie(rx[:n], tok)
	if err != nil || !hasCookie {
		t.Fatalf("DecodeHelloAckCookie failed: hasCookie=%v err=%v", hasCookie, err)
	}

	// 同时验证传统 48B Hello 仍返回 48B（不放大）。
	legacyHello, _ := EncodePacket(tx, Header{
		Type:               TypeHello,
		Seq:                2,
		ClientSendUnixNano: time.Now().UnixNano(),
	}, AckFullSize, tok)
	if _, err := conn1.Write(legacyHello); err != nil {
		t.Fatalf("Write legacy hello failed: %v", err)
	}
	_ = conn1.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	ln48, err := conn1.Read(rx)
	if err != nil {
		t.Fatalf("Read legacy hello ack failed: %v", err)
	}
	if ln48 != AckFullSize {
		t.Fatalf("expected legacy 48B HelloAck, got %d", ln48)
	}

	servedBefore := ln.Stats().PacketsServed

	var zeroCookie [CookieSize]byte
	wrongCookie := goodCookie
	wrongCookie[0] ^= 0x5a

	zeroReq, _ := EncodeDownlinkReq(make([]byte, DownlinkReqSize), Header{Seq: 10}, DownlinkReq{
		Cookie: zeroCookie, DurationMS: 300, BitrateMbps: 10, PayloadBytes: 1200,
	}, tok)
	wrongReq, _ := EncodeDownlinkReq(make([]byte, DownlinkReqSize), Header{Seq: 11}, DownlinkReq{
		Cookie: wrongCookie, DurationMS: 300, BitrateMbps: 10, PayloadBytes: 1200,
	}, tok)
	shortReq, _ := EncodePacket(make([]byte, AckFullSize), Header{Type: TypeDownlinkReq, Seq: 12}, AckFullSize, tok)
	badTokReq, _ := EncodeDownlinkReq(make([]byte, DownlinkReqSize), Header{Seq: 13}, DownlinkReq{
		Cookie: goodCookie, DurationMS: 300, BitrateMbps: 10, PayloadBytes: 1200,
	}, "wrongtoken12")
	stolenReq, _ := EncodeDownlinkReq(make([]byte, DownlinkReqSize), Header{Seq: 14}, DownlinkReq{
		Cookie: goodCookie, DurationMS: 300, BitrateMbps: 10, PayloadBytes: 1200,
	}, tok)

	dropCases := []struct {
		name string
		conn *net.UDPConn
		pkt  []byte
	}{
		{"zero_cookie", conn1, zeroReq},
		{"wrong_cookie", conn1, wrongReq},
		{"truncated_req", conn1, shortReq},
		{"wrong_token", conn1, badTokReq},
		{"stolen_cookie_other_port", conn2, stolenReq},
	}

	for _, tc := range dropCases {
		if _, err := tc.conn.Write(tc.pkt); err != nil {
			t.Fatalf("%s write failed: %v", tc.name, err)
		}
		_ = tc.conn.SetReadDeadline(time.Now().Add(120 * time.Millisecond))
		got, err := tc.conn.Read(rx)
		if err == nil {
			t.Fatalf("%s unexpectedly received %d bytes (amplification breach)", tc.name, got)
		}
	}

	if got := ln.Stats().PacketsServed; got != servedBefore {
		t.Fatalf("expected 0 packets served for forged requests, before=%d after=%d", servedBefore, got)
	}
}

func TestDownlinkHeartbeatLossAbort(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    10 * time.Second,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	conn, err := net.DialUDP("udp4", nil, ln.BoundAddr())
	if err != nil {
		t.Fatalf("DialUDP failed: %v", err)
	}
	defer conn.Close()

	tok := ln.Token()
	tx := make([]byte, 128)
	rx := make([]byte, 2048)

	helloPkt, _ := EncodePacket(tx, Header{
		Type:               TypeHello,
		Seq:                1,
		ClientSendUnixNano: time.Now().UnixNano(),
	}, HelloV2Size, tok)
	if _, err := conn.Write(helloPkt); err != nil {
		t.Fatalf("Write hello failed: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, err := conn.Read(rx)
	if err != nil {
		t.Fatalf("Read hello ack failed: %v", err)
	}
	_, _, cookie, ok, err := DecodeHelloAckCookie(rx[:n], tok)
	if err != nil || !ok {
		t.Fatalf("DecodeHelloAckCookie failed: ok=%v err=%v", ok, err)
	}

	reqPkt, _ := EncodeDownlinkReq(tx, Header{
		Seq:                2,
		ClientSendUnixNano: time.Now().UnixNano(),
	}, DownlinkReq{
		Cookie:       cookie,
		DurationMS:   4000,
		BitrateMbps:  10,
		PayloadBytes: 1200,
	}, tok)
	hbStopAt := time.Now()
	if _, err := conn.Write(reqPkt); err != nil {
		t.Fatalf("Write DownlinkReq failed: %v", err)
	}

	var dataCount int
	var lastPktAt time.Time
	deadline := hbStopAt.Add(2100 * time.Millisecond)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		n, err := conn.Read(rx)
		if err != nil {
			continue
		}
		hdr, err := DecodeHeader(rx[:n], tok)
		if err != nil {
			continue
		}
		now := time.Now()
		if hdr.Type == TypeDownlinkData {
			dataCount++
			lastPktAt = now
		} else if hdr.Type == TypeDownlinkFin {
			lastPktAt = now
		}
	}

	if dataCount == 0 {
		t.Fatal("expected at least 1 TypeDownlinkData packet before heartbeat timeout")
	}
	elapsed := lastPktAt.Sub(hbStopAt)
	if elapsed > 1400*time.Millisecond {
		t.Fatalf("listener kept sending packets too long after heartbeat loss: %v (> 1.4s)", elapsed)
	}
}

func TestConsecutiveHighPacketRunsNoCutoff(t *testing.T) {
	ln, err := Listen(context.Background(), ListenConfig{
		BindIP:  "127.0.0.1",
		Port:    0,
		TTL:     30 * time.Second,
		Once:    false,
		MaxRuns: 5,
	})
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	target, err := ParsePairingCode(ln.PrimaryCode())
	if err != nil {
		t.Fatalf("ParsePairingCode failed: %v", err)
	}

	var totalSent int
	for run := 1; run <= 2; run++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		res, err := RunBench(ctx, BenchConfig{
			Target:      target,
			Direction:   "uplink",
			Duration:    2100 * time.Millisecond,
			BitrateMbps: 50,
		})
		cancel()
		if err != nil {
			t.Fatalf("run %d failed: %v", run, err)
		}
		if !res.Reachable {
			t.Fatalf("run %d not reachable: %+v", run, res)
		}
		if res.SentPackets < 9000 {
			t.Fatalf("run %d sent too few packets: %d", run, res.SentPackets)
		}
		if res.LossPct >= 5.0 {
			t.Fatalf("run %d loss too high: %.2f%% (sent=%d recv=%d)", run, res.LossPct, res.SentPackets, res.RecvPackets)
		}
		t.Logf("run %d: sent=%d recv=%d loss=%.2f%% mbps=%.2f mtu=%d", run, res.SentPackets, res.RecvPackets, res.LossPct, res.AchievedMbps, res.PathMTU)
		totalSent += res.SentPackets
	}

	if totalSent <= 18000 {
		t.Fatalf("expected cumulative sent packets > 18000, got %d", totalSent)
	}
	// 等待第二个 TypeBye 被异步 serve() 处理完。
	var stats ListenerStats
	deadline := time.Now().Add(200 * time.Millisecond)
	for {
		stats = ln.Stats()
		if stats.RunsCompleted == 2 || time.Now().After(deadline) {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if stats.RunsCompleted != 2 {
		t.Fatalf("expected RunsCompleted=2, got %d", stats.RunsCompleted)
	}
	if stats.PacketsServed <= 18000 {
		t.Fatalf("expected PacketsServed > 18000 (no 15k cutoff), got %d", stats.PacketsServed)
	}
}
