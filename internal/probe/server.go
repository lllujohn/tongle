package probe

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

const (
	defaultListenTTL         = 90 * time.Second
	maxListenTTL             = 5 * time.Minute
	defaultMaxRuns           = 5
	maxPacketsPerRun         = 35000
	maxListenerTotalPackets  = 200000
	maxUDPPacketBuf          = 65535
	udpSocketBufSize         = 4 << 20
	frameInterval            = time.Second / 60
	microPaceThreshold       = 8
	microPaceBatches         = 4
	microPaceInterval        = 2500 * time.Microsecond
	downlinkHeartbeatTimeout = 950 * time.Millisecond
	downlinkFinInterval      = 15 * time.Millisecond
	downlinkCancelWait       = 250 * time.Millisecond
	minDownlinkDurationMS    = 150
	maxDownlinkDurationMS    = 6000
	minDownlinkPayload       = 64
)

var ulaPrefix = netip.MustParsePrefix("fc00::/7")

// CandidateAddr 是服务端对外展示的一条候选配对地址。
type CandidateAddr struct {
	Code  string `json:"code"`
	IP    string `json:"ip"`
	Port  int    `json:"port"`
	Iface string `json:"iface"`
	Label string `json:"label"`
	Scope string `json:"scope"` // "mesh" | "lan" | "loopback"
}

// ListenConfig 是探针服务端监听配置。
type ListenConfig struct {
	BindIP   string
	Port     int
	TTL      time.Duration // 默认 90s，上限 5m
	Once     bool
	MaxRuns  int // Once=true 时默认 1，否则默认 5
	AllowLAN bool
	Ifaces   []platform.Interface
	Token    string
}

// ListenerStats 是服务端实时运行统计。
type ListenerStats struct {
	PacketsServed uint64 `json:"packets_served"`
	RunsCompleted int    `json:"runs_completed"`
	Active        bool   `json:"active"`
	DFEnforced    bool   `json:"df_enforced"`
}

// Listener 表示一个正在运行的带认证 UDP 探针服务端。
type Listener struct {
	conn         *net.UDPConn
	boundAddr    *net.UDPAddr
	token        string
	cookieSecret [16]byte
	candidates   []CandidateAddr
	expiresAt    time.Time
	once         bool
	maxRuns      int
	dfEnforced   bool

	guardActive  bool
	meshPrefixes []netip.Prefix

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	done      chan struct{}
	dlWG      sync.WaitGroup

	mu               sync.Mutex
	packetsServed    uint64
	runPackets       uint64
	runsCompleted    int
	active           bool
	serveErr         error
	activeDL         *downlinkSession
	lastDLRunCounted bool
	lastDLRunSrc     netip.AddrPort
}

type downlinkSession struct {
	src           netip.AddrPort
	cancel        context.CancelFunc
	done          chan struct{}
	lastHeartbeat atomic.Int64
	replaced      atomic.Bool
	abortedByBye  atomic.Bool
	completed     bool // protected by Listener.mu
}

func formatCode(ip netip.Addr, port int, token string) string {
	return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)) + "#" + token
}

func isActiveMeshIface(it platform.Interface) bool {
	return it.Up && platform.IsMeshTunnel(it) && !platform.IsFakeIPTUN(it)
}

func meshIfaceLabel(it platform.Interface) string {
	kind := platform.DetectMesh(it)
	if name := platform.MeshDisplayName(kind); name != "" {
		return name
	}
	return it.Label()
}

// CandidateCodes 根据绑定地址和网卡列表生成可供对端粘贴的配对码列表。
// 特定 IP 绑定时只输出精确地址；未指定绑定时优先输出组网虚拟 IPv4，
// 仅在 allowLAN 为真或未发现组网网卡时附带物理网卡私网 IPv4，绝不泄露 Fake-IP TUN。
func CandidateCodes(ifaces []platform.Interface, boundAddr *net.UDPAddr, token string, allowLAN bool) []CandidateAddr {
	if boundAddr == nil || boundAddr.Port < 1 || boundAddr.Port > 65535 {
		return nil
	}
	port := boundAddr.Port

	if boundAddr.IP != nil {
		if addr, ok := netip.AddrFromSlice(boundAddr.IP); ok {
			addr = addr.Unmap()
			if addr.IsValid() && !addr.IsUnspecified() {
				c := CandidateAddr{
					Code:  formatCode(addr, port, token),
					IP:    addr.String(),
					Port:  port,
					Iface: "",
					Label: "指定地址",
					Scope: "lan",
				}
				if addr.IsLoopback() {
					c.Iface = "lo"
					c.Label = "本机回环"
					c.Scope = "loopback"
					return []CandidateAddr{c}
				}
				for _, it := range ifaces {
					if platform.IsFakeIPTUN(it) {
						continue
					}
					for _, p := range it.Addrs {
						if p.Addr().Unmap() == addr {
							c.Iface = it.Name
							if platform.IsMeshTunnel(it) {
								c.Label = meshIfaceLabel(it)
								c.Scope = "mesh"
							} else {
								c.Label = it.Label()
								c.Scope = "lan"
							}
							return []CandidateAddr{c}
						}
					}
				}
				if netx.InTailscaleRange(addr) {
					c.Label = "组网虚拟网卡"
					c.Scope = "mesh"
				} else {
					c.Label = "局域网网卡"
					c.Scope = "lan"
				}
				return []CandidateAddr{c}
			}
		}
	}

	seen := make(map[netip.Addr]bool)
	var meshOut []CandidateAddr
	for _, it := range ifaces {
		if !isActiveMeshIface(it) {
			continue
		}
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if !a.Is4() || seen[a] {
				continue
			}
			switch netx.Classify(a) {
			case netx.ClassInvalid, netx.ClassLoopback, netx.ClassLinkLocal, netx.ClassFakeIP:
				continue
			}
			seen[a] = true
			meshOut = append(meshOut, CandidateAddr{
				Code:  formatCode(a, port, token),
				IP:    a.String(),
				Port:  port,
				Iface: it.Name,
				Label: meshIfaceLabel(it),
				Scope: "mesh",
			})
		}
	}

	if !allowLAN && len(meshOut) > 0 {
		return meshOut
	}

	var lanOut []CandidateAddr
	for _, it := range ifaces {
		if !it.Up || !it.Kind.Physical() || platform.IsFakeIPTUN(it) {
			continue
		}
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if !a.Is4() || seen[a] {
				continue
			}
			if netx.Classify(a) != netx.ClassPrivate {
				continue
			}
			seen[a] = true
			lanOut = append(lanOut, CandidateAddr{
				Code:  formatCode(a, port, token),
				IP:    a.String(),
				Port:  port,
				Iface: it.Name,
				Label: it.Label(),
				Scope: "lan",
			})
		}
	}

	out := make([]CandidateAddr, 0, len(meshOut)+len(lanOut))
	out = append(out, meshOut...)
	out = append(out, lanOut...)
	return out
}

func collectMeshPrefixes(ifaces []platform.Interface) (hasMesh bool, prefixes []netip.Prefix) {
	for _, it := range ifaces {
		if !isActiveMeshIface(it) {
			continue
		}
		hasMesh = true
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if !a.IsValid() || netx.Classify(a) == netx.ClassFakeIP {
				continue
			}
			bits := p.Bits()
			if p.Addr().Is6() && a.Is4() && bits >= 96 {
				bits -= 96
			}
			norm := netip.PrefixFrom(a, bits).Masked()
			prefixes = append(prefixes, norm)
		}
	}
	return hasMesh, prefixes
}

func isTrustedSource(addr netip.Addr, meshPrefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	if a.IsLoopback() {
		return true
	}
	if a.Is4() && netx.CGNAT.Contains(a) {
		return true
	}
	if a.Is6() && ulaPrefix.Contains(a) {
		return true
	}
	for _, p := range meshPrefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Listen 启动带认证、防放大、默认限时 90 秒的 UDP 探针服务端。
func Listen(ctx context.Context, cfg ListenConfig) (*Listener, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("监听端口 %d 超出有效范围（0–65535）", cfg.Port)
	}

	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = defaultListenTTL
	} else if ttl > maxListenTTL {
		ttl = maxListenTTL
	}

	maxRuns := cfg.MaxRuns
	if cfg.Once {
		maxRuns = 1
	} else if maxRuns <= 0 {
		maxRuns = defaultMaxRuns
	}

	token := cfg.Token
	if token == "" {
		gen, err := GenerateToken()
		if err != nil {
			return nil, err
		}
		token = gen
	} else if err := validateToken(token); err != nil {
		return nil, err
	}

	network := "udp4"
	laddr := &net.UDPAddr{Port: cfg.Port}
	isIPv6 := false
	if cfg.BindIP != "" {
		addr, err := netip.ParseAddr(cfg.BindIP)
		if err != nil || !addr.IsValid() || addr.Zone() != "" {
			return nil, fmt.Errorf("监听地址 %q 不是有效的 IP 地址", cfg.BindIP)
		}
		addr = addr.Unmap()
		laddr.IP = net.IP(addr.AsSlice())
		if addr.Is6() {
			network = "udp6"
			isIPv6 = true
		}
	}

	conn, err := net.ListenUDP(network, laddr)
	if err != nil {
		return nil, fmt.Errorf("启动 UDP 探针监听失败：%w", err)
	}
	_ = conn.SetReadBuffer(udpSocketBufSize)
	_ = conn.SetWriteBuffer(udpSocketBufSize)

	var cookieSecret [16]byte
	if _, err := rand.Read(cookieSecret[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("生成 Cookie 密钥失败：%w", err)
	}

	dfEnforced := setDontFragment(conn, isIPv6)
	boundAddr, _ := conn.LocalAddr().(*net.UDPAddr)
	hasMesh, meshPrefixes := collectMeshPrefixes(cfg.Ifaces)
	guardActive := !cfg.AllowLAN && cfg.BindIP == "" && hasMesh
	candidates := CandidateCodes(cfg.Ifaces, boundAddr, token, cfg.AllowLAN)

	lctx, cancel := context.WithTimeout(ctx, ttl)
	l := &Listener{
		conn:         conn,
		boundAddr:    cloneUDPAddr(boundAddr),
		token:        token,
		cookieSecret: cookieSecret,
		candidates:   candidates,
		expiresAt:    time.Now().Add(ttl),
		once:         cfg.Once,
		maxRuns:      maxRuns,
		dfEnforced:   dfEnforced,
		guardActive:  guardActive,
		meshPrefixes: meshPrefixes,
		ctx:          lctx,
		cancel:       cancel,
		done:         make(chan struct{}),
		active:       true,
	}

	go l.watchCancel()
	go l.serve()
	return l, nil
}

func (l *Listener) watchCancel() {
	select {
	case <-l.ctx.Done():
		l.closeConn()
	case <-l.done:
	}
}

func (l *Listener) closeConn() {
	l.closeOnce.Do(func() {
		_ = l.conn.Close()
	})
}

func (l *Listener) serve() {
	defer func() {
		l.cancel()
		l.closeConn()
		l.dlWG.Wait()
		l.mu.Lock()
		l.active = false
		l.mu.Unlock()
		close(l.done)
	}()

	buf := make([]byte, maxUDPPacketBuf)
	var respBuf [HelloAckV2Size]byte
	var ackFlags uint16
	if l.dfEnforced {
		ackFlags |= FlagDFEnforced
	}

	for {
		n, src, err := l.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || l.ctx.Err() != nil {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				if l.ctx.Err() != nil {
					return
				}
				continue
			}
			l.mu.Lock()
			l.serveErr = err
			l.mu.Unlock()
			return
		}

		if n < HeaderSize {
			continue
		}
		if l.guardActive && !isTrustedSource(src.Addr(), l.meshPrefixes) {
			continue
		}

		hdr, err := DecodeHeader(buf[:n], l.token)
		if err != nil {
			continue
		}
		if uint64(hdr.PayloadLen) > uint64(n-HeaderSize) {
			continue
		}

		srcKey := netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
		expectedCookie := func() [CookieSize]byte {
			return computeCookie(l.cookieSecret, net.UDPAddrFromAddrPort(srcKey), l.token)
		}

		var ackType uint8
		switch hdr.Type {
		case TypeHello:
			l.mu.Lock()
			l.runPackets = 0
			l.lastDLRunCounted = false
			totalLimit := l.packetsServed >= maxListenerTotalPackets
			l.mu.Unlock()
			if totalLimit {
				return
			}
			var resp []byte
			if n >= HelloAckV2Size {
				resp, err = EncodeHelloAckPacket(respBuf[:], hdr, ackFlags, time.Now().UnixNano(), n, expectedCookie(), l.token)
			} else {
				resp, err = EncodeAckPacket(respBuf[:], hdr, TypeHelloAck, ackFlags, time.Now().UnixNano(), n, l.token)
			}
			if err != nil || len(resp) > n {
				continue
			}
			_, _ = l.conn.WriteToUDPAddrPort(resp, src)

			l.mu.Lock()
			l.packetsServed++
			l.runPackets++
			limitHit := l.packetsServed >= maxListenerTotalPackets
			l.mu.Unlock()
			if limitHit {
				return
			}
			continue

		case TypeMTUProbe:
			ackType = TypeMTUAck
		case TypeBurst:
			ackType = TypeBurstAck

		case TypeDownlinkReq:
			_, req, err := DecodeDownlinkReq(buf[:n], l.token)
			if err != nil {
				continue
			}
			want := expectedCookie()
			if !hmac.Equal(req.Cookie[:], want[:]) {
				continue
			}
			if l.ctx.Err() != nil {
				return
			}
			l.mu.Lock()
			if l.packetsServed >= maxListenerTotalPackets {
				l.mu.Unlock()
				return
			}
			prev := l.activeDL
			l.activeDL = nil
			l.mu.Unlock()
			if prev != nil {
				prev.replaced.Store(true)
				prev.cancel()
				waitDoneTimeout(prev.done, downlinkCancelWait)
			}

			dlCtx, dlCancel := context.WithCancel(l.ctx)
			dl := &downlinkSession{
				src:    srcKey,
				cancel: dlCancel,
				done:   make(chan struct{}),
			}
			dl.lastHeartbeat.Store(time.Now().UnixNano())

			l.mu.Lock()
			if l.ctx.Err() != nil || l.packetsServed >= maxListenerTotalPackets {
				l.mu.Unlock()
				dlCancel()
				close(dl.done)
				return
			}
			l.runPackets = 0
			l.lastDLRunCounted = false
			l.activeDL = dl
			l.dlWG.Add(1)
			l.mu.Unlock()

			go l.runDownlink(dlCtx, dl, src, req)
			continue

		case TypeDownlinkHeartbeat:
			_, cookie, err := DecodeDownlinkHeartbeat(buf[:n], l.token)
			if err != nil {
				continue
			}
			want := expectedCookie()
			if !hmac.Equal(cookie[:], want[:]) {
				continue
			}
			l.mu.Lock()
			if l.activeDL != nil && l.activeDL.src == srcKey {
				l.activeDL.lastHeartbeat.Store(time.Now().UnixNano())
			}
			totalLimit := l.packetsServed >= maxListenerTotalPackets
			l.mu.Unlock()
			if totalLimit {
				return
			}

			resp, err := EncodeAckPacket(respBuf[:], hdr, TypeHelloAck, ackFlags, time.Now().UnixNano(), n, l.token)
			if err != nil || len(resp) > n {
				continue
			}
			_, _ = l.conn.WriteToUDPAddrPort(resp, src)

			l.mu.Lock()
			l.packetsServed++
			limitHit := l.packetsServed >= maxListenerTotalPackets
			l.mu.Unlock()
			if limitHit {
				return
			}
			continue

		case TypeBye:
			l.mu.Lock()
			l.packetsServed++
			l.runPackets = 0
			active := l.activeDL
			alreadyCounted := false
			if active != nil && active.src == srcKey {
				l.activeDL = nil
				if active.completed {
					alreadyCounted = true
				} else {
					active.completed = true
					active.abortedByBye.Store(true)
				}
			} else if l.lastDLRunCounted && l.lastDLRunSrc == srcKey {
				alreadyCounted = true
				l.lastDLRunCounted = false
			}
			if !alreadyCounted {
				l.runsCompleted++
			}
			done := l.once || l.runsCompleted >= l.maxRuns || l.packetsServed >= maxListenerTotalPackets
			l.mu.Unlock()

			if active != nil && active.src == srcKey {
				active.cancel()
				waitDoneTimeout(active.done, downlinkCancelWait)
			}
			if done {
				return
			}
			continue
		default:
			continue
		}

		l.mu.Lock()
		if l.packetsServed >= maxListenerTotalPackets {
			l.mu.Unlock()
			return
		}
		if l.runPackets >= maxPacketsPerRun {
			l.mu.Unlock()
			continue
		}
		l.mu.Unlock()

		resp, err := EncodeAckPacket(respBuf[:], hdr, ackType, ackFlags, time.Now().UnixNano(), n, l.token)
		if err != nil || len(resp) > n {
			continue
		}
		_, _ = l.conn.WriteToUDPAddrPort(resp, src)

		l.mu.Lock()
		l.packetsServed++
		l.runPackets++
		limitHit := l.packetsServed >= maxListenerTotalPackets
		l.mu.Unlock()
		if limitHit {
			return
		}
	}
}

func (l *Listener) runDownlink(ctx context.Context, dl *downlinkSession, dst netip.AddrPort, req DownlinkReq) {
	defer func() {
		dl.cancel()
		close(dl.done)
		l.dlWG.Done()
	}()

	durationMS := int(req.DurationMS)
	if durationMS < minDownlinkDurationMS {
		durationMS = minDownlinkDurationMS
	} else if durationMS > maxDownlinkDurationMS {
		durationMS = maxDownlinkDurationMS
	}
	bitrateMbps := int(req.BitrateMbps)
	if bitrateMbps < minBitrateMbps {
		bitrateMbps = minBitrateMbps
	} else if bitrateMbps > maxBitrateMbps {
		bitrateMbps = maxBitrateMbps
	}
	payloadBytes := int(req.PayloadBytes)
	if payloadBytes < minDownlinkPayload {
		payloadBytes = minDownlinkPayload
	} else if payloadBytes > mtuMaxPayload {
		payloadBytes = mtuMaxPayload
	}

	duration := time.Duration(durationMS) * time.Millisecond
	totalFrames := int(duration / frameInterval)
	if totalFrames < 1 {
		totalFrames = 1
	}
	basePktsPerFrame := computeBasePktsPerFrame(bitrateMbps, payloadBytes)

	txBuf := make([]byte, payloadBytes)
	var seq uint32
	var sentPackets uint32
	var framesSent uint32
	dlStart := time.Now()

	hbTimedOut := func() bool {
		return time.Now().UnixNano()-dl.lastHeartbeat.Load() > int64(downlinkHeartbeatTimeout)
	}

sendLoop:
	for frameID := 0; frameID < totalFrames; frameID++ {
		if ctx.Err() != nil || dl.replaced.Load() || dl.abortedByBye.Load() || hbTimedOut() {
			break
		}
		targetTime := dlStart.Add(time.Duration(frameID) * frameInterval)
		if wait := time.Until(targetTime); wait > 0 {
			if !sleepCtx(ctx, wait) {
				break
			}
			if hbTimedOut() {
				break
			}
		}

		pktsThisFrame := framePacketCount(frameID, basePktsPerFrame)
		batches := 1
		if pktsThisFrame >= microPaceThreshold {
			batches = microPaceBatches
		}
		framesSent++

		for b := 0; b < batches; b++ {
			if b > 0 {
				batchTarget := targetTime.Add(time.Duration(b) * microPaceInterval)
				if wait := time.Until(batchTarget); wait > 0 {
					if !sleepCtx(ctx, wait) {
						break sendLoop
					}
				}
			}
			if ctx.Err() != nil || dl.replaced.Load() || dl.abortedByBye.Load() || hbTimedOut() {
				break sendLoop
			}
			lo, hi := subBatchBounds(pktsThisFrame, b, batches)
			for pktIdx := lo; pktIdx < hi; pktIdx++ {
				if ctx.Err() != nil || dl.replaced.Load() || dl.abortedByBye.Load() || hbTimedOut() {
					break sendLoop
				}
				l.mu.Lock()
				if l.runPackets >= maxPacketsPerRun || l.packetsServed >= maxListenerTotalPackets {
					l.mu.Unlock()
					break sendLoop
				}
				l.runPackets++
				l.packetsServed++
				l.mu.Unlock()

				seq++
				pkt, err := EncodePacket(txBuf, Header{
					Type:               TypeDownlinkData,
					Seq:                seq,
					FrameMeta:          PackFrameMeta(uint16(frameID), uint16(pktIdx)),
					ClientSendUnixNano: time.Now().UnixNano(),
				}, payloadBytes, l.token)
				if err != nil {
					break sendLoop
				}
				_, _ = l.conn.WriteToUDPAddrPort(pkt, dst)
				sentPackets++
			}
		}
	}

	actualDurMS := uint32(time.Since(dlStart).Milliseconds())

	if !dl.replaced.Load() && !dl.abortedByBye.Load() && l.ctx.Err() == nil {
		var finBuf [DownlinkFinSize]byte
		fin := DownlinkFin{
			TotalSentPackets: sentPackets,
			TotalFrames:      framesSent,
			ActualDurationMS: actualDurMS,
		}
		for i := 0; i < 2; i++ {
			if i > 0 {
				if !sleepCtx(l.ctx, downlinkFinInterval) {
					break
				}
			}
			if dl.replaced.Load() || dl.abortedByBye.Load() || l.ctx.Err() != nil {
				break
			}
			seq++
			finPkt, err := EncodeDownlinkFin(finBuf[:], Header{
				Seq:                seq,
				ClientSendUnixNano: time.Now().UnixNano(),
			}, fin, l.token)
			if err != nil {
				break
			}
			_, _ = l.conn.WriteToUDPAddrPort(finPkt, dst)
			l.mu.Lock()
			l.packetsServed++
			l.mu.Unlock()
		}
	}

	var shouldExit bool
	l.mu.Lock()
	if l.activeDL == dl {
		l.activeDL = nil
	}
	if !dl.completed && !dl.replaced.Load() {
		dl.completed = true
		l.runsCompleted++
		l.lastDLRunCounted = true
		l.lastDLRunSrc = dl.src
	}
	shouldExit = l.once || l.runsCompleted >= l.maxRuns || l.packetsServed >= maxListenerTotalPackets
	l.mu.Unlock()

	if shouldExit {
		l.cancel()
	}
}

func waitDoneTimeout(ch <-chan struct{}, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-ch:
	case <-timer.C:
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return ctx.Err() == nil
	case <-ctx.Done():
		return false
	}
}

func computeBasePktsPerFrame(bitrateMbps, payloadBytes int) int {
	bytesPerFrame := float64(bitrateMbps) * 1_000_000.0 / 8.0 / 60.0
	base := int(math.Round(bytesPerFrame / float64(payloadBytes)))
	if base < 1 {
		base = 1
	}
	return base
}

func framePacketCount(frameID, basePktsPerFrame int) int {
	if frameID%30 == 0 {
		return int(math.Ceil(float64(basePktsPerFrame) * 1.6))
	}
	return basePktsPerFrame
}

func subBatchBounds(pktsThisFrame, batchIdx, batches int) (lo, hi int) {
	lo = batchIdx * pktsThisFrame / batches
	hi = (batchIdx + 1) * pktsThisFrame / batches
	return lo, hi
}

// PairingCodes 返回候选配对码的副本。
func (l *Listener) PairingCodes() []CandidateAddr {
	out := make([]CandidateAddr, len(l.candidates))
	copy(out, l.candidates)
	return out
}

// PrimaryCode 返回优先级最高的配对码；无候选地址时返回空字符串。
func (l *Listener) PrimaryCode() string {
	if len(l.candidates) == 0 {
		return ""
	}
	return l.candidates[0].Code
}

// Token 返回本次监听会话使用的认证令牌。
func (l *Listener) Token() string {
	return l.token
}

// BoundAddr 返回实际绑定的 UDP 地址副本。
func (l *Listener) BoundAddr() *net.UDPAddr {
	return cloneUDPAddr(l.boundAddr)
}

// ExpiresAt 返回监听会话自动过期关闭时间。
func (l *Listener) ExpiresAt() time.Time {
	return l.expiresAt
}

// Stats 返回服务端当前统计快照。
func (l *Listener) Stats() ListenerStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	return ListenerStats{
		PacketsServed: l.packetsServed,
		RunsCompleted: l.runsCompleted,
		Active:        l.active,
		DFEnforced:    l.dfEnforced,
	}
}

// Wait 阻塞直到监听结束，并返回异常终止错误（超时、主动关闭、Once 结束均返回 nil）。
func (l *Listener) Wait() error {
	<-l.done
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.serveErr
}

// Close 主动停止监听并等待后台循环退出。
func (l *Listener) Close() error {
	l.cancel()
	l.closeConn()
	<-l.done
	return nil
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	cp := *a
	if a.IP != nil {
		cp.IP = make(net.IP, len(a.IP))
		copy(cp.IP, a.IP)
	}
	return &cp
}
