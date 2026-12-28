package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

const (
	defaultListenTTL   = 90 * time.Second
	maxListenTTL       = 5 * time.Minute
	defaultMaxRuns     = 5
	maxListenerPackets = 15000
	maxUDPPacketBuf    = 65535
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
	conn       *net.UDPConn
	boundAddr  *net.UDPAddr
	token      string
	candidates []CandidateAddr
	expiresAt  time.Time
	once       bool
	maxRuns    int
	dfEnforced bool

	guardActive  bool
	meshPrefixes []netip.Prefix

	ctx       context.Context
	cancel    context.CancelFunc
	closeOnce sync.Once
	done      chan struct{}

	mu            sync.Mutex
	packetsServed uint64
	runsCompleted int
	active        bool
	serveErr      error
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
		l.mu.Lock()
		l.active = false
		l.mu.Unlock()
		close(l.done)
	}()

	buf := make([]byte, maxUDPPacketBuf)
	var respBuf [AckFullSize]byte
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

		var ackType uint8
		switch hdr.Type {
		case TypeHello:
			ackType = TypeHelloAck
		case TypeMTUProbe:
			ackType = TypeMTUAck
		case TypeBurst:
			ackType = TypeBurstAck
		case TypeBye:
			l.mu.Lock()
			l.packetsServed++
			l.runsCompleted++
			done := l.once || l.runsCompleted >= l.maxRuns || l.packetsServed >= maxListenerPackets
			l.mu.Unlock()
			if done {
				return
			}
			continue
		default:
			continue
		}

		resp, err := EncodeAckPacket(respBuf[:], hdr, ackType, ackFlags, time.Now().UnixNano(), n, l.token)
		if err != nil || len(resp) > n {
			continue
		}
		_, _ = l.conn.WriteToUDPAddrPort(resp, src)

		l.mu.Lock()
		l.packetsServed++
		limitHit := l.packetsServed >= maxListenerPackets
		l.mu.Unlock()
		if limitHit {
			return
		}
	}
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
