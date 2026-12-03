// Package nat 用 STUN 判断 UDP 是否通、NAT 是"容易打洞"还是"难打洞"。
//
// 负责任务：T04（见 docs/tasks/T04-check-nat.md）。
// 核心算法：用【同一个】UDP socket 向 ≥2 个不同 IP 的 STUN 服务器发 Binding 请求，
// 比较映射出来的公网端口和出口 IP 是否一致。
package nat

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// DefaultServers 是默认 STUN 服务器（需在国内校园网可达）。
// 每次运行会联网访问这些地址，README 的“联网说明”同步列出。
var DefaultServers = []string{
	"stun.miwifi.com:3478",
	"stun.chat.bilibili.com:3478",
	"stun.qq.com:3478",
	"stun.cloudflare.com:3478",
}

// Config 是检查参数。
type Config struct {
	Servers []string      // 为空时用 DefaultServers
	Timeout time.Duration // 单个服务器的等待时间，默认 2s
}

// Check 实现 engine.Check。
type Check struct {
	cfg        Config
	prober     Prober
	resolveIP4 func(ctx context.Context, host string) (netip.Addr, error)
}

// New 创建检查项。
func New(cfg Config) *Check {
	if len(cfg.Servers) == 0 {
		cfg.Servers = DefaultServers
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	return &Check{
		cfg:        cfg,
		prober:     udpProber{},
		resolveIP4: defaultResolveIP4,
	}
}

func (*Check) ID() string    { return "nat" }
func (*Check) Title() string { return "NAT 与 UDP" }

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	ViaProxy      bool
	ProxyIface    string
	ProxyDetail   string
	ResolvedCount int
	FailedHosts   []string
	Samples       []Sample
	LocalIPv4s    []netip.Addr
	ProbeErr      string
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	var f Facts

	ifaces, ifErr := env.Platform.Interfaces(ctx)
	if ifErr == nil {
		for _, it := range ifaces {
			if !it.Up || !it.Kind.Physical() {
				continue
			}
			for _, a := range it.Addrs {
				addr := a.Addr().Unmap()
				if addr.Is4() && netx.Classify(addr) != netx.ClassLinkLocal {
					f.LocalIPv4s = append(f.LocalIPv4s, addr)
				}
			}
		}
	}

	resolve := c.resolveIP4
	if resolve == nil {
		resolve = defaultResolveIP4
	}
	prober := c.prober
	if prober == nil {
		prober = udpProber{}
	}

	seenIP := make(map[netip.Addr]bool)
	var targets []Target

	for _, raw := range c.cfg.Servers {
		host, port := splitServerPort(raw)
		if host == "" {
			continue
		}
		ip, err := resolve(ctx, host)
		if err != nil {
			f.FailedHosts = append(f.FailedHosts, host)
			continue
		}
		ip = ip.Unmap()
		if netx.Classify(ip) == netx.ClassFakeIP {
			f.ViaProxy = true
			f.ProxyDetail = fmt.Sprintf("STUN 域名 %s 被解析成了代理 fake-ip 地址 %s", host, ip)
			return Analyze(f)
		}
		f.ResolvedCount++
		if !seenIP[ip] {
			seenIP[ip] = true
			targets = append(targets, Target{Host: host, Port: port, IP: ip})
		}
	}

	if len(targets) == 0 {
		return Analyze(f)
	}

	// 代理污染预检：查系统实际出口网卡是不是代理 TUN。
	for _, tgt := range targets {
		rt, rerr := env.Platform.RouteTo(ctx, tgt.IP)
		if rerr != nil {
			break // ErrNotImplemented / ErrUnsupported / 无路由等，不阻塞实测
		}
		if iface, ok := platform.FindInterface(ifaces, rt.Iface); ok {
			if (iface.Kind == platform.KindTunnel && !platform.IsTailscale(iface)) || platform.IsFakeIPTUN(iface) {
				f.ViaProxy = true
				f.ProxyIface = iface.Label()
				f.ProxyDetail = fmt.Sprintf("发往 %s（%s）的流量当前走代理网卡 %s（匹配网段 %s）", tgt.Host, tgt.IP, iface.Label(), rt.Dst)
				return Analyze(f)
			}
		} else if rt.Gateway.IsValid() && netx.Classify(rt.Gateway) == netx.ClassFakeIP {
			f.ViaProxy = true
			f.ProxyIface = rt.Iface
			f.ProxyDetail = fmt.Sprintf("发往 %s（%s）的流量网关指向代理 fake-ip %s（网卡 %s）", tgt.Host, tgt.IP, rt.Gateway, rt.Iface)
			return Analyze(f)
		}
		break // 第一个公网 IP 的路由即足够代表公网出口
	}

	samples, perr := prober.Probe(ctx, targets, c.cfg.Timeout)
	f.Samples = samples
	if perr != nil {
		f.ProbeErr = perr.Error()
	}
	return Analyze(f)
}

// Analyze 纯函数根据 STUN 探测事实给出结论。规则见 docs/RULES.md 的 nat.* 条目。
func Analyze(f Facts) []finding.Finding {
	if f.ViaProxy {
		fnd := finding.New("nat.via_proxy", finding.Warn, "当前开了代理 TUN 模式，NAT 探测结果无效，已跳过").
			WithDetail("%s。如果现在发 STUN 测试包，测出来的是代理服务器的公网出口，而不是学校网络的真实 NAT 类型。", nonEmpty(f.ProxyDetail, "发往公网 STUN 服务器的流量走的是代理虚拟网卡")).
			WithFix("想测校园网真实的 UDP 和打洞情况，请先临时关闭 Clash / sing-box 的 TUN 模式再跑一次。",
				"想看代理和 Tailscale 会不会打架，可看下面的“代理冲突”一节（或运行 tongle proxy-check）。")
		if f.ProxyIface != "" {
			fnd = fnd.WithEvidence("proxy_iface", f.ProxyIface)
		}
		return []finding.Finding{fnd}
	}

	if f.ResolvedCount == 0 {
		fnd := finding.New("nat.dns_failed", finding.Warn, "所有 STUN 服务器域名都解析失败").
			WithDetail("连不上 DNS 时无法测试 UDP 打洞能力。如果你刚连上校园网，多半是还没打开浏览器完成校园网账号登录。").
			WithFix("确认已经完成校园网网页认证并能正常打开网页后，再运行一次 tongle。")
		if len(f.FailedHosts) > 0 {
			fnd = fnd.WithEvidence("failed_hosts", strings.Join(f.FailedHosts, ", "))
		}
		return []finding.Finding{fnd}
	}

	if len(f.Samples) == 0 {
		fnd := finding.New("nat.udp_blocked", finding.Fail, "UDP 出站不通，组网只能走中继").
			WithDetail("已经解析出 STUN 服务器地址，但发出去的 UDP 探测包全都石沉大海。说明学校网络或本机防火墙挡掉了外发 UDP，P2P 打洞建立不起来，Tailscale 会改走 HTTPS 中继，延迟会偏高。").
			WithFix("如果现在连的是校园 Wi-Fi，可以插网线试一次（不少学校有线网允许 UDP）。",
				"如果学校策略本身就封了 UDP，这是校园网限制（tongle 不提供绕过方法），建议在支持 IPv6 时优先用 IPv6 直连，或接受官方/合规中继。")
		if f.ProbeErr != "" {
			fnd = fnd.WithEvidence("probe_error", f.ProbeErr)
		}
		if len(f.FailedHosts) > 0 {
			fnd = fnd.WithEvidence("dns_failed", strings.Join(f.FailedHosts, ", "))
		}
		return []finding.Finding{fnd}
	}

	// 检查是不是直连公网 IPv4（无 NAT）
	for _, s := range f.Samples {
		mappedIP := s.Mapped.Addr().Unmap()
		for _, local := range f.LocalIPv4s {
			if mappedIP == local.Unmap() {
				fnd := finding.New("nat.no_nat", finding.OK, "你有公网 IPv4 地址（无 NAT），直连条件极佳").
					WithDetail("你的本机网卡 IP 和公网看到的完全一致，不需要打洞就能和别的设备直接连通。").
					WithEvidence("public_ipv4", mappedIP.String())
				return []finding.Finding{attachSampleEvidence(fnd, f.Samples)}
			}
		}
	}

	if len(f.Samples) == 1 {
		s := f.Samples[0]
		fnd := finding.New("nat.single_server", finding.Info, "UDP 是通的，但只有 1 台服务器有回应").
			WithDetail("拿到了公网映射地址 %s，可以确定 UDP 没被封，但只有 1 个样本没法判断多次连接时端口会不会变。", s.Mapped).
			WithFix("可以加 --stun 多指定几个国内 STUN 服务器（如 stun.miwifi.com:3478,stun.chat.bilibili.com:3478）再试一次。")
		return []finding.Finding{attachSampleEvidence(fnd, f.Samples)}
	}

	// 比较 ≥2 个样本的 MappedAddr（IP + Port）是否完全一致
	first := f.Samples[0].Mapped
	ipChanged := false
	portChanged := false
	for _, s := range f.Samples[1:] {
		if s.Mapped.Addr() != first.Addr() {
			ipChanged = true
		}
		if s.Mapped.Port() != first.Port() {
			portChanged = true
		}
	}

	if !ipChanged && !portChanged {
		fnd := finding.New("nat.easy", finding.OK, "UDP 畅通，NAT 容易打洞").
			WithDetail("同一个本地端口向 %d 台不同的服务器发包，分配到的公网端口始终一致（%s）。只要对方网络不是特别严格，Tailscale 等组网工具大概率能直接打洞直连，不用绕中继。", len(f.Samples), first)
		return []finding.Finding{attachSampleEvidence(fnd, f.Samples)}
	}

	reason := "每次连接公网端口都在变（对称型 NAT）"
	if ipChanged && portChanged {
		reason = "公网出口 IP 和端口都在变（校园网多出口 IP 池 + 对称型 NAT）"
	} else if ipChanged {
		reason = "每次连接的公网出口 IP 都在变（校园网多出口 NAT 池）"
	}
	fnd := finding.New("nat.hard", finding.Warn, "UDP 能通，但学校 NAT 比较难打洞").
		WithDetail("测到 %s。如果另一台设备在家里或普通宽带下，还有机会由对方打通；但如果两台都在学校或用手机热点，大概率会走中继，延迟偏高。", reason).
		WithFix("如果双方都有公网 IPv6，Tailscale 可以直接走 IPv6 连通，不受 IPv4 难打洞影响。",
			"宿舍有网线口的话可以插网线再跑一次对比。",
			"如果走官方中继太卡且你有自己的云主机，可以考虑按官方教程部署合规的私有 DERP 中继。")
	return []finding.Finding{attachSampleEvidence(fnd, f.Samples)}
}

func attachSampleEvidence(fnd finding.Finding, samples []Sample) finding.Finding {
	for _, s := range samples {
		ms := s.RTT.Milliseconds()
		if ms == 0 && s.RTT > 0 {
			ms = 1
		}
		host := nonEmpty(s.Target.Host, s.Target.IP.String())
		key := host
		if !strings.HasPrefix(strings.ToLower(host), "stun.") {
			key = "stun." + host
		}
		fnd = fnd.WithEvidence(key, fmt.Sprintf("%s (%d ms)", s.Mapped, ms))
	}
	return fnd
}

func defaultResolveIP4(ctx context.Context, host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		return a, nil
	}
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIP(dctx, "ip4", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			a = a.Unmap()
			if a.Is4() {
				return a, nil
			}
		}
	}
	return netip.Addr{}, fmt.Errorf("未找到 %s 的 IPv4 地址", host)
}

func splitServerPort(raw string) (string, int) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", 0
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		port, perr := strconv.Atoi(p)
		if perr == nil && port > 0 {
			return h, port
		}
		return h, 3478
	}
	return raw, 3478
}

func nonEmpty(s, fallback string) string {
	if s != "" {
		return s
	}
	return fallback
}
