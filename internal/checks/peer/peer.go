// Package peer 判断本机与同一校园网里另一台设备之间是否被隔离（AP 隔离 / 网关代答）。
//
// 负责任务：T05（见 docs/tasks/T05-check-peer.md）。
// 核心判据：先向对方发一个 UDP 包触发 ARP，再读邻居表——
// 对方 MAC == 网关 MAC（且对方不是网关本身）⇒ 网关在代答 ARP（proxy ARP），二层被隔离。
// 再用 TCP 探测常用端口区分"端口没开（RST，说明能到达）"和"完全不通（超时）"。
package peer

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// DefaultPorts 是默认探测的端口：远程桌面、SSH、文件共享、VNC。
var DefaultPorts = []int{3389, 22, 445, 5900}

// Config 是检查参数。
type Config struct {
	Target      netip.Addr
	Ports       []int         // 为空时用 DefaultPorts
	Profile     string        // 可选端口预设名，大小写不敏感；Ports 非空时以 Ports 为准
	DialTimeout time.Duration // 单个端口的 TCP 连接超时，默认 1.5s
}

// Check 实现 engine.Check。
type Check struct {
	cfg        Config
	pokeUDP    func(ctx context.Context, ip netip.Addr, wait time.Duration)
	probePorts func(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) []PortResult
}

// New 创建检查项。
func New(cfg Config) *Check {
	if len(cfg.Ports) == 0 {
		if cfg.Profile != "" {
			if ports, _, err := ResolveProfilePorts(cfg.Profile); err == nil {
				cfg.Ports = ports
			}
		}
		if len(cfg.Ports) == 0 {
			cfg.Ports = DefaultPorts
		}
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 1500 * time.Millisecond
	}
	return &Check{
		cfg:        cfg,
		pokeUDP:    defaultPokeUDP,
		probePorts: defaultProbeTCPPorts,
	}
}

func (*Check) ID() string    { return "peer" }
func (*Check) Title() string { return "设备隔离检测" }

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	Target         netip.Addr
	Ifaces         []platform.Interface
	IfacesErr      error
	DefaultRoute   platform.Route
	DefaultErr     error
	RouteTo        platform.Route
	RouteToErr     error
	TargetNeigh    platform.Neighbor
	TargetNeighErr error
	GatewayNeigh   platform.Neighbor
	GatewayErr     error
	Ports          []PortResult
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	target := c.cfg.Target.Unmap()
	f := Facts{Target: target}

	fam := platform.IPv4
	if target.IsValid() && target.Is6() {
		fam = platform.IPv6
	}
	var initWG sync.WaitGroup
	initWG.Add(2)
	go func() {
		defer initWG.Done()
		f.Ifaces, f.IfacesErr = env.Platform.Interfaces(ctx)
	}()
	go func() {
		defer initWG.Done()
		f.DefaultRoute, f.DefaultErr = env.Platform.DefaultRoute(ctx, fam)
	}()
	initWG.Wait()

	if f.IfacesErr != nil || isInvalidTarget(target, f.Ifaces) {
		return Analyze(c.cfg, f)
	}
	if f.DefaultErr == nil && f.DefaultRoute.Gateway.IsValid() && target == f.DefaultRoute.Gateway.Unmap() {
		return Analyze(c.cfg, f)
	}

	f.RouteTo, f.RouteToErr = env.Platform.RouteTo(ctx, target)
	if f.RouteToErr == nil && isProxyTunnelRoute(f.RouteTo, f.Ifaces) {
		// 流量被代理 TUN 劫持时，TUN 的本地 TCP 栈会代答 SYN 导致端口探测全假阳性，直接返回提醒。
		return Analyze(c.cfg, f)
	}

	_, meshRoute := nonTailscaleMeshRoute(f.RouteTo, f.Ifaces)
	isTS := isTailscaleTarget(target, f.Ifaces)
	_, sameSub := findSameSubnetPrefix(target, f.Ifaces)

	poke := c.pokeUDP
	if poke == nil {
		poke = defaultPokeUDP
	}
	probe := c.probePorts
	if probe == nil {
		probe = defaultProbeTCPPorts
	}

	// 仅同网段、非 Tailscale、非其他组网虚拟网卡的目标才做二层 ARP 隔离比对
	if !isTS && !meshRoute && sameSub {
		poke(ctx, target, 250*time.Millisecond)

		var neighWG sync.WaitGroup
		neighWG.Add(1)
		go func() {
			defer neighWG.Done()
			f.TargetNeigh, f.TargetNeighErr = env.Platform.Neighbor(ctx, target)
		}()
		if f.DefaultErr == nil && f.DefaultRoute.Gateway.IsValid() {
			gw := f.DefaultRoute.Gateway.Unmap()
			neighWG.Add(1)
			go func() {
				defer neighWG.Done()
				gwNeigh, gwErr := env.Platform.Neighbor(ctx, gw)
				if gwErr != nil || !netx.IsUsableMAC(gwNeigh.MAC) {
					poke(ctx, gw, 150*time.Millisecond)
					gwNeigh, gwErr = env.Platform.Neighbor(ctx, gw)
				}
				f.GatewayNeigh, f.GatewayErr = gwNeigh, gwErr
			}()
		}
		neighWG.Wait()
	}

	ports := c.cfg.Ports
	if len(ports) == 0 {
		ports = DefaultPorts
	}
	timeout := c.cfg.DialTimeout
	if timeout == 0 {
		timeout = 1500 * time.Millisecond
	}
	f.Ports = probe(ctx, target, ports, timeout)

	return Analyze(c.cfg, f)
}

// Analyze 纯函数根据事实输出诊断结论。规则见 docs/RULES.md 的 peer.* 条目。
func Analyze(cfg Config, f Facts) []finding.Finding {
	target := f.Target.Unmap()
	if f.IfacesErr != nil {
		return []finding.Finding{
			finding.New("peer.target_invalid", finding.Fail, "读取本机网卡信息失败，无法探测对方设备").
				WithEvidence("error", f.IfacesErr.Error()),
		}
	}

	// 1. 校验目标地址有效性
	if isInvalidTarget(target, f.Ifaces) {
		reason := "这个地址不是有效的对方设备 IP"
		if !target.IsValid() {
			reason = "没有提供有效的 IP 地址"
		} else if target.IsLoopback() {
			reason = "这是本机回环地址，测的是你自己的电脑"
		} else if isOwnIP(target, f.Ifaces) {
			reason = "这是你自己这台电脑的 IP，不是另一台设备的 IP"
		}
		return []finding.Finding{
			finding.New("peer.target_invalid", finding.Fail, "请输入另一台设备的 IP 地址").
				WithDetail("%s（%s）。请去你想连接的那台设备上查看它的 IP。", reason, target).
				WithFix("Windows 查看 IP：设置 → 网络和 Internet → WLAN/以太网 属性里的 IPv4 地址。",
					"iPad / iPhone 查看 IP：设置 → 无线局域网 → 点当前 Wi-Fi 右侧的 ⓘ 图标。",
					"macOS 查看 IP：按住 Option 点击顶部状态栏 Wi-Fi 图标。"),
		}
	}

	// 2. 目标是不是网关
	if f.DefaultErr == nil && f.DefaultRoute.Gateway.IsValid() && target == f.DefaultRoute.Gateway.Unmap() {
		return []finding.Finding{
			finding.New("peer.target_is_gateway", finding.Info,
				fmt.Sprintf("你输入的是学校路由器（网关）本身的地址 %s", target)).
				WithDetail("这不是另一台同学的电脑或你的 Windows 设备。请确认另一台设备上查到的 IP，不要填成“默认网关”。").
				WithEvidence("gateway_ip", target.String()),
		}
	}

	var out []finding.Finding

	// 3. 路由是否被代理 TUN 劫持
	if f.RouteToErr == nil && isProxyTunnelRoute(f.RouteTo, f.Ifaces) {
		label := f.RouteTo.Iface
		if it, ok := platform.FindInterface(f.Ifaces, f.RouteTo.Iface); ok {
			label = it.Label()
		}
		fnd := finding.New("peer.route_via_tunnel", finding.Warn,
			fmt.Sprintf("发往 %s 的流量被代理软件（%s）接管了", target, label)).
			WithDetail("去这台设备的包没有直接从校园网卡发出去，而是被本机的代理 TUN 虚拟网卡截走送去代理节点了。代理服务器在公网上，不可能连得进你宿舍里的设备。").
			WithFix("在 Clash Verge / Mihomo / sing-box 里开启「绕过局域网（Bypass LAN）」。",
				"如果对方也是学校网段，把校园网段（如 10.0.0.0/8）或 100.64.0.0/10 加入代理的「TUN 排除网段（route-exclude-address）」。").
			WithEvidence("route_iface", f.RouteTo.Iface)
		if f.RouteTo.Dst.IsValid() {
			fnd = fnd.WithEvidence("matched_route", f.RouteTo.Dst.String())
		}
		return []finding.Finding{fnd}
	}

	// 4. Tailscale 虚拟网目标
	if it, ok := nonTailscaleMeshRoute(f.RouteTo, f.Ifaces); f.RouteToErr == nil && ok {
		out = append(out, finding.New("peer.target_is_mesh", finding.Info,
			fmt.Sprintf("%s 走组网加密虚拟网卡（%s），跳过局域网 ARP 隔离检测", target, it.Label())).
			WithDetail("发往 %s 的流量从 %s 出去，说明目标在 ZeroTier / EasyTier / WireGuard 这类组网里。组网流量走加密隧道，不受学校局域网 ARP 隔离影响；下面继续帮你探测常用端口通不通。", target, it.Label()).
			WithEvidence("route_iface", f.RouteTo.Iface).
			WithEvidence("target", target.String()))
		out = append(out, analyzePorts(f.Ports, false, false)...)
		return out
	}

	// 5. Tailscale 虚拟网目标
	if isTailscaleTarget(target, f.Ifaces) {
		out = append(out, finding.New("peer.target_is_tailscale", finding.Info,
			fmt.Sprintf("%s 是 Tailscale 虚拟网地址，跳过局域网隔离检测", target)).
			WithDetail("Tailscale 流量走加密隧道，不受学校局域网 ARP 隔离逻辑判断；下面继续帮你探测常用端口通不通。").
			WithFix(fmt.Sprintf("想看这台设备是直连还是走中继，请运行 `tongle tailscale --ping`。")))
		out = append(out, analyzePorts(f.Ports, false, false)...)
		return out
	}

	// 6. 检查是否在同一网段
	localPfx, sameSub := findSameSubnetPrefix(target, f.Ifaces)
	if !sameSub {
		localSample := firstPhysicalPrefix(f.Ifaces)
		detail := fmt.Sprintf("对方地址 %s 和你的电脑（%s）不在同一个子网里。很多学校按宿舍楼、楼层或 Wi-Fi/有线划分不同网段，跨网段本来就要经过学校路由器转发，没法通过 ARP 判断是否被二层隔离。", target, localSample)
		out = append(out, finding.New("peer.not_same_subnet", finding.Info,
			"两台设备不在同一网段，跳过局域网 ARP 检测，直接测端口连通性").
			WithDetail("%s", detail).
			WithEvidence("target", target.String()).
			WithEvidence("local_subnet", localSample))
		out = append(out, analyzePorts(f.Ports, false, false)...)
		return out
	}

	// 7. 同网段二层 ARP 隔离判定
	l2Blocked := false
	hasOpenOrClosed := hasPortReachable(f.Ports)

	switch {
	case platform.IsNotImplemented(f.TargetNeighErr) || errors.Is(f.TargetNeighErr, platform.ErrUnsupported):
		out = append(out, finding.New("peer.neighbor_unsupported", finding.Skip, "当前系统暂不支持读取 ARP 邻居表"))
	case f.TargetNeighErr != nil || f.TargetNeigh.State == platform.NeighIncomplete || !netx.IsUsableMAC(f.TargetNeigh.MAC):
		l2Blocked = true
		fnd := finding.New("peer.arp_incomplete", finding.Fail,
			fmt.Sprintf("在同一个网段里找不到 %s（ARP 无人应答）", target)).
			WithDetail("虽然你和它看上去在同一个网段（%s），但发出局域网广播询问“谁是这个 IP”后没有任何回应。常见原因有三个：① 对方电脑没开机、休眠了或没连这个 Wi-Fi；② 校园 Wi-Fi 开了彻底的 AP 隔离，直接丢弃设备之间的 ARP 询问；③ IP 填错了。", localPfx.Masked()).
			WithFix("先确认对方设备亮屏在线，且连着同一个 Wi-Fi 名称（SSID）。",
				"如果确认在线且 IP 没错，基本就是学校 Wi-Fi 开了隔离，建议改用 Tailscale 组网连接（或双方插宿舍墙上网线试一次）。").
			WithEvidence("target_ip", target.String())
		if f.TargetNeighErr != nil {
			fnd = fnd.WithEvidence("neighbor_error", f.TargetNeighErr.Error())
		} else {
			fnd = fnd.WithEvidence("neighbor_state", string(f.TargetNeigh.State))
		}
		if len(f.Ports) > 0 && !hasOpenOrClosed {
			fnd = fnd.WithEvidence("ports", formatPortSummary(f.Ports))
		}
		out = append(out, fnd)
	case f.GatewayErr == nil && netx.IsUsableMAC(f.GatewayNeigh.MAC) && netx.SameMAC(f.TargetNeigh.MAC, f.GatewayNeigh.MAC):
		l2Blocked = true
		gwIP := ""
		if f.DefaultErr == nil && f.DefaultRoute.Gateway.IsValid() {
			gwIP = f.DefaultRoute.Gateway.String()
		}
		sev := finding.Fail
		title := "这个网络由网关代答 ARP（设备隔离），局域网没法直连"
		detail := fmt.Sprintf("虽然你和对方在同一个网段（%s），但系统问“%s 是谁”时，回答的硬件地址（MAC）居然和学校的网关路由器一模一样（都是 %s）。这叫网关 ARP 代答（Proxy ARP）：学校路由器把发给同网段其他设备的包全部截住并按隔离策略拦截，局域网直连行不通。网关会替同网段所有地址应答，因此这项检测无法确认对方是否在线；请在对方设备上核对 IP，或用 `tongle tailscale` 查看对方在线状态。",
			localPfx.Masked(), target, f.TargetNeigh.MAC)
		if hasOpenOrClosed {
			sev = finding.Warn
			title = "这个网络由网关代答 ARP，但部分端口可达（网关放行了三层转发）"
			detail = fmt.Sprintf("虽然你和对方在同一个网段（%s），但系统问“%s 是谁”时，回答的硬件地址（MAC）和学校网关一模一样（都是 %s）。这说明网关在做 ARP 代答（Proxy ARP），不过探测发现有端口收到了对方回应，说明网关放行了部分三层转发，可以直接尝试连接。",
				localPfx.Masked(), target, f.TargetNeigh.MAC)
		}
		fnd := finding.New("peer.proxy_arp", sev, title).
			WithDetail("%s", detail).
			WithFix("两台设备都安装 Tailscale 登录同一个账号，通过组网来互连（不依赖局域网二层直连）。",
				"如果宿舍墙上有网线口，有线网有时不像校园 Wi-Fi 那样做隔离，可以插网线后再测一次对比。").
			WithEvidence("target_mac", f.TargetNeigh.MAC.String()).
			WithEvidence("gateway_mac", f.GatewayNeigh.MAC.String())
		if gwIP != "" {
			fnd = fnd.WithEvidence("gateway_ip", gwIP)
		}
		if len(f.Ports) > 0 && !hasOpenOrClosed {
			fnd = fnd.WithEvidence("ports", formatPortSummary(f.Ports))
		}
		out = append(out, fnd)
	default:
		out = append(out, finding.New("peer.l2_ok", finding.OK,
			fmt.Sprintf("局域网二层互通正常，能直接找到 %s", target)).
			WithDetail("对方返回了它自己的硬件地址（与网关不同），说明校园网在这个网段里没有做设备隔离。").
			WithEvidence("target_mac", f.TargetNeigh.MAC.String()))
	}

	// 8. TCP 端口探测结论
	out = append(out, analyzePorts(f.Ports, !l2Blocked, l2Blocked)...)
	return out
}

func analyzePorts(ports []PortResult, l2OK bool, l2Blocked bool) []finding.Finding {
	if len(ports) == 0 {
		return nil
	}
	var openList, closedList []string
	for _, p := range ports {
		switch p.State {
		case PortOpen:
			openList = append(openList, fmt.Sprintf("%s（%d ms）", portLabel(p.Port), max1ms(p.RTT)))
		case PortClosed:
			closedList = append(closedList, portLabel(p.Port))
		}
	}

	if len(openList) > 0 {
		fnd := finding.New("peer.port_open", finding.OK,
			fmt.Sprintf("端口可达：开放了 %d 个常用服务端口", len(openList))).
			WithDetail("已开放：%s。说明网络连通和对方服务都没有问题，可以直接连。", strings.Join(openList, "、")).
			WithEvidence("ports", formatPortSummary(ports))
		out := []finding.Finding{fnd}
		return append(out, analyzeStreamPartial(ports)...)
	}

	if len(closedList) > 0 {
		out := []finding.Finding{
			finding.New("peer.port_closed", finding.Info, "网络包已经能到达对方电脑，但目标服务没开").
				WithDetail("收到对方系统返回的“拒绝连接（RST）”，这是一个好消息：说明学校网络和防火墙都没有把包吞掉，只是 %s 这几个服务目前没启动。", strings.Join(closedList, "、")).
				WithFix("如果你要连 Windows 远程桌面，请到对方电脑的「设置 → 系统 → 远程桌面」打开开关（仍建议只在 Tailscale 网卡放行）。").
				WithEvidence("ports", formatPortSummary(ports)),
		}
		return append(out, analyzeStreamPartial(ports)...)
	}

	// 全部超时
	if l2Blocked {
		// 前面已经报了 proxy_arp 或 arp_incomplete Fail，不再重复报端口超时告警
		return nil
	}

	title := "常用端口全部超时，多半被对方防火墙挡住了"
	detail := "局域网能找到对方（或网络路由正常），但发往 3389 / 22 等端口的请求全都石沉大海。最常见的原因是 Windows 把校园网识别成了「公用网络」，自带防火墙默认把所有入站连接默默丢掉了。"
	if !l2OK {
		title = "常用端口全部超时，可能被校园网隔离或对方防火墙拦住"
		detail = "发往对方常用端口的请求没有任何回应。跨网段情况下，既可能是学校防火墙拦掉了楼宇间互访，也可能是对方 Windows 防火墙处于「公用网络」拦截状态。"
	}
	out := []finding.Finding{
		finding.New("peer.port_filtered", finding.Warn, title).
			WithDetail("%s", detail).
			WithFix("安全提醒：千万不要把校园网改成「专用网络」或直接关掉防火墙对整个学校放行 3389（同校任何人扫端口都能撞你的密码）。",
				"推荐做法：用 Tailscale 组网，并在 Windows 防火墙里只对 Tailscale 虚拟网卡和 100.64.0.0/10 放行 3389（后续 v0.2 的 `tongle rdp harden` 会帮你一键配好）。").
			WithEvidence("ports", formatPortSummary(ports)),
	}
	return append(out, analyzeStreamPartial(ports)...)
}

// analyzeStreamPartial 诊断 Moonlight / Sunshine 的“能配对但一串流就黑屏”。
// 触发条件：至少一个 Sunshine 配对 / Web 端口开放，且本次探测了 48010，
// 但 48010 处于 timeout / closed 状态。
func analyzeStreamPartial(ports []PortResult) []finding.Finding {
	pairingOpen := false
	rtsp := PortResult{}
	hasRTSP := false
	for _, p := range ports {
		switch p.Port {
		case 47984, 47989, 47990:
			if p.State == PortOpen {
				pairingOpen = true
			}
		case 48010:
			hasRTSP = true
			rtsp = p
		}
	}
	if !pairingOpen || !hasRTSP || (rtsp.State != PortTimeout && rtsp.State != PortClosed) {
		return nil
	}
	return []finding.Finding{
		finding.New("peer.stream_partial", finding.Warn,
			"检测到 Sunshine 配对端口已通，但串流会话端口 48010 不可达").
			WithDetail("这是 Moonlight 最经典的“能搜到电脑或能配对，一点开始串流就卡死报错/黑屏”诱因——防火墙只放行了 Web/发现端口，拦住了 RTSP 48010（或音视频 UDP 47998–48000）。").
			WithFix("在被控端防火墙对组网虚拟网卡（Tailscale / EasyTier / ZeroTier）完整放行 Sunshine 端口组（TCP 47984, 47989, 47990, 48010 与 UDP 47998–48000, 48002, 48010）。",
				"若经组网隧道串流黑屏，把 Moonlight 客户端设置中的分辨率/码率适当调低或检查组网网卡 MTU（建议 1280–1380）。").
			WithEvidence("rtsp_48010", string(rtsp.State)),
	}
}

func isInvalidTarget(target netip.Addr, ifaces []platform.Interface) bool {
	if !target.IsValid() || target.IsLoopback() || target.IsMulticast() || target.IsUnspecified() {
		return true
	}
	if target.Is4() && target == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return true
	}
	if target.IsLinkLocalUnicast() && target.Zone() == "" && target.Is6() {
		return true
	}
	return isOwnIP(target, ifaces)
}

func isOwnIP(target netip.Addr, ifaces []platform.Interface) bool {
	for _, it := range ifaces {
		for _, a := range it.Addrs {
			if a.Addr().Unmap() == target {
				return true
			}
		}
	}
	return false
}

func isTailscaleTarget(target netip.Addr, ifaces []platform.Interface) bool {
	if !netx.InTailscaleRange(target) {
		return false
	}
	for _, it := range ifaces {
		if platform.IsTailscale(it) {
			return true
		}
	}
	return false
}

// isNonProxyMeshIface 判断网卡是不是合法的组网虚拟网卡
// （Tailscale / ZeroTier / EasyTier / WireGuard），并排除代理软件的 Fake-IP TUN。
func isNonProxyMeshIface(it platform.Interface) bool {
	if platform.IsTailscale(it) {
		return true
	}
	if platform.IsFakeIPTUN(it) {
		return false
	}
	text := strings.ToLower(it.Name + " " + it.DisplayName)
	for _, proxyName := range []string{"clash", "mihomo", "sing"} {
		if strings.Contains(text, proxyName) {
			return false
		}
	}
	for _, meshName := range []string{"tailscale", "zerotier", "easytier", "wireguard"} {
		if strings.Contains(text, meshName) {
			return true
		}
	}
	for _, name := range []string{strings.ToLower(it.Name), strings.ToLower(it.DisplayName)} {
		if name == "" {
			continue
		}
		for _, prefix := range []string{"zt", "easytier", "et_", "wg"} {
			if strings.HasPrefix(name, prefix) {
				return true
			}
		}
	}
	return false
}

// nonTailscaleMeshRoute 返回目标路由命中的非 Tailscale 组网网卡。
func nonTailscaleMeshRoute(rt platform.Route, ifaces []platform.Interface) (platform.Interface, bool) {
	it, ok := platform.FindInterface(ifaces, rt.Iface)
	if !ok || !isNonProxyMeshIface(it) {
		return platform.Interface{}, false
	}
	if platform.IsTailscale(it) || strings.Contains(strings.ToLower(it.Name+" "+it.DisplayName), "tailscale") {
		return platform.Interface{}, false
	}
	return it, true
}

func isProxyTunnelRoute(rt platform.Route, ifaces []platform.Interface) bool {
	if it, ok := platform.FindInterface(ifaces, rt.Iface); ok && isNonProxyMeshIface(it) {
		return false
	}
	if rt.Gateway.IsValid() && netx.Classify(rt.Gateway) == netx.ClassFakeIP {
		return true
	}
	if it, ok := platform.FindInterface(ifaces, rt.Iface); ok {
		if (it.Kind == platform.KindTunnel && !platform.IsTailscale(it)) || platform.IsFakeIPTUN(it) {
			return true
		}
	}
	return false
}

func findSameSubnetPrefix(target netip.Addr, ifaces []platform.Interface) (netip.Prefix, bool) {
	for _, it := range ifaces {
		if !it.Up || !it.Kind.Physical() {
			continue
		}
		for _, p := range it.Addrs {
			if p.Addr().Is4() != target.Is4() {
				continue
			}
			if netx.Classify(p.Addr()) == netx.ClassLinkLocal {
				continue
			}
			if netx.SameSubnet(p, target) {
				return p, true
			}
		}
	}
	return netip.Prefix{}, false
}

func firstPhysicalPrefix(ifaces []platform.Interface) string {
	for _, it := range ifaces {
		if !it.Up || !it.Kind.Physical() {
			continue
		}
		for _, p := range it.Addrs {
			c := netx.Classify(p.Addr())
			if c != netx.ClassLinkLocal && c != netx.ClassLoopback && c != netx.ClassInvalid {
				return p.String()
			}
		}
	}
	return "未知网段"
}

func hasPortReachable(ports []PortResult) bool {
	for _, p := range ports {
		if p.State == PortOpen || p.State == PortClosed {
			return true
		}
	}
	return false
}

func formatPortSummary(ports []PortResult) string {
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, fmt.Sprintf("%d:%s", p.Port, p.State))
	}
	return strings.Join(parts, ", ")
}

func max1ms(d time.Duration) int64 {
	ms := d.Milliseconds()
	if ms == 0 && d > 0 {
		return 1
	}
	return ms
}
