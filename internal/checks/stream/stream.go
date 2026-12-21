// Package stream 检查本机是否正在充当远控 / 串流宿主，并审计暴露面。
//
// 本检查 100% 只读：只向 127.0.0.1 发起 TCP 连接探测，不监听任何端口
// （Windows 上监听端口会触发系统防火墙授权弹窗），也不需要管理员权限。
package stream

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// HostPorts 是本机远控 / 串流宿主需要关注的端口。
var HostPorts = []int{3389, 47984, 47989, 47990, 48010, 21118, 5900, 22}

const localProbeTimeout = 120 * time.Millisecond

// Check 实现 engine.Check。
type Check struct {
	probeLocal func(ctx context.Context, ports []int) map[int]bool
}

// New 创建检查项。
func New() *Check { return &Check{probeLocal: defaultProbeLocal} }

func (*Check) ID() string    { return "stream" }
func (*Check) Title() string { return "远控与串流宿主" }

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	OS        string
	Ifaces    []platform.Interface
	IfacesErr error
	OpenPorts map[int]bool
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	f := Facts{OS: runtime.GOOS}
	if env != nil && env.Platform != nil {
		f.Ifaces, f.IfacesErr = env.Platform.Interfaces(ctx)
	}
	probe := c.probeLocal
	if probe == nil {
		probe = defaultProbeLocal
	}
	f.OpenPorts = probe(ctx, append([]int(nil), HostPorts...))
	return Analyze(f)
}

// defaultProbeLocal 只读地探测本机回环端口。严禁改成监听端口类 API：
// 在 Windows 上监听端口会触发防火墙授权弹窗。
func defaultProbeLocal(ctx context.Context, ports []int) map[int]bool {
	out := make(map[int]bool, len(ports))
	if len(ports) == 0 {
		return out
	}
	open := make([]bool, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(idx, p int) {
			defer wg.Done()
			addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(p))
			d := net.Dialer{Timeout: localProbeTimeout}
			conn, err := d.DialContext(ctx, "tcp", addr)
			if err != nil {
				return
			}
			_ = conn.Close()
			open[idx] = true
		}(i, port)
	}
	wg.Wait()
	for i, port := range ports {
		if open[i] {
			out[port] = true
		}
	}
	return out
}

// Analyze 是纯函数：根据事实输出诊断结论。
func Analyze(f Facts) []finding.Finding {
	if f.IfacesErr != nil {
		return []finding.Finding{
			finding.New("stream.iface_error", finding.Warn,
				"读取本机网卡信息失败，暂时无法判断组网保护状态").
				WithDetail("tongle 没能读到这台电脑的网卡列表，因此无法确认远控 / 串流服务是否只对组网虚拟网卡开放。端口探测结果仍然可用。").
				WithFix("请重新运行一次 `tongle diagnose` 再试。").
				WithFix("如果仍然失败，请把下面的完整报错贴到项目 Issue，方便我们排查。").
				WithEvidence("error", f.IfacesErr.Error()),
		}
	}

	open := func(port int) bool { return f.OpenPorts[port] }

	var out []finding.Finding

	sunshinePorts := []int{47984, 47989, 47990, 48010}
	sunshineOpen := openAny(open, sunshinePorts)
	if sunshineOpen {
		coreReady := open(47989) || open(47984)
		sessionReady := open(48010)
		if coreReady && sessionReady {
			out = append(out, finding.New("stream.sunshine_ready", finding.OK,
				"本机已启动 Sunshine / Apollo 串流服务").
				WithDetail("检测到本机正在监听串流相关端口：%s。异地串流时请确保防火墙放行 UDP 47998–48000 音视频流端口；如果走 Tailscale / EasyTier 等组网隧道出现花屏或黑屏，可以把 Moonlight 码率控制在隧道实际带宽内，并留意组网网卡的 MTU。",
					joinPorts(openPorts(open, sunshinePorts))).
				WithEvidence("open_ports", joinPorts(openPorts(open, sunshinePorts))))
		} else {
			out = append(out, finding.New("stream.sunshine_partial", finding.Warn,
				"检测到 Sunshine 控制台在线，但串流会话端口 48010 未就绪").
				WithDetail("本机已监听 %s，但没有检测到 TCP 48010（Moonlight RTSP 串流会话入口）。这通常是 Sunshine 服务没有完全启动、虚拟显示器异常，或 48010 被防火墙 / 安全软件拦截。",
					joinPorts(openPorts(open, sunshinePorts))).
				WithFix("检查 Sunshine 服务是否正在运行；如果刚更新过虚拟显示器或显卡驱动，请重启 Sunshine 服务后再重测。").
				WithFix("在防火墙中放行 TCP 48010 与 UDP 47998–48000、48002、48010，并确认规则只对组网虚拟网卡生效。").
				WithEvidence("open_ports", joinPorts(openPorts(open, sunshinePorts))))
		}
	}

	if open(3389) {
		fnd := finding.New("stream.rdp_ready", finding.OK,
			"本机已开启远程桌面服务（TCP 3389）").
			WithDetail("本机正在监听 TCP 3389。高分屏或跨网络远控时，建议同时保持 UDP 3389（RDP Shortpath）畅通，并在系统远程桌面设置中开启网络级身份验证（NLA），既更流畅也更安全。").
			WithEvidence("rdp_port", "3389")
		if f.OS != "" {
			fnd = fnd.WithEvidence("os", f.OS)
		}
		out = append(out, fnd)
	}

	var otherPorts []int
	for _, p := range []int{22, 5900, 21118} {
		if open(p) {
			otherPorts = append(otherPorts, p)
		}
	}
	if len(otherPorts) > 0 {
		out = append(out, finding.New("stream.other_host", finding.Info,
			"本机还开启了其他远控 / 开发服务").
			WithDetail("检测到本机已就绪的服务：%s。如果只是自己使用，建议确认这些端口只对回环地址或组网虚拟网卡开放。",
				joinServiceNames(otherPorts)).
			WithEvidence("open_ports", joinPorts(otherPorts)))
	}

	highSensitive := sunshineOpen || open(3389) || open(5900)
	if highSensitive {
		mesh := collectMeshAddrs(f.Ifaces)
		if len(mesh) > 0 {
			addrLines := formatMeshAddrs(mesh)
			out = append(out, finding.New("stream.mesh_protected", finding.OK,
				"远控/串流宿主已具备组网专属通道").
				WithDetail("检测到本机已接入组网虚拟网卡，可直接在 Moonlight / 远程桌面客户端里填写这些虚拟组网地址：\n%s\n\n建议在系统防火墙里把 3389、Sunshine 端口组的入站规则仅绑定到组网虚拟网卡，不要对公用 Wi-Fi 或校园网物理网卡全开，避免同网设备扫描。",
					strings.Join(addrLines, "\n")).
				WithEvidence("mesh_addrs", strings.Join(addrLines, ", ")))
		} else if hasActivePhysical(f.Ifaces) {
			out = append(out, finding.New("stream.exposure_notice", finding.Warn,
				"本机已开启远控/串流服务，但尚未启用虚拟组网保护").
				WithDetail("这台电脑正在提供远程桌面 / 串流服务，但没有检测到已启用的 Tailscale、EasyTier、ZeroTier 或 WireGuard 组网虚拟网卡。在校园网、合租网或公共 Wi-Fi 下直接暴露 3389 / Sunshine 端口，容易被同网设备扫描探测；如果 Wi-Fi 还开启了 AP 隔离，其他设备也可能根本连不上。").
				WithFix("安装并登录 Tailscale / EasyTier / ZeroTier，让这台被控主机和客户端加入同一个虚拟组网。").
				WithFix("在系统防火墙里把 3389、Sunshine 端口组的入站规则限定在组网虚拟网卡上，不要对校园网物理网卡全开。").
				WithEvidence("host_ports", joinPorts(openPorts(open, HostPorts))))
		}
	}

	if !openAny(open, HostPorts) {
		out = append(out, finding.New("stream.client_mode", finding.Info,
			"本机当前未开启 Sunshine 或远程桌面宿主服务（作为控制端无需开启）").
			WithDetail("如果这台电脑只是用来连接别人的电脑，这个状态完全正常。如果你想把它当作被控主机，请先启动 Sunshine，或在系统设置里开启远程桌面（Windows：设置 → 系统 → 远程桌面），然后重新运行 tongle。"))
	}

	return out
}

func openAny(open func(int) bool, ports []int) bool {
	for _, p := range ports {
		if open(p) {
			return true
		}
	}
	return false
}

func openPorts(open func(int) bool, ports []int) []int {
	var out []int
	for _, p := range ports {
		if open(p) {
			out = append(out, p)
		}
	}
	return out
}

func joinPorts(ports []int) string {
	if len(ports) == 0 {
		return "无"
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		parts = append(parts, strconv.Itoa(p))
	}
	return strings.Join(parts, ", ")
}

func joinServiceNames(ports []int) string {
	names := map[int]string{
		22:    "SSH（22）",
		5900:  "VNC / 屏幕共享（5900）",
		21118: "RustDesk Web 客户端（21118）",
	}
	parts := make([]string, 0, len(ports))
	for _, p := range ports {
		if n, ok := names[p]; ok {
			parts = append(parts, n)
			continue
		}
		parts = append(parts, fmt.Sprintf("%d", p))
	}
	return strings.Join(parts, "、")
}

// meshEndpoint 是一块组网虚拟网卡上的一个虚拟地址。
type meshEndpoint struct {
	iface string
	addr  netip.Addr
}

// isMeshIface 判断网卡是否为已启用的组网虚拟网卡，排除代理软件的 Fake-IP TUN。
func isMeshIface(it platform.Interface) bool {
	if platform.IsFakeIPTUN(it) {
		return false
	}
	text := strings.ToLower(it.Name + " " + it.DisplayName)
	for _, proxyName := range []string{"clash", "mihomo", "sing"} {
		if strings.Contains(text, proxyName) {
			return false
		}
	}
	if platform.IsTailscale(it) || strings.Contains(text, "tailscale") {
		return true
	}
	for _, meshName := range []string{"zerotier", "easytier", "wireguard"} {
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

// meshIfaceLabel 返回给用户看的网卡类型名，例如 "Tailscale"。
func meshIfaceLabel(it platform.Interface) string {
	if it.DisplayName != "" && it.DisplayName != it.Name {
		return it.DisplayName
	}
	name := strings.ToLower(it.Name)
	switch {
	case platform.IsTailscale(it) || strings.Contains(name, "tailscale"):
		return "Tailscale"
	case strings.Contains(name, "easytier") || strings.HasPrefix(name, "et_"):
		return "EasyTier"
	case strings.Contains(name, "zerotier") || strings.HasPrefix(name, "zt"):
		return "ZeroTier"
	case strings.Contains(name, "wireguard") || strings.HasPrefix(name, "wg"):
		return "WireGuard"
	}
	if it.DisplayName != "" {
		return it.DisplayName
	}
	return it.Name
}

// collectMeshAddrs 提取已启用组网网卡上的虚拟 IPv4 地址。
func collectMeshAddrs(ifaces []platform.Interface) []meshEndpoint {
	var out []meshEndpoint
	for _, it := range ifaces {
		if !it.Up || !isMeshIface(it) {
			continue
		}
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if !a.Is4() {
				continue
			}
			switch netx.Classify(a) {
			case netx.ClassInvalid, netx.ClassLoopback, netx.ClassLinkLocal, netx.ClassFakeIP:
				continue
			}
			out = append(out, meshEndpoint{iface: meshIfaceLabel(it), addr: a})
		}
	}
	return out
}

func formatMeshAddrs(eps []meshEndpoint) []string {
	out := make([]string, 0, len(eps))
	for _, e := range eps {
		out = append(out, fmt.Sprintf("%s: %s", e.iface, e.addr))
	}
	return out
}

// hasActivePhysical 判断本机是否连接在已启用、有可用地址的物理网卡上。
func hasActivePhysical(ifaces []platform.Interface) bool {
	for _, it := range ifaces {
		if !it.Up || !it.Kind.Physical() {
			continue
		}
		for _, p := range it.Addrs {
			switch netx.Classify(p.Addr()) {
			case netx.ClassInvalid, netx.ClassLoopback, netx.ClassLinkLocal:
				continue
			}
			return true
		}
	}
	return false
}
