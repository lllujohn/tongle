package platform

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/sysexec"
)

// listInterfaces 用 Go 标准库列出网卡（跨平台），Kind 只按名字粗略猜测。
// 各平台实现应在此基础上补充 Kind/DisplayName（例如 macOS 用 networksetup 区分 Wi-Fi 和有线）。
func listInterfaces() ([]Interface, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(ifs))
	for _, ni := range ifs {
		it := Interface{
			Name:  ni.Name,
			Index: ni.Index,
			MAC:   ni.HardwareAddr,
			Up:    ni.Flags&net.FlagUp != 0,
		}
		addrs, _ := ni.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipn.IP)
			if !ok {
				continue
			}
			ones, _ := ipn.Mask.Size()
			ip = ip.Unmap()
			if ip.Is4() && ones > 32 {
				ones -= 96
			}
			it.Addrs = append(it.Addrs, netip.PrefixFrom(ip, ones))
		}
		it.Kind = GuessKind(ni.Name, ni.Flags&net.FlagLoopback != 0, it.Addrs)
		out = append(out, it)
	}
	return out, nil
}

var (
	tunnelPrefixes = []string{
		"utun", "tun", "tap", "wg", "ipsec", "ppp", "feth", "zt",
		"tailscale", "wintun", "clash", "meta", "mihomo", "sing-box", "singbox",
		"wireguard", "zerotier", "openvpn", "easytier", "v2ray", "xray",
	}
	wifiPrefixes     = []string{"wlan", "wi-fi", "wifi", "wl", "无线"}
	ethernetPrefixes = []string{"eth", "以太网", "ethernet", "enp", "eno"}
	virtualPrefixes  = []string{"awdl", "llw", "bridge", "anpi", "ap", "gif", "stf", "vmnet", "vboxnet", "vethernet", "docker", "veth", "bluetooth", "蓝牙"}
)

// GuessKind 按网卡名和地址粗略判断类型。各平台实现可以覆盖结果。
func GuessKind(name string, loopback bool, addrs []netip.Prefix) IfKind {
	if loopback {
		return KindLoopback
	}
	n := strings.ToLower(name)
	for _, a := range addrs {
		if netx.Classify(a.Addr()) == netx.ClassFakeIP || netx.TailscaleV6.Contains(a.Addr()) {
			return KindTunnel
		}
	}
	has := func(ps []string) bool {
		for _, p := range ps {
			if strings.HasPrefix(n, p) {
				return true
			}
		}
		return false
	}
	switch {
	case has(tunnelPrefixes):
		return KindTunnel
	case has(virtualPrefixes):
		return KindVirtual
	case has(wifiPrefixes):
		return KindWiFi
	case has(ethernetPrefixes):
		return KindEthernet
	default:
		// macOS 的 en0/en1 可能是 Wi-Fi 也可能是有线，由 darwin 平台层用 networksetup 细分。
		return KindUnknown
	}
}

// IsTailscale 判断网卡是不是 Tailscale 的隧道网卡。
func IsTailscale(i Interface) bool {
	if i.Kind != KindTunnel {
		return false
	}
	if strings.Contains(strings.ToLower(i.Name+i.DisplayName), "tailscale") {
		return true
	}
	for _, a := range i.Addrs {
		if netx.InTailscaleRange(a.Addr()) {
			return true
		}
	}
	return false
}

// IsFakeIPTUN 判断网卡是不是带 fake-ip 地址的代理 TUN（Clash/mihomo/sing-box 默认配置）。
func IsFakeIPTUN(i Interface) bool {
	for _, a := range i.Addrs {
		if netx.Classify(a.Addr()) == netx.ClassFakeIP {
			return true
		}
	}
	return false
}

// MeshKind 是虚拟组网（多机互联）工具的类型。
type MeshKind string

const (
	MeshNone      MeshKind = ""
	MeshTailscale MeshKind = "tailscale"
	MeshZeroTier  MeshKind = "zerotier"
	MeshEasyTier  MeshKind = "easytier"
	MeshWireGuard MeshKind = "wireguard"
)

// DetectMesh 判断网卡是不是某种虚拟组网隧道。
//
// 注意：带 198.18.0.0/15 的一定是代理 TUN（Clash/mihomo/sing-box 的 fake-ip），
// 必须在匹配 ZeroTier/WireGuard 等关键字之前排除，绝不误判成组网网卡。
func DetectMesh(i Interface) MeshKind {
	if IsTailscale(i) {
		return MeshTailscale
	}
	if IsFakeIPTUN(i) {
		return MeshNone
	}

	low := strings.ToLower(i.Name + " " + i.DisplayName)
	lowName := strings.ToLower(strings.TrimSpace(i.Name))

	for _, kw := range []string{"clash", "mihomo", "sing-box", "singbox", "nekoray", "v2ray", "xray"} {
		if strings.Contains(low, kw) {
			return MeshNone
		}
	}
	if strings.HasPrefix(lowName, "zt") || strings.Contains(low, "zerotier") {
		return MeshZeroTier
	}
	if strings.HasPrefix(lowName, "easytier") || strings.HasPrefix(lowName, "et_") || strings.Contains(low, "easytier") {
		return MeshEasyTier
	}
	if strings.HasPrefix(lowName, "wg") || strings.Contains(low, "wireguard") {
		return MeshWireGuard
	}
	return MeshNone
}

// IsMeshTunnel 判断网卡是不是虚拟组网隧道（Tailscale/ZeroTier/EasyTier/WireGuard）。
func IsMeshTunnel(i Interface) bool {
	return DetectMesh(i) != MeshNone
}

// MeshDisplayName 返回组网类型的展示名。
func MeshDisplayName(k MeshKind) string {
	switch k {
	case MeshTailscale:
		return "Tailscale"
	case MeshZeroTier:
		return "ZeroTier"
	case MeshEasyTier:
		return "EasyTier"
	case MeshWireGuard:
		return "WireGuard"
	default:
		return string(k)
	}
}

// FindInterface 按名字查找网卡。
func FindInterface(ifs []Interface, name string) (Interface, bool) {
	for _, i := range ifs {
		if i.Name == name {
			return i, true
		}
	}
	return Interface{}, false
}

// findTailscale 先查 PATH，再查常见安装位置。
func findTailscale(r sysexec.Runner, candidates []string) (string, error) {
	if p, err := r.LookPath("tailscale"); err == nil {
		return p, nil
	}
	for _, c := range candidates {
		if c == "" {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c, nil
		}
	}
	return "", ErrNotFound
}

// IsNotImplemented 是 errors.Is(err, ErrNotImplemented) 的简写。
func IsNotImplemented(err error) bool { return errors.Is(err, ErrNotImplemented) }
