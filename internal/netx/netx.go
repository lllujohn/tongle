// Package netx 是与操作系统无关的地址/MAC 工具函数（纯函数，可直接单测）。
//
// 【契约文件】网段常量和分类结果被多个检查项共用，修改前先提变更申请。
package netx

import (
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var (
	// CGNAT 是 100.64.0.0/10。Tailscale 用它分配地址；部分学校/运营商也用它做大内网。
	CGNAT = netip.MustParsePrefix("100.64.0.0/10")
	// TailscaleV6 是 Tailscale 的 IPv6 段。
	TailscaleV6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	// FakeIP 是 198.18.0.0/15，Clash/mihomo/sing-box 的 fake-ip 默认段。
	FakeIP = netip.MustParsePrefix("198.18.0.0/15")
	// MagicDNS 是 Tailscale 的内置 DNS 地址。
	MagicDNS = netip.MustParseAddr("100.100.100.100")

	globalV6 = netip.MustParsePrefix("2000::/3")
	ulaV6    = netip.MustParsePrefix("fc00::/7")
)

// Class 是地址分类。
type Class string

const (
	ClassInvalid   Class = "invalid"
	ClassLoopback  Class = "loopback"
	ClassLinkLocal Class = "link-local"
	ClassPrivate   Class = "private" // 10/8、172.16/12、192.168/16
	ClassCGNAT     Class = "cgnat"   // 100.64/10
	ClassFakeIP    Class = "fake-ip" // 198.18/15
	ClassULA       Class = "ula"     // fc00::/7（含 Tailscale IPv6）
	ClassPublic    Class = "public"  // 公网 IPv4 / 全球单播 IPv6（2000::/3）
	ClassOther     Class = "other"   // 组播、保留地址等
)

// Label 返回给人看的中文名称。
func (c Class) Label() string {
	switch c {
	case ClassLoopback:
		return "本机回环地址"
	case ClassLinkLocal:
		return "链路本地地址"
	case ClassPrivate:
		return "内网地址"
	case ClassCGNAT:
		return "CGNAT 段地址（Tailscale 或运营商大内网）"
	case ClassFakeIP:
		return "代理软件的 fake-ip 地址"
	case ClassULA:
		return "IPv6 内网地址"
	case ClassPublic:
		return "公网地址"
	default:
		return "其他地址"
	}
}

// Classify 对地址分类。IPv4 映射的 IPv6 地址会先还原成 IPv4。
func Classify(a netip.Addr) Class {
	if !a.IsValid() {
		return ClassInvalid
	}
	a = a.Unmap()
	switch {
	case a.IsLoopback():
		return ClassLoopback
	case a.IsLinkLocalUnicast():
		return ClassLinkLocal
	case a.Is4() && CGNAT.Contains(a):
		return ClassCGNAT
	case a.Is4() && FakeIP.Contains(a):
		return ClassFakeIP
	case a.Is4() && a.IsPrivate():
		return ClassPrivate
	case a.Is4() && a.IsGlobalUnicast():
		return ClassPublic
	case a.Is6() && ulaV6.Contains(a):
		return ClassULA
	case a.Is6() && globalV6.Contains(a):
		return ClassPublic
	default:
		return ClassOther
	}
}

// InTailscaleRange 判断地址是否落在 Tailscale 使用的网段。
// 注意：100.64/10 也可能是学校的大内网，结合网卡类型一起判断。
func InTailscaleRange(a netip.Addr) bool {
	a = a.Unmap()
	return CGNAT.Contains(a) || TailscaleV6.Contains(a)
}

// ParseMAC 解析各种系统格式的 MAC 地址，统一成 6 字节：
//
//	macOS arp:   40:73:4d:1b:0:2   （省略前导 0）
//	Windows:     40-73-4D-1B-00-02
//	Cisco:       4073.4d1b.0002
//	无分隔:       40734d1b0002
func ParseMAC(s string) (net.HardwareAddr, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	var parts []string
	switch {
	case strings.Count(s, ":") == 5:
		parts = strings.Split(s, ":")
	case strings.Count(s, "-") == 5:
		parts = strings.Split(s, "-")
	default:
		raw := strings.ReplaceAll(s, ".", "")
		if len(raw) != 12 {
			return nil, errors.New("无法识别的 MAC 地址：" + s)
		}
		for i := 0; i < 12; i += 2 {
			parts = append(parts, raw[i:i+2])
		}
	}
	hw := make(net.HardwareAddr, 6)
	for i, p := range parts {
		if len(p) == 0 || len(p) > 2 {
			return nil, errors.New("无法识别的 MAC 地址：" + s)
		}
		v, err := strconv.ParseUint(p, 16, 8)
		if err != nil {
			return nil, errors.New("无法识别的 MAC 地址：" + s)
		}
		hw[i] = byte(v)
	}
	return hw, nil
}

// SameMAC 比较两个 MAC 是否相同（任一为空返回 false）。
func SameMAC(a, b net.HardwareAddr) bool {
	if len(a) == 0 || len(b) == 0 || len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// IsUsableMAC 排除全 0（Windows 上未解析时的占位）和广播地址。
func IsUsableMAC(hw net.HardwareAddr) bool {
	if len(hw) == 0 {
		return false
	}
	zero, bcast := true, true
	for _, b := range hw {
		if b != 0 {
			zero = false
		}
		if b != 0xff {
			bcast = false
		}
	}
	return !zero && !bcast
}

// SameSubnet 判断 a 是否和网卡地址 p 在同一网段（ARP 判断只在同网段有效）。
func SameSubnet(p netip.Prefix, a netip.Addr) bool {
	return p.Masked().Contains(a.Unmap())
}
