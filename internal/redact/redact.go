// Package redact 在输出前隐藏可识别信息，方便用户把报告发到网上求助。
//
// 原则：脱敏后仍保留“诊断价值”——地址类别（内网/CGNAT/fake-ip/公网）和 MAC 厂商前缀保留，
// 具体主机部分抹掉。基础版由总工实现；T08 负责扩展（设备名、tailnet 域名、用户名路径）并补全测试。
package redact

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/yuehan/tongle/internal/netx"
)

var (
	reMAC  = regexp.MustCompile(`(?i)\b[0-9a-f]{1,2}([:-])[0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){4}\b`)
	reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	// IPv6 候选：至少含两个冒号的十六进制串，再交给 netip 校验，避免误伤时间 "20:30:15"。
	reIPv6 = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}(?:%[0-9a-z]+)?`)
)

// String 返回脱敏后的文本。
func String(s string) string {
	s = reMAC.ReplaceAllStringFunc(s, mac)
	s = reIPv6.ReplaceAllStringFunc(s, ipv6)
	s = reIPv4.ReplaceAllStringFunc(s, ipv4)
	return s
}

// Bytes 是 String 的 []byte 版本。
func Bytes(b []byte) []byte { return []byte(String(string(b))) }

func mac(m string) string {
	hw, err := netx.ParseMAC(m)
	if err != nil {
		return m
	}
	sep := ":"
	if strings.Contains(m, "-") {
		sep = "-"
	}
	parts := strings.Split(hw.String(), ":")
	return strings.Join(parts[:3], sep) + sep + "xx" + sep + "xx" + sep + "xx"
}

func ipv4(m string) string {
	a, err := netip.ParseAddr(m)
	if err != nil {
		return m
	}
	b := a.As4()
	switch netx.Classify(a) {
	case netx.ClassLoopback, netx.ClassFakeIP, netx.ClassInvalid, netx.ClassOther:
		return m // 不敏感或有诊断价值
	case netx.ClassPrivate, netx.ClassCGNAT, netx.ClassLinkLocal:
		if b[0] == 192 && b[1] == 168 {
			return "192.168.x.x"
		}
		if a == netx.MagicDNS {
			return m
		}
		return itoa(b[0]) + ".x.x.x"
	default:
		return "<公网IPv4>"
	}
}

func ipv6(m string) string {
	addr := m
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is6() || a.Is4In6() {
		return m
	}
	switch netx.Classify(a) {
	case netx.ClassLoopback:
		return m
	case netx.ClassLinkLocal:
		return "fe80::x"
	case netx.ClassULA:
		if netx.TailscaleV6.Contains(a) {
			return "fd7a:115c:a1e0::x"
		}
		return "fdxx::x"
	case netx.ClassPublic:
		return "<公网IPv6>"
	default:
		return m
	}
}

func itoa(b byte) string {
	const d = "0123456789"
	if b < 10 {
		return d[b : b+1]
	}
	if b < 100 {
		return string([]byte{d[b/10], d[b%10]})
	}
	return string([]byte{d[b/100], d[(b/10)%10], d[b%10]})
}
