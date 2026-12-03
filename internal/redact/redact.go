// Package redact 在输出前隐藏可识别信息，方便用户把报告发到网上求助。
//
// 原则：脱敏后仍保留“诊断价值”——地址类别（内网/CGNAT/fake-ip/公网）、掩码长度、端口号、
// MAC 厂商前缀、网卡名、区域代码都保留，具体主机标识抹掉；配置片段中的标准网段字面量原样保留。
package redact

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/lllujohn/tongle/internal/netx"
)

var (
	reMAC = regexp.MustCompile(`(?i)\b[0-9a-f]{1,2}([:-])[0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){4}\b`)
	// IPv4 含可选 CIDR 前缀，避免误拆配置片段里的 100.64.0.0/10。
	reIPv4 = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?\b`)
	// IPv6 候选：至少含两个冒号的十六进制串（含 ::x 已脱敏形式、%zone 与 /prefixlen），再交给 netip 校验。
	reIPv6 = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}(?:x|[0-9a-f]{0,4})(?:%[0-9a-z._-]+)?(?:/\d{1,3})?`)

	// Tailscale MagicDNS 域名：<设备>.<tailnet>.ts.net 或单独的 <tailnet>.ts.net；不匹配 +.ts.net / *.ts.net。
	reMagicDNS2 = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.ts\.net(\.?)`)
	reMagicDNS1 = regexp.MustCompile(`(?i)\b[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.ts\.net(\.?)`)

	// 用户目录路径（注意保留单/双反斜杠，避免破坏 JSON 字符串转义）。
	reUnixUserPath     = regexp.MustCompile(`(/(?:Users|home)/)([^/\s"'\\]+)`)
	reWinUserPathSlash = regexp.MustCompile(`(?i)([A-Z]:)(\\{1,2})Users(\\{1,2})([^\\/:<>"'\r\n]+)(\\{1,2})`)
	reWinUserPath      = regexp.MustCompile(`(?i)([A-Z]:)(\\{1,2})Users(\\{1,2})([^\\/:<>\s"']+)`)
	reWinFwdPathSlash  = regexp.MustCompile(`(?i)([A-Z]:/Users/)([^/:<>"'\r\n]+)(/)`)
	reWinFwdPath       = regexp.MustCompile(`(?i)([A-Z]:/Users/)([^/:<>\s"']+)`)
)

// 原样保留的标准网段字面量、常见掩码、以及公共探测地址（便于用户直接复制修复配置）。
var preserveExact = map[string]bool{
	"0.0.0.0/0":           true,
	"0.0.0.0/1":           true,
	"10.0.0.0/8":          true,
	"100.64.0.0/10":       true,
	"128.0.0.0/1":         true,
	"198.18.0.0/15":       true,
	"fd7a:115c:a1e0::/48": true,
	"::/0":                true,

	"0.0.0.0":         true,
	"64.0.0.0":        true,
	"100.64.0.0":      true,
	"128.0.0.0":       true,
	"192.0.0.0":       true,
	"255.0.0.0":       true,
	"255.255.0.0":     true,
	"255.255.255.0":   true,
	"255.255.255.255": true,

	"1.1.1.1":            true,
	"100.100.100.100":    true,
	"127.0.0.1":          true,
	"2400:3200::1":       true,
	"2400:3200:baba::1":  true,
	"2402:4e00::":        true,
	"2402:f000:1:400::2": true,
	"::1":                true,
}

var commonIgnoreHosts = map[string]bool{
	"localhost": true,
	"mac":       true,
	"win":       true,
	"ipad":      true,
	"iphone":    true,
	"pc":        true,
	"linux":     true,
	"darwin":    true,
	"windows":   true,
	"macos":     true,
	"ios":       true,
	"android":   true,
	"default":   true,
	"unknown":   true,
	"net":       true,
	"home":      true,
	"work":      true,
	"dev":       true,
	"lab":       true,
	"test":      true,
	"info":      true,
	"warn":      true,
	"fail":      true,
	"skip":      true,
	"peer":      true,
	"proxy":     true,
	"tailscale": true,
	"direct":    true,
	"relay":     true,
	"host":      true,
	"node":      true,
	"user":      true,
	"admin":     true,
	"server":    true,
	"client":    true,
	"router":    true,
	"gateway":   true,
	"self":      true,
	"online":    true,
	"offline":   true,
	"<主机名>":     true,
}

var defaultRedactor = &Redactor{}

// Redactor 持有按次定制的脱敏配置（例如本机主机名）。
type Redactor struct {
	hostnames []*regexp.Regexp
}

// New 创建一个脱敏器，可传入额外需要隐藏的主机名。
func New(hostnames ...string) *Redactor {
	return (&Redactor{}).WithHostnames(hostnames...)
}

// WithHostnames 返回追加了主机名脱敏规则的新 Redactor。
// 会忽略过短（<3 字符或 <4 位纯字母）、常见通用词或报告关键字，并采用整词边界匹配。
func (r *Redactor) WithHostnames(names ...string) *Redactor {
	var valid []string
	seen := make(map[string]bool)
	for _, raw := range names {
		h := strings.TrimSpace(raw)
		if h == "" || utf8.RuneCountInString(h) < 3 {
			continue
		}
		if len(h) < 4 && isPureASCIILetters(h) {
			continue
		}
		lh := strings.ToLower(h)
		if commonIgnoreHosts[lh] || seen[lh] {
			continue
		}
		seen[lh] = true
		valid = append(valid, h)
	}
	sort.Slice(valid, func(i, j int) bool {
		return len(valid[i]) > len(valid[j])
	})
	out := &Redactor{
		hostnames: append([]*regexp.Regexp(nil), r.hostnames...),
	}
	for _, h := range valid {
		re, err := regexp.Compile(`(?i)(^|[^A-Za-z0-9-])` + regexp.QuoteMeta(h) + `($|[^A-Za-z0-9-])`)
		if err == nil {
			out.hostnames = append(out.hostnames, re)
		}
	}
	return out
}

func isPureASCIILetters(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

// String 返回脱敏后的文本。
func (r *Redactor) String(s string) string {
	s = reMagicDNS2.ReplaceAllString(s, "<设备>.<tailnet>.ts.net$1")
	s = reMagicDNS1.ReplaceAllString(s, "<tailnet>.ts.net$1")
	s = redactPaths(s)
	s = reMAC.ReplaceAllStringFunc(s, mac)
	s = reIPv6.ReplaceAllStringFunc(s, ipv6)
	s = reIPv4.ReplaceAllStringFunc(s, ipv4)
	for _, re := range r.hostnames {
		for pass := 0; pass < 2; pass++ {
			next := re.ReplaceAllString(s, "${1}<主机名>${2}")
			if next == s {
				break
			}
			s = next
		}
	}
	return s
}

// Bytes 是 String 的 []byte 版本。
func (r *Redactor) Bytes(b []byte) []byte { return []byte(r.String(string(b))) }

// String 用默认规则返回脱敏后的文本。
func String(s string) string { return defaultRedactor.String(s) }

// Bytes 是 String 的 []byte 版本。
func Bytes(b []byte) []byte { return defaultRedactor.Bytes(b) }

func isIgnoredWinUser(user string) bool {
	switch strings.ToLower(strings.TrimSpace(user)) {
	case "public", "default", "default user", "all users", "user", "<user>":
		return true
	default:
		return false
	}
}

func redactPaths(s string) string {
	s = reUnixUserPath.ReplaceAllStringFunc(s, func(m string) string {
		sub := reUnixUserPath.FindStringSubmatch(m)
		if len(sub) != 3 {
			return m
		}
		user := sub[2]
		lu := strings.ToLower(user)
		if lu == "user" || lu == "<user>" || (sub[1] == "/Users/" && lu == "shared") {
			return m
		}
		return sub[1] + "<user>"
	})
	s = reWinUserPathSlash.ReplaceAllStringFunc(s, func(m string) string {
		sub := reWinUserPathSlash.FindStringSubmatch(m)
		if len(sub) != 6 || isIgnoredWinUser(sub[4]) {
			return m
		}
		return sub[1] + sub[2] + "Users" + sub[3] + "<user>" + sub[5]
	})
	s = reWinUserPath.ReplaceAllStringFunc(s, func(m string) string {
		sub := reWinUserPath.FindStringSubmatch(m)
		if len(sub) != 5 || isIgnoredWinUser(sub[4]) {
			return m
		}
		return sub[1] + sub[2] + "Users" + sub[3] + "<user>"
	})
	s = reWinFwdPathSlash.ReplaceAllStringFunc(s, func(m string) string {
		sub := reWinFwdPathSlash.FindStringSubmatch(m)
		if len(sub) != 4 || isIgnoredWinUser(sub[2]) {
			return m
		}
		return sub[1] + "<user>" + sub[3]
	})
	s = reWinFwdPath.ReplaceAllStringFunc(s, func(m string) string {
		sub := reWinFwdPath.FindStringSubmatch(m)
		if len(sub) != 3 || isIgnoredWinUser(sub[2]) {
			return m
		}
		return sub[1] + "<user>"
	})
	return s
}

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
	if preserveExact[m] {
		return m
	}
	addrPart := m
	cidrSuffix := ""
	var prefix netip.Prefix
	hasPrefix := false
	if i := strings.IndexByte(m, '/'); i >= 0 {
		addrPart = m[:i]
		cidrSuffix = m[i:]
		p, err := netip.ParsePrefix(m)
		if err != nil {
			return m
		}
		prefix = p
		hasPrefix = true
	}
	a, err := netip.ParseAddr(addrPart)
	if err != nil {
		return m
	}
	if preserveExact[addrPart] && cidrSuffix == "" {
		return m
	}
	b := a.As4()
	switch netx.Classify(a) {
	case netx.ClassLoopback, netx.ClassFakeIP, netx.ClassInvalid, netx.ClassOther:
		return m // 不敏感或有诊断价值
	case netx.ClassPrivate, netx.ClassCGNAT, netx.ClassLinkLocal:
		if b[0] == 192 && b[1] == 168 {
			return "192.168.x.x" + cidrSuffix
		}
		if a == netx.MagicDNS {
			return m
		}
		return itoa(b[0]) + ".x.x.x" + cidrSuffix
	default:
		// 保留公网大块聚合路由前缀（如 112.0.0.0/5、96.0.0.0/6），便于诊断路由命中网段
		if hasPrefix && prefix.Addr() == prefix.Masked().Addr() && prefix.Bits() <= 16 {
			return m
		}
		return "<公网IPv4>" + cidrSuffix
	}
}

func ipv6(m string) string {
	if preserveExact[strings.ToLower(m)] {
		return m
	}
	addr := m
	cidrSuffix := ""
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		cidrSuffix = addr[i:]
		addr = addr[:i]
	}
	if i := strings.IndexByte(addr, '%'); i >= 0 {
		addr = addr[:i]
	}
	if strings.HasSuffix(strings.ToLower(addr), "::x") {
		return m
	}
	a, err := netip.ParseAddr(addr)
	if err != nil || !a.Is6() || a.Is4In6() {
		return m
	}
	if preserveExact[strings.ToLower(a.String())] && cidrSuffix == "" {
		return m
	}
	switch netx.Classify(a) {
	case netx.ClassLoopback:
		return m
	case netx.ClassLinkLocal:
		return "fe80::x" + cidrSuffix
	case netx.ClassULA:
		if netx.TailscaleV6.Contains(a) {
			return "fd7a:115c:a1e0::x" + cidrSuffix
		}
		return "fdxx::x" + cidrSuffix
	case netx.ClassPublic:
		return "<公网IPv6>" + cidrSuffix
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
