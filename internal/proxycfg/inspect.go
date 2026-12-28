// Package proxycfg 提供严格零隐私接触的本地代理配置结构化审计与覆写片段生成能力。
//
// 隐私约束：
//   - 只读打开配置文件，每文件最多读取 512 KB；
//   - YAML 扫描器仅进入顶层 tun / dns 段落，立即跳过 proxies / proxy-providers /
//     proxy-groups / rules / rule-providers / listeners / secret / authentication /
//     external-controller-secret / hosts / sniffer / ntp 等其他所有段落；
//   - JSON 解码器使用最小化窄结构体，仅解码 inbounds[]（type/stack/route_exclude_address）
//     与 dns.fakeip；
//   - 所有对外字段均经过严格白名单校验，AuditSummary 中不包含任何原始文件路径、
//     原始文本行、节点地址、订阅链接或凭据信息。
package proxycfg

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

const maxInspectBytes = 512 * 1024

// AuditSummary 是脱敏后的代理配置结构化审计摘要。
type AuditSummary struct {
	ClientName      string   `json:"client_name"`
	Format          string   `json:"format"` // "mihomo-yaml" | "sing-box-json"
	TUNEnabled      *bool    `json:"tun_enabled,omitempty"`
	TUNStack        string   `json:"tun_stack,omitempty"`
	RouteExcludes   []string `json:"route_excludes,omitempty"`
	DNSEnhancedMode string   `json:"dns_enhanced_mode,omitempty"`
	FakeIPRange     string   `json:"fake_ip_range,omitempty"`
	FakeIPFilters   []string `json:"fake_ip_filters,omitempty"`
}

var preferredConfigFiles = []struct {
	name   string
	format string
}{
	{name: "clash-verge.yaml", format: "mihomo-yaml"},
	{name: "config.yaml", format: "mihomo-yaml"},
	{name: "runtime.yaml", format: "mihomo-yaml"},
	{name: "config.json", format: "sing-box-json"},
}

// DiscoverAndAudit 在本地常见代理客户端目录中查找并只读审计配置文件。
// 当 len(customDirs) > 0 时仅扫描 customDirs，便于离线与确定性测试。
// 优先返回 TUNEnabled == true 的有效配置；未找到有效配置时返回 (nil, nil)。
func DiscoverAndAudit(goos, homeDir string, customDirs []string) (*AuditSummary, error) {
	dirs := candidateDirs(goos, homeDir, customDirs)
	var fallback *AuditSummary

	for _, dir := range dirs {
		for _, cand := range preferredConfigFiles {
			path := filepath.Join(dir, cand.name)
			summary, ok := inspectFile(path, dir, cand.name, cand.format)
			if !ok {
				continue
			}
			if summary.TUNEnabled != nil && *summary.TUNEnabled {
				return summary, nil
			}
			if fallback == nil {
				fallback = summary
			}
		}
	}
	return fallback, nil
}

func candidateDirs(goos, homeDir string, customDirs []string) []string {
	if len(customDirs) > 0 {
		out := make([]string, 0, len(customDirs))
		for _, d := range customDirs {
			if strings.TrimSpace(d) != "" {
				out = append(out, d)
			}
		}
		return out
	}

	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}

	switch goos {
	case "darwin":
		if homeDir == "" {
			return nil
		}
		return []string{
			filepath.Join(homeDir, "Library", "Application Support", "io.github.clash-verge-rev.clash-verge-rev"),
			filepath.Join(homeDir, "Library", "Application Support", "mihomo-party"),
			filepath.Join(homeDir, "Library", "Application Support", "com.follow.clash"),
			filepath.Join(homeDir, ".config", "clash"),
			filepath.Join(homeDir, ".config", "mihomo"),
			filepath.Join(homeDir, ".config", "sing-box"),
		}
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" && homeDir != "" {
			appData = filepath.Join(homeDir, "AppData", "Roaming")
		}
		userProfile := homeDir
		if userProfile == "" {
			userProfile = os.Getenv("USERPROFILE")
		}
		var dirs []string
		if appData != "" {
			dirs = append(dirs,
				filepath.Join(appData, "io.github.clash-verge-rev.clash-verge-rev"),
				filepath.Join(appData, "mihomo-party"),
				filepath.Join(appData, "clash_win"),
			)
		}
		if userProfile != "" {
			dirs = append(dirs,
				filepath.Join(userProfile, ".config", "mihomo"),
				filepath.Join(userProfile, ".config", "sing-box"),
			)
		}
		return dirs
	case "linux":
		if homeDir == "" {
			return nil
		}
		return []string{
			filepath.Join(homeDir, ".local", "share", "io.github.clash-verge-rev.clash-verge-rev"),
			filepath.Join(homeDir, ".config", "io.github.clash-verge-rev.clash-verge-rev"),
			filepath.Join(homeDir, ".config", "mihomo-party"),
			filepath.Join(homeDir, ".config", "mihomo"),
			filepath.Join(homeDir, ".config", "sing-box"),
		}
	default:
		return nil
	}
}

func inspectFile(path, dir, fileName, format string) (*AuditSummary, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, false
	}

	var summary *AuditSummary
	var ok bool
	switch format {
	case "mihomo-yaml":
		summary, ok = scanMihomoYAML(io.LimitReader(f, maxInspectBytes))
	case "sing-box-json":
		summary, ok = decodeSingBoxJSON(io.LimitReader(f, maxInspectBytes))
	default:
		return nil, false
	}
	if !ok || summary == nil {
		return nil, false
	}
	summary.ClientName = inferClientName(dir, fileName, format)
	summary.Format = format
	return summary, true
}

func inferClientName(dir, fileName, format string) string {
	lowerDir := strings.ToLower(dir)
	lowerFile := strings.ToLower(fileName)
	switch {
	case strings.Contains(lowerDir, "clash-verge") || lowerFile == "clash-verge.yaml":
		return "Clash Verge Rev"
	case strings.Contains(lowerDir, "mihomo-party"):
		return "Mihomo Party"
	case strings.Contains(lowerDir, "com.follow.clash"):
		return "FlClash"
	case strings.Contains(lowerDir, "clash_win"):
		return "Clash for Windows"
	case strings.Contains(lowerDir, "sing-box") || format == "sing-box-json":
		return "sing-box"
	case strings.Contains(lowerDir, "mihomo"):
		return "Mihomo"
	case strings.Contains(lowerDir, "clash"):
		return "Clash"
	case format == "sing-box-json":
		return "sing-box"
	default:
		return "Mihomo"
	}
}

// scanMihomoYAML 是极简逐行 YAML 扫描器：仅进入顶层 tun 与 dns 段落，
// 其余段落立即跳过，不解析也不保留任何 token。
func scanMihomoYAML(r io.Reader) (*AuditSummary, bool) {
	br := bufio.NewReaderSize(r, 64*1024)

	var (
		summary            AuditSummary
		hasAnyField        bool
		dnsEnabled         *bool
		section            string // "" | "tun" | "dns"
		sectionChildIndent = -1
		activeList         string // "" | "route_exclude" | "fake_ip_filter"
		activeListIndent   = -1
		seenRoute          = make(map[string]bool)
		seenFilter         = make(map[string]bool)
		bytesRead          int64
		lineNo             int
	)

	addRoute := func(raw string) {
		if p, ok := validateCIDR(raw); ok && !seenRoute[p] {
			seenRoute[p] = true
			summary.RouteExcludes = append(summary.RouteExcludes, p)
			hasAnyField = true
		}
	}
	addFilter := func(raw string) {
		if f, ok := validateFakeIPFilter(raw); ok && !seenFilter[f] {
			seenFilter[f] = true
			summary.FakeIPFilters = append(summary.FakeIPFilters, f)
			hasAnyField = true
		}
	}

	for {
		line, err := br.ReadString('\n')
		bytesRead += int64(len(line))
		if len(line) == 0 && err != nil {
			break
		}
		if err != nil && err != io.EOF {
			break
		}
		// 若刚好在 512 KB 上限处被截断且没有换行，丢弃残缺尾行以防误读。
		if err == io.EOF && bytesRead >= maxInspectBytes && !strings.HasSuffix(line, "\n") {
			break
		}

		lineNo++
		if lineNo == 1 {
			line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		}
		line = strings.TrimRight(line, "\r\n")

		indent := countLeadingSpaces(line)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			if err == io.EOF {
				break
			}
			continue
		}
		// YAML 禁止 tab 缩进；异常行跳过。
		if strings.HasPrefix(line, "\t") {
			if err == io.EOF {
				break
			}
			continue
		}

		// 顶层段落切换（indent == 0 且非列表项）。
		if indent == 0 && !strings.HasPrefix(trimmed, "-") {
			activeList = ""
			activeListIndent = -1
			sectionChildIndent = -1
			key, _, ok := splitYAMLKeyValue(trimmed)
			if !ok {
				section = ""
			} else {
				switch key {
				case "tun", "dns":
					section = key
				default:
					section = ""
				}
			}
			if err == io.EOF {
				break
			}
			continue
		}

		// 非 tun / dns 段落立即跳过，不做任何进一步解析。
		if section == "" {
			if err == io.EOF {
				break
			}
			continue
		}

		// 若当前正在读取 block 列表项，优先消费 "- item"。
		if activeList != "" && indent >= activeListIndent && (strings.HasPrefix(trimmed, "- ") || trimmed == "-") {
			rawItem := ""
			if strings.HasPrefix(trimmed, "- ") {
				rawItem = strings.TrimSpace(stripYAMLComment(trimmed[2:]))
			}
			switch activeList {
			case "route_exclude":
				addRoute(rawItem)
			case "fake_ip_filter":
				addFilter(rawItem)
			}
			if err == io.EOF {
				break
			}
			continue
		}

		// 非列表项到达时结束之前的 block 列表。
		if activeList != "" {
			activeList = ""
			activeListIndent = -1
		}

		// 记录 tun/dns 段落的直接子键缩进层级；忽略更深层的未知子映射（如 nameserver-policy）。
		if sectionChildIndent == -1 {
			sectionChildIndent = indent
		} else if indent > sectionChildIndent {
			if err == io.EOF {
				break
			}
			continue
		} else if indent < sectionChildIndent {
			sectionChildIndent = indent
		}

		key, rawVal, ok := splitYAMLKeyValue(trimmed)
		if !ok {
			if err == io.EOF {
				break
			}
			continue
		}
		val := strings.TrimSpace(stripYAMLComment(rawVal))

		switch section {
		case "tun":
			switch key {
			case "enable":
				if b, ok := parseYAMLBool(val); ok {
					summary.TUNEnabled = &b
					hasAnyField = true
				}
			case "stack":
				if s, ok := validateTUNStack(val); ok {
					summary.TUNStack = s
					hasAnyField = true
				}
			case "route-exclude-address", "inet4-route-exclude-address", "inet6-route-exclude-address", "route_exclude_address":
				if items, inline := parseYAMLInlineList(val); inline {
					for _, item := range items {
						addRoute(item)
					}
				} else if val == "" {
					activeList = "route_exclude"
					activeListIndent = indent
				}
			}
		case "dns":
			switch key {
			case "enable":
				if b, ok := parseYAMLBool(val); ok {
					dnsEnabled = &b
					hasAnyField = true
				}
			case "enhanced-mode":
				if m, ok := validateDNSEnhancedMode(val); ok {
					summary.DNSEnhancedMode = m
					hasAnyField = true
				}
			case "fake-ip-range", "fake_ip_range":
				if norm, ok := validateFakeIPRange(val); ok {
					summary.FakeIPRange = norm
					hasAnyField = true
				}
			case "fake-ip-filter", "fake_ip_filter":
				if items, inline := parseYAMLInlineList(val); inline {
					for _, item := range items {
						addFilter(item)
					}
				} else if val == "" {
					activeList = "fake_ip_filter"
					activeListIndent = indent
				}
			}
		}

		if err == io.EOF {
			break
		}
	}

	if !hasAnyField {
		return nil, false
	}
	if dnsEnabled != nil && !*dnsEnabled {
		summary.DNSEnhancedMode = ""
		summary.FakeIPRange = ""
	}
	return &summary, true
}

// singBoxMinimalConfig 仅解码 inbounds[] 与 dns.fakeip；
// outbounds / endpoints / route / experimental 等字段会被 json.Unmarshal 直接丢弃。
type singBoxMinimalConfig struct {
	Inbounds []struct {
		Type                     string   `json:"type"`
		Stack                    string   `json:"stack"`
		RouteExcludeAddress      []string `json:"route_exclude_address"`
		Inet4RouteExcludeAddress []string `json:"inet4_route_exclude_address"`
		Inet6RouteExcludeAddress []string `json:"inet6_route_exclude_address"`
	} `json:"inbounds"`
	DNS *struct {
		FakeIP *struct {
			Enabled    *bool  `json:"enabled"`
			Inet4Range string `json:"inet4_range"`
		} `json:"fakeip"`
	} `json:"dns"`
}

func decodeSingBoxJSON(r io.Reader) (*AuditSummary, bool) {
	data, err := io.ReadAll(r)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))

	var cfg singBoxMinimalConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, false
	}
	if len(cfg.Inbounds) == 0 && cfg.DNS == nil {
		return nil, false
	}

	var summary AuditSummary
	seenRoute := make(map[string]bool)
	tunFound := false

	for _, in := range cfg.Inbounds {
		if !strings.EqualFold(strings.TrimSpace(in.Type), "tun") {
			continue
		}
		tunFound = true
		if summary.TUNStack == "" {
			if st, ok := validateTUNStack(in.Stack); ok {
				summary.TUNStack = st
			}
		}
		for _, list := range [][]string{
			in.RouteExcludeAddress,
			in.Inet4RouteExcludeAddress,
			in.Inet6RouteExcludeAddress,
		} {
			for _, raw := range list {
				if p, ok := validateCIDR(raw); ok && !seenRoute[p] {
					seenRoute[p] = true
					summary.RouteExcludes = append(summary.RouteExcludes, p)
				}
			}
		}
	}

	if len(cfg.Inbounds) > 0 {
		b := tunFound
		summary.TUNEnabled = &b
	}
	if cfg.DNS != nil && cfg.DNS.FakeIP != nil {
		if cfg.DNS.FakeIP.Enabled == nil || *cfg.DNS.FakeIP.Enabled {
			summary.DNSEnhancedMode = "fake-ip"
			if norm, ok := validateFakeIPRange(cfg.DNS.FakeIP.Inet4Range); ok {
				summary.FakeIPRange = norm
			}
		}
	}
	return &summary, true
}

func validateFakeIPRange(raw string) (string, bool) {
	cidr, ok := validateCIDR(raw)
	if !ok {
		return "", false
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil || p.Bits() < 8 {
		return "", false
	}
	return p.Masked().String(), true
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func splitYAMLKeyValue(trimmed string) (key, val string, ok bool) {
	idx := strings.IndexByte(trimmed, ':')
	if idx <= 0 {
		return "", "", false
	}
	// 防止把 "key:val"（无冒号后空白且非行尾）误判成键值。
	if idx+1 < len(trimmed) && trimmed[idx+1] != ' ' && trimmed[idx+1] != '\t' {
		return "", "", false
	}
	key = unquoteYAML(trimmed[:idx])
	if key == "" {
		return "", "", false
	}
	val = trimmed[idx+1:]
	return key, val, true
}

func stripYAMLComment(s string) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			s = s[1 : len(s)-1]
		}
	}
	return strings.TrimSpace(s)
}

func parseYAMLBool(val string) (bool, bool) {
	switch strings.ToLower(unquoteYAML(val)) {
	case "true":
		return true, true
	case "false":
		return false, true
	default:
		return false, false
	}
}

func parseYAMLInlineList(val string) ([]string, bool) {
	val = strings.TrimSpace(val)
	if !strings.HasPrefix(val, "[") || !strings.HasSuffix(val, "]") {
		return nil, false
	}
	inner := strings.TrimSpace(val[1 : len(val)-1])
	if inner == "" {
		return nil, true
	}

	var items []string
	var buf strings.Builder
	var quote byte
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			buf.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			buf.WriteByte(ch)
			continue
		}
		if ch == ',' {
			items = append(items, unquoteYAML(buf.String()))
			buf.Reset()
			continue
		}
		buf.WriteByte(ch)
	}
	items = append(items, unquoteYAML(buf.String()))
	return items, true
}

func validateTUNStack(raw string) (string, bool) {
	switch strings.ToLower(unquoteYAML(raw)) {
	case "system":
		return "system", true
	case "gvisor":
		return "gvisor", true
	case "mixed":
		return "mixed", true
	case "lwip":
		return "lwip", true
	default:
		return "", false
	}
}

func validateDNSEnhancedMode(raw string) (string, bool) {
	switch strings.ToLower(unquoteYAML(raw)) {
	case "fake-ip":
		return "fake-ip", true
	case "redir-host":
		return "redir-host", true
	case "normal":
		return "normal", true
	default:
		return "", false
	}
}

func validateCIDR(raw string) (string, bool) {
	s := unquoteYAML(raw)
	if s == "" {
		return "", false
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return "", false
	}
	return p.String(), true
}

func validateFakeIPFilter(raw string) (string, bool) {
	s := unquoteYAML(raw)
	if s == "" || len(s) > 64 {
		return "", false
	}
	for i := 0; i < len(s); i++ {
		ch := s[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
		isDigit := ch >= '0' && ch <= '9'
		isAllowedPunct := ch == '.' || ch == '*' || ch == '+' || ch == '_' || ch == '-'
		if !isAlpha && !isDigit && !isAllowedPunct {
			return "", false
		}
	}
	return s, true
}
