package proxycfg

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
)

var defaultMeshPrefixes = []string{
	"100.64.0.0/10",
	"fd7a:115c:a1e0::/48",
}

var defaultFakeIPFilters = []string{
	"+.ts.net",
	"+.tailscale.com",
	"+.derp.tailscale.com",
	"stun.*",
	"+.stun.*",
	"+.lan",
	"+.local",
	"+.home.arpa",
}

var defaultDirectProcesses = []string{
	"tailscaled",
	"easytier-core",
	"zerotier-one",
	"sunshine",
}

// NormalizeMeshPrefixes 去重并校验 CIDR 前缀。
// 始终确保 100.64.0.0/10 与 fd7a:115c:a1e0::/48 排在最前，其余合法网段按字典序追加。
func NormalizeMeshPrefixes(extra []string) []string {
	out := make([]string, 0, len(defaultMeshPrefixes)+len(extra))
	seen := make(map[string]bool, len(defaultMeshPrefixes)+len(extra))

	for _, base := range defaultMeshPrefixes {
		seen[base] = true
		out = append(out, base)
	}

	var extras []string
	for _, raw := range extra {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		norm := p.Masked().String()
		if seen[norm] {
			continue
		}
		seen[norm] = true
		extras = append(extras, norm)
	}
	sort.Strings(extras)
	return append(out, extras...)
}

// GenerateClashVergeMergeYAML 生成可直接导入 Clash Verge Rev 的全局扩展覆写 (Merge YAML)。
func GenerateClashVergeMergeYAML(meshPrefixes []string, goos string) string {
	prefixes := NormalizeMeshPrefixes(meshPrefixes)

	var b strings.Builder
	b.WriteString("# Clash Verge Rev 全局扩展覆写 (Merge YAML)\n")
	b.WriteString("# 导入位置：订阅 → 右键/全局扩展覆写配置；保存后重启 TUN。\n")
	b.WriteString("# 本片段仅补充组网/STUN 排除规则，不会改动现有节点或订阅地址。\n")
	b.WriteString("tun:\n")
	b.WriteString("  route-exclude-address:\n")
	for _, p := range prefixes {
		b.WriteString("    - ")
		b.WriteString(p)
		b.WriteByte('\n')
	}
	b.WriteString("dns:\n")
	b.WriteString("  fake-ip-filter:\n")
	for _, f := range defaultFakeIPFilters {
		b.WriteString("    - \"")
		b.WriteString(f)
		b.WriteString("\"\n")
	}
	b.WriteString("prepend-rules:\n")
	for _, proc := range defaultDirectProcesses {
		name := proc
		if goos == "windows" {
			name += ".exe"
		}
		b.WriteString("  - PROCESS-NAME,")
		b.WriteString(name)
		b.WriteString(",DIRECT\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// GenerateSingBoxTUNOverrideJSON 生成 sing-box 的 TUN 排除网段与 DNS 直连规则 JSON 片段。
func GenerateSingBoxTUNOverrideJSON(meshPrefixes []string) string {
	prefixes := NormalizeMeshPrefixes(meshPrefixes)

	type tunInboundOverride struct {
		Type                string   `json:"type"`
		RouteExcludeAddress []string `json:"route_exclude_address"`
	}
	type dnsRuleOverride struct {
		DomainSuffix  []string `json:"domain_suffix"`
		DomainKeyword []string `json:"domain_keyword"`
		Server        string   `json:"server"`
	}
	type singBoxOverride struct {
		Inbounds []tunInboundOverride `json:"inbounds"`
		DNS      struct {
			Rules []dnsRuleOverride `json:"rules"`
		} `json:"dns"`
	}

	var doc singBoxOverride
	doc.Inbounds = []tunInboundOverride{
		{
			Type:                "tun",
			RouteExcludeAddress: prefixes,
		},
	}
	doc.DNS.Rules = []dnsRuleOverride{
		{
			DomainSuffix: []string{
				".ts.net",
				".tailscale.com",
				".derp.tailscale.com",
				".lan",
				".local",
				".home.arpa",
			},
			DomainKeyword: []string{"stun."},
			Server:        "local",
		},
	}

	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "{}"
	}
	return string(raw)
}
