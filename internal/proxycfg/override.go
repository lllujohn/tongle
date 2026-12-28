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
	"+.tailscale.io",
	"+.derp.tailscale.com",
	"stun.*",
	"stun.*.*",
	"stun.*.*.*",
	"+.stun.*",
	"+.stun.*.*",
	"+.stun.*.*.*",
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

func directRulesForOS(goos string) []string {
	var rules []string
	if goos == "darwin" {
		rules = append(rules,
			"PROCESS-NAME,IPNExtension,DIRECT",
			"PROCESS-NAME,Tailscale,DIRECT",
		)
	}
	for _, proc := range defaultDirectProcesses {
		name := proc
		if goos == "windows" {
			name += ".exe"
		}
		rules = append(rules, "PROCESS-NAME,"+name+",DIRECT")
	}
	if goos == "darwin" {
		rules = append(rules, "PROCESS-NAME,Moonlight,DIRECT")
	} else if goos == "windows" {
		rules = append(rules, "PROCESS-NAME,Moonlight.exe,DIRECT")
	}
	rules = append(rules,
		"DOMAIN-SUFFIX,ts.net,DIRECT",
		"DOMAIN-SUFFIX,tailscale.com,DIRECT",
		"DOMAIN-SUFFIX,tailscale.io,DIRECT",
	)
	return rules
}

// GenerateClashVergeScriptJS 生成可无损追加到 Clash Verge Rev / Mihomo Party
// 「全局扩展脚本 (Script.js)」的幂等扩展脚本，不覆盖订阅自带的 fake-ip-filter 或节点。
func GenerateClashVergeScriptJS(meshPrefixes []string, goos string) string {
	prefixes := NormalizeMeshPrefixes(meshPrefixes)
	rules := directRulesForOS(goos)

	var b strings.Builder
	b.WriteString("// Clash Verge Rev / Mihomo Party 全局扩展脚本 (Script.js)\n")
	b.WriteString("// 导入位置：订阅 → 全局扩展脚本（Script.js）；保存后重新激活订阅。\n")
	b.WriteString("// 使用 Set 无损追加，不会覆盖原有规则或订阅自带的 fake-ip-filter。\n")
	b.WriteString("function main(config, profileName) {\n")
	b.WriteString("  const tongleDirectRules = [\n")
	for _, r := range rules {
		b.WriteString("    \"")
		b.WriteString(r)
		b.WriteString("\",\n")
	}
	b.WriteString("  ];\n")
	b.WriteString("  if (!Array.isArray(config.rules)) config.rules = [];\n")
	b.WriteString("  const ruleSet = new Set(config.rules);\n")
	b.WriteString("  const toPrepend = tongleDirectRules.filter((r) => !ruleSet.has(r));\n")
	b.WriteString("  if (toPrepend.length > 0) config.rules.unshift(...toPrepend);\n\n")
	b.WriteString("  const tongleFakeIPDomains = [\n")
	for _, f := range defaultFakeIPFilters {
		b.WriteString("    \"")
		b.WriteString(f)
		b.WriteString("\",\n")
	}
	b.WriteString("  ];\n")
	b.WriteString("  if (config.dns && config.dns.enable) {\n")
	b.WriteString("    if (config.dns[\"fake-ip-filter-mode\"] !== \"whitelist\") {\n")
	b.WriteString("      if (!Array.isArray(config.dns[\"fake-ip-filter\"])) config.dns[\"fake-ip-filter\"] = [];\n")
	b.WriteString("      const filterSet = new Set(config.dns[\"fake-ip-filter\"]);\n")
	b.WriteString("      for (const d of tongleFakeIPDomains) {\n")
	b.WriteString("        if (!filterSet.has(d)) {\n")
	b.WriteString("          config.dns[\"fake-ip-filter\"].push(d);\n")
	b.WriteString("          filterSet.add(d);\n")
	b.WriteString("        }\n")
	b.WriteString("      }\n")
	b.WriteString("    }\n")
	b.WriteString("    if (!config.dns[\"nameserver-policy\"] || typeof config.dns[\"nameserver-policy\"] !== \"object\") {\n")
	b.WriteString("      config.dns[\"nameserver-policy\"] = {};\n")
	b.WriteString("    }\n")
	b.WriteString("    const policyKey = \"+.ts.net,+.tailscale.com,+.tailscale.io\";\n")
	b.WriteString("    if (!config.dns[\"nameserver-policy\"][policyKey]) {\n")
	b.WriteString("      config.dns[\"nameserver-policy\"][policyKey] = [\n")
	b.WriteString("        \"https://doh.pub/dns-query\",\n")
	b.WriteString("        \"https://dns.alidns.com/dns-query\",\n")
	b.WriteString("      ];\n")
	b.WriteString("    }\n")
	b.WriteString("  }\n\n")
	b.WriteString("  const tongleExcludes = [\n")
	for _, p := range prefixes {
		b.WriteString("    \"")
		b.WriteString(p)
		b.WriteString("\",\n")
	}
	b.WriteString("  ];\n")
	b.WriteString("  if (config.tun && typeof config.tun === \"object\") {\n")
	b.WriteString("    if (!Array.isArray(config.tun[\"route-exclude-address\"])) config.tun[\"route-exclude-address\"] = [];\n")
	b.WriteString("    const exSet = new Set(config.tun[\"route-exclude-address\"]);\n")
	b.WriteString("    for (const cidr of tongleExcludes) {\n")
	b.WriteString("      if (!exSet.has(cidr)) {\n")
	b.WriteString("        config.tun[\"route-exclude-address\"].push(cidr);\n")
	b.WriteString("        exSet.add(cidr);\n")
	b.WriteString("      }\n")
	b.WriteString("    }\n")
	b.WriteString("  }\n")
	b.WriteString("  return config;\n")
	b.WriteString("}")
	return b.String()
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
	b.WriteString("# 注意：若原订阅已有大量 fake-ip-filter，建议改用「全局扩展脚本 (Script.js)」追加以避免覆盖原有列表。\n")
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
	if goos == "darwin" {
		b.WriteString("  - PROCESS-NAME,IPNExtension,DIRECT\n")
		b.WriteString("  - PROCESS-NAME,Tailscale,DIRECT\n")
	}
	for _, proc := range defaultDirectProcesses {
		name := proc
		if goos == "windows" {
			name += ".exe"
		}
		b.WriteString("  - PROCESS-NAME,")
		b.WriteString(name)
		b.WriteString(",DIRECT\n")
	}
	if goos == "darwin" {
		b.WriteString("  - PROCESS-NAME,Moonlight,DIRECT\n")
	} else if goos == "windows" {
		b.WriteString("  - PROCESS-NAME,Moonlight.exe,DIRECT\n")
	}
	b.WriteString("  - DOMAIN-SUFFIX,ts.net,DIRECT\n")
	b.WriteString("  - DOMAIN-SUFFIX,tailscale.com,DIRECT\n")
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
