package proxycfg

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var forbiddenSecrets = []string{
	"secret.node.example",
	"SUPER_SECRET_PASS",
	"SECRET_UUID_9999",
	"https://sub.secret.example/token_abc123",
	"token_abc123",
	"ADMIN_SECRET_42",
	"Hidden Node",
}

func assertNoSecrets(t *testing.T, label, content string, extraForbidden ...string) {
	t.Helper()
	for _, sec := range forbiddenSecrets {
		if strings.Contains(content, sec) {
			t.Fatalf("%s 泄露了敏感字段 %q：\n%s", label, sec, content)
		}
	}
	for _, sec := range extraForbidden {
		if sec != "" && strings.Contains(content, sec) {
			t.Fatalf("%s 泄露了路径或敏感信息 %q：\n%s", label, sec, content)
		}
	}
}

func copyFixture(t *testing.T, srcName, dstDir, dstName string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", srcName))
	if err != nil {
		t.Fatalf("读取 fixture %s 失败: %v", srcName, err)
	}
	dst := filepath.Join(dstDir, dstName)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		t.Fatalf("写入临时配置 %s 失败: %v", dst, err)
	}
	return dst
}

func TestDiscoverAndAuditMihomoPrivacyAndParsing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "io.github.clash-verge-rev.clash-verge-rev")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := copyFixture(t, "mihomo_partial.yaml", dir, "clash-verge.yaml")

	summary, err := DiscoverAndAudit("darwin", "", []string{dir})
	if err != nil {
		t.Fatalf("DiscoverAndAudit 返回错误: %v", err)
	}
	if summary == nil {
		t.Fatal("应成功解析 mihomo_partial.yaml")
	}
	if summary.ClientName != "Clash Verge Rev" || summary.Format != "mihomo-yaml" {
		t.Errorf("ClientName/Format 不符合预期: %+v", summary)
	}
	if summary.TUNEnabled == nil || !*summary.TUNEnabled {
		t.Errorf("TUNEnabled 应为 true: %+v", summary)
	}
	if summary.TUNStack != "mixed" {
		t.Errorf("TUNStack 应为 mixed，实际 %q", summary.TUNStack)
	}
	wantRoutes := []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}
	if !reflect.DeepEqual(summary.RouteExcludes, wantRoutes) {
		t.Errorf("RouteExcludes = %v，期望 %v", summary.RouteExcludes, wantRoutes)
	}
	if summary.DNSEnhancedMode != "fake-ip" {
		t.Errorf("DNSEnhancedMode = %q，期望 fake-ip", summary.DNSEnhancedMode)
	}
	wantFilters := []string{"+.lan"}
	if !reflect.DeepEqual(summary.FakeIPFilters, wantFilters) {
		t.Errorf("FakeIPFilters = %v，期望 %v", summary.FakeIPFilters, wantFilters)
	}

	rawJSON, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "AuditSummary(mihomo)", string(rawJSON), dir, cfgPath, "clash-verge.yaml")
}

func TestDiscoverAndAuditSingBoxPrivacyAndParsing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "sing-box")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := copyFixture(t, "singbox_tun.json", dir, "config.json")

	summary, err := DiscoverAndAudit("linux", "", []string{dir})
	if err != nil {
		t.Fatalf("DiscoverAndAudit 返回错误: %v", err)
	}
	if summary == nil {
		t.Fatal("应成功解析 singbox_tun.json")
	}
	if summary.ClientName != "sing-box" || summary.Format != "sing-box-json" {
		t.Errorf("ClientName/Format 不符合预期: %+v", summary)
	}
	if summary.TUNEnabled == nil || !*summary.TUNEnabled {
		t.Errorf("TUNEnabled 应为 true: %+v", summary)
	}
	if summary.TUNStack != "system" {
		t.Errorf("TUNStack 应为 system，实际 %q", summary.TUNStack)
	}
	wantRoutes := []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}
	if !reflect.DeepEqual(summary.RouteExcludes, wantRoutes) {
		t.Errorf("RouteExcludes = %v，期望 %v", summary.RouteExcludes, wantRoutes)
	}
	if summary.DNSEnhancedMode != "fake-ip" {
		t.Errorf("DNSEnhancedMode = %q，期望 fake-ip", summary.DNSEnhancedMode)
	}

	rawJSON, err := json.Marshal(summary)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSecrets(t, "AuditSummary(sing-box)", string(rawJSON), dir, cfgPath, "config.json")
}

func TestDiscoverAndAuditPrefersTUNEnabled(t *testing.T) {
	dirDisabled := t.TempDir()
	dirEnabled := t.TempDir()
	if err := os.WriteFile(filepath.Join(dirDisabled, "config.yaml"), []byte("tun:\n  enable: false\n  stack: lwip\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	copyFixture(t, "mihomo_complete.yaml", dirEnabled, "runtime.yaml")

	summary, err := DiscoverAndAudit("darwin", "", []string{dirDisabled, dirEnabled})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if summary == nil || summary.TUNEnabled == nil || !*summary.TUNEnabled {
		t.Fatalf("应优先返回 TUNEnabled=true 的配置: %+v", summary)
	}
	if summary.TUNStack != "gvisor" {
		t.Errorf("应命中第二个目录的配置，实际 stack=%q", summary.TUNStack)
	}

	// 空目录返回 (nil, nil)
	empty, err := DiscoverAndAudit("darwin", "", []string{t.TempDir()})
	if err != nil || empty != nil {
		t.Fatalf("空目录应返回 (nil, nil)，实际 (%+v, %v)", empty, err)
	}
}

func TestDiscoverAndAuditValidatorsAnd512KBLimit(t *testing.T) {
	// 验证 DNS disabled 时清空 DNSEnhancedMode，异常 stack/mode/filter 全被丢弃。
	badYAML := strings.Join([]string{
		"tun:",
		"  enable: true",
		"  stack: evil-stack",
		"  route-exclude-address:",
		"    - 100.64.0.1/10",
		"    - not-a-cidr",
		"dns:",
		"  enhanced-mode: fake-ip",
		"  fake-ip-range: 28.0.0.1/8",
		"  enable: false",
		"  fake-ip-filter:",
		"    - \"geosite:cn\"",
		"    - \"a/b\"",
		"    - \"user@host\"",
		"    - \"a?b=1&c=2\"",
		"    - \"has space\"",
		"    - \"" + strings.Repeat("a", 65) + "\"",
		"    - \"+.ts.net\"",
	}, "\n")
	s, ok := scanMihomoYAML(strings.NewReader(badYAML))
	if !ok || s == nil {
		t.Fatal("应成功扫描 YAML")
	}
	if s.TUNStack != "" {
		t.Errorf("非法 stack 应被丢弃，实际 %q", s.TUNStack)
	}
	if s.DNSEnhancedMode != "" {
		t.Errorf("dns.enable=false 时 DNSEnhancedMode 应为空，实际 %q", s.DNSEnhancedMode)
	}
	if s.FakeIPRange != "" {
		t.Errorf("dns.enable=false 时 FakeIPRange 应为空，实际 %q", s.FakeIPRange)
	}

	customRangeYAML := "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 28.0.0.1/8\n"
	cr, ok := scanMihomoYAML(strings.NewReader(customRangeYAML))
	if !ok || cr.FakeIPRange != "28.0.0.0/8" {
		t.Errorf("应提取 fake-ip-range=28.0.0.0/8，实际 (%+v, %v)", cr, ok)
	}
	invalidRangeYAML := "dns:\n  enable: true\n  enhanced-mode: fake-ip\n  fake-ip-range: 0.0.0.0/0\n"
	if ir, ok := scanMihomoYAML(strings.NewReader(invalidRangeYAML)); ok && ir.FakeIPRange != "" {
		t.Errorf("应拒绝过宽 fake-ip-range /0，实际 %q", ir.FakeIPRange)
	}
	sbRangeJSON := `{"inbounds":[{"type":"tun","stack":"system"}],"dns":{"fakeip":{"enabled":true,"inet4_range":"28.0.0.1/8"}}}`
	if sr, ok := decodeSingBoxJSON(strings.NewReader(sbRangeJSON)); !ok || sr.FakeIPRange != "28.0.0.0/8" {
		t.Errorf("sing-box 应提取 inet4_range=28.0.0.0/8，实际 (%+v, %v)", sr, ok)
	}
	if !reflect.DeepEqual(s.RouteExcludes, []string{"100.64.0.1/10"}) {
		t.Errorf("RouteExcludes = %v", s.RouteExcludes)
	}
	if !reflect.DeepEqual(s.FakeIPFilters, []string{"+.ts.net"}) {
		t.Errorf("FakeIPFilters = %v", s.FakeIPFilters)
	}

	// 验证单文件超过 512 KB 时不会 OOM 或读取尾部段落的秘密。
	largeDir := t.TempDir()
	var b strings.Builder
	b.WriteString("proxies:\n")
	padLine := "  - name: " + strings.Repeat("x", 100) + "\n"
	for b.Len() < maxInspectBytes+4096 {
		b.WriteString(padLine)
	}
	b.WriteString("tun:\n  enable: true\n  stack: mixed\n")
	if err := os.WriteFile(filepath.Join(largeDir, "config.yaml"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	bigRes, err := DiscoverAndAudit("linux", "", []string{largeDir})
	if err != nil || bigRes != nil {
		t.Fatalf("超过 512 KB 后的尾部段落不应被读取，实际 (%+v, %v)", bigRes, err)
	}
}

func TestOverrideGenerators(t *testing.T) {
	got := NormalizeMeshPrefixes([]string{"192.168.192.1/24", "invalid", "100.64.0.0/10", "10.144.144.0/24", "10.144.144.0/24"})
	want := []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48", "10.144.144.0/24", "192.168.192.0/24"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("NormalizeMeshPrefixes = %v，期望 %v", got, want)
	}

	macYAML := GenerateClashVergeMergeYAML([]string{"10.144.144.0/24"}, "darwin")
	assertNoSecrets(t, "GenerateClashVergeMergeYAML(darwin)", macYAML)
	for _, wantSub := range []string{
		"tun:\n  route-exclude-address:\n    - 100.64.0.0/10\n    - fd7a:115c:a1e0::/48\n    - 10.144.144.0/24",
		"dns:\n  fake-ip-filter:",
		"    - \"+.ts.net\"",
		"    - \"+.tailscale.com\"",
		"    - \"+.derp.tailscale.com\"",
		"    - \"stun.*\"",
		"    - \"stun.*.*\"",
		"    - \"+.stun.*\"",
		"    - \"+.stun.*.*\"",
		"    - \"+.lan\"",
		"    - \"+.local\"",
		"    - \"+.home.arpa\"",
		"prepend-rules:\n  - PROCESS-NAME,IPNExtension,DIRECT",
		"  - PROCESS-NAME,Tailscale,DIRECT",
		"  - PROCESS-NAME,tailscaled,DIRECT",
		"  - PROCESS-NAME,easytier-core,DIRECT",
		"  - PROCESS-NAME,zerotier-one,DIRECT",
		"  - PROCESS-NAME,sunshine,DIRECT",
		"  - PROCESS-NAME,Moonlight,DIRECT",
		"  - DOMAIN-SUFFIX,ts.net,DIRECT",
		"  - DOMAIN-SUFFIX,tailscale.com,DIRECT",
	} {
		if !strings.Contains(macYAML, wantSub) {
			t.Errorf("macOS Merge YAML 缺少 %q：\n%s", wantSub, macYAML)
		}
	}
	if strings.Contains(macYAML, ".exe") {
		t.Errorf("macOS Merge YAML 不应包含 .exe：\n%s", macYAML)
	}

	winYAML := GenerateClashVergeMergeYAML([]string{"10.144.144.0/24"}, "windows")
	assertNoSecrets(t, "GenerateClashVergeMergeYAML(windows)", winYAML)
	for _, wantProc := range []string{"tailscaled.exe", "easytier-core.exe", "zerotier-one.exe", "sunshine.exe", "Moonlight.exe"} {
		if !strings.Contains(winYAML, "PROCESS-NAME,"+wantProc+",DIRECT") {
			t.Errorf("Windows Merge YAML 缺少 %s：\n%s", wantProc, winYAML)
		}
	}
	for _, wantDom := range []string{"DOMAIN-SUFFIX,ts.net,DIRECT", "DOMAIN-SUFFIX,tailscale.com,DIRECT"} {
		if !strings.Contains(winYAML, wantDom) {
			t.Errorf("Windows Merge YAML 缺少 %s：\n%s", wantDom, winYAML)
		}
	}

	sbJSON := GenerateSingBoxTUNOverrideJSON([]string{"10.144.144.0/24", "192.168.192.0/24"})
	assertNoSecrets(t, "GenerateSingBoxTUNOverrideJSON", sbJSON)
	var parsed struct {
		Inbounds []struct {
			Type                string   `json:"type"`
			RouteExcludeAddress []string `json:"route_exclude_address"`
		} `json:"inbounds"`
		DNS struct {
			Rules []struct {
				DomainSuffix  []string `json:"domain_suffix"`
				DomainKeyword []string `json:"domain_keyword"`
				Server        string   `json:"server"`
			} `json:"rules"`
		} `json:"dns"`
	}
	if err := json.Unmarshal([]byte(sbJSON), &parsed); err != nil {
		t.Fatalf("GenerateSingBoxTUNOverrideJSON 不是合法 JSON: %v\n%s", err, sbJSON)
	}
	if len(parsed.Inbounds) != 1 || parsed.Inbounds[0].Type != "tun" {
		t.Fatalf("sing-box override inbounds 异常: %+v", parsed.Inbounds)
	}
	wantSB := []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48", "10.144.144.0/24", "192.168.192.0/24"}
	if !reflect.DeepEqual(parsed.Inbounds[0].RouteExcludeAddress, wantSB) {
		t.Errorf("sing-box route_exclude_address = %v，期望 %v", parsed.Inbounds[0].RouteExcludeAddress, wantSB)
	}
	if len(parsed.DNS.Rules) != 1 || len(parsed.DNS.Rules[0].DomainSuffix) == 0 {
		t.Errorf("sing-box dns.rules 异常: %+v", parsed.DNS.Rules)
	}

	macScript := GenerateClashVergeScriptJS([]string{"10.144.144.0/24"}, "darwin")
	assertNoSecrets(t, "GenerateClashVergeScriptJS(darwin)", macScript)
	for _, wantSub := range []string{
		"function main(config, profileName)",
		"PROCESS-NAME,IPNExtension,DIRECT",
		"PROCESS-NAME,Tailscale,DIRECT",
		"PROCESS-NAME,Moonlight,DIRECT",
		"DOMAIN-SUFFIX,tailscale.io,DIRECT",
		"\"+.tailscale.com\"",
		"\"stun.*.*\"",
		"\"10.144.144.0/24\"",
		"new Set(config.dns[\"fake-ip-filter\"])",
		"nameserver-policy",
		"https://doh.pub/dns-query",
		"https://dns.alidns.com/dns-query",
	} {
		if !strings.Contains(macScript, wantSub) {
			t.Errorf("macOS Script.js 缺少 %q：\n%s", wantSub, macScript)
		}
	}
	winScript := GenerateClashVergeScriptJS([]string{"10.144.144.0/24"}, "windows")
	assertNoSecrets(t, "GenerateClashVergeScriptJS(windows)", winScript)
	if !strings.Contains(winScript, "PROCESS-NAME,Moonlight.exe,DIRECT") || strings.Contains(winScript, "IPNExtension") {
		t.Errorf("Windows Script.js 进程规则异常：\n%s", winScript)
	}
	linuxScript := GenerateClashVergeScriptJS(nil, "linux")
	if strings.Contains(linuxScript, ".exe") || strings.Contains(linuxScript, "IPNExtension") {
		t.Errorf("Linux Script.js 进程规则异常：\n%s", linuxScript)
	}
}
