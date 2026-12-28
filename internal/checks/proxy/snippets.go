package proxy

import (
	"fmt"
	"strings"
)

// mihomoRouteExcludeFix 返回 Mihomo / Clash Verge Rev 的 TUN 排除网段操作指引与配置片段。
func mihomoRouteExcludeFix() []string {
	return []string{
		"Clash Verge Rev 图形界面改法：设置 → TUN 模式（点右侧齿轮）→ 在「排除路由地址 / route-exclude-address」里加上 `100.64.0.0/10` 和 `fd7a:115c:a1e0::/48`，保存并重启 TUN。",
		`手写 Mihomo / Clash YAML 配置片段（与上方二选一）：
tun:
  route-exclude-address:
    - 100.64.0.0/10
    - fd7a:115c:a1e0::/48`,
		`如果你用的是 sing-box，在 inbound (type: tun) 里加上：
"route_exclude_address": ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]`,
	}
}

// dynamicMeshRouteExcludeFix 根据本机真实检测到的组网网段生成可直接复制的
// Mihomo / Clash Verge Rev 与 sing-box 排除配置。prefixes 会去重并保持原顺序。
func dynamicMeshRouteExcludeFix(prefixes []string) []string {
	seen := make(map[string]bool, len(prefixes))
	uniq := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		uniq = append(uniq, p)
	}
	if len(uniq) == 0 {
		uniq = append(uniq, "100.64.0.0/10")
	}

	inline := strings.Join(uniq, "`、`")
	yamlLines := make([]string, len(uniq))
	quoted := make([]string, len(uniq))
	for i, p := range uniq {
		yamlLines[i] = "    - " + p
		quoted[i] = `"` + p + `"`
	}

	return []string{
		fmt.Sprintf("Clash Verge Rev 图形界面改法：设置 → TUN 模式（点右侧齿轮）→ 在「排除路由地址 / route-exclude-address」里加上 `%s`，保存并重启 TUN。", inline),
		"手写 Mihomo / Clash YAML 配置片段（与上方二选一）：\ntun:\n  route-exclude-address:\n" + strings.Join(yamlLines, "\n"),
		fmt.Sprintf("如果你用的是 sing-box，在 inbound (type: tun) 里加上：\n\"route_exclude_address\": [%s]", strings.Join(quoted, ", ")),
	}
}

// magicDNSFakeIPFix 返回修复 MagicDNS 被 fake-ip 劫持的配置建议。
func magicDNSFakeIPFix() []string {
	return []string{
		`在 Clash / Mihomo 的配置文件 dns.fake-ip-filter 里加入 "+.ts.net"：
dns:
  fake-ip-filter:
    - "+.ts.net"`,
		"如果用 Clash Verge Rev，也可以在「设置 → Clash 内核/覆写」里追加上述 fake-ip-filter，然后重启 TUN。",
	}
}

// endpointViaTUNFix 返回外层打洞流量走代理 TUN 时的修复建议。
func endpointViaTUNFix() []string {
	return []string{
		`Windows（Clash / Mihomo）可在规则最前面加一条进程直连：
rules:
  - PROCESS-NAME,tailscaled.exe,DIRECT`,
		"macOS 说明：如果是命令行/官方独立版可尝试 `PROCESS-NAME,tailscaled,DIRECT`；若用的是 App Store 版 Tailscale，受系统沙盒限制分流不一定生效，需要极低延迟远程桌面时可暂时关掉代理的「TUN 模式」（改用系统代理即可）。",
		"也可把局域网直连网段（如对方设备在校园网内）确认好绕过，避免同校互连也进代理。",
	}
}

// dnsFakeIPHijackFix 返回主动探针发现 DNS fake-ip 劫持时的可复制规则片段。
func dnsFakeIPHijackFix(goos string) []string {
	filterSnippet := `在 Clash / Mihomo 的配置文件 dns.fake-ip-filter 里加入以下域名：
dns:
  fake-ip-filter:
    - "+.ts.net"
    - "+.home.arpa"
    - "+.lan"
    - "+.local"
    - "stun.*"`

	var procSnippet string
	if goos == "windows" {
		procSnippet = `同时在 rules 最前面为组网与串流进程加直连（Windows）：
rules:
  - PROCESS-NAME,tailscaled.exe,DIRECT
  - PROCESS-NAME,easytier-core.exe,DIRECT
  - PROCESS-NAME,zerotier-one_x64.exe,DIRECT
  - PROCESS-NAME,sunshine.exe,DIRECT`
	} else {
		procSnippet = `同时在 rules 最前面为组网与串流进程加直连（macOS / Linux）：
rules:
  - PROCESS-NAME,tailscaled,DIRECT
  - PROCESS-NAME,easytier-core,DIRECT
  - PROCESS-NAME,zerotier-one,DIRECT
  - PROCESS-NAME,sunshine,DIRECT`
	}

	return []string{
		filterSnippet,
		procSnippet,
		"修改后在 Clash Verge Rev / Mihomo 里重载配置并重启 TUN，再重跑 `tongle diagnose` 确认。",
	}
}
