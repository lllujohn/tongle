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
		"推荐（无损追加，不覆盖订阅原有白名单）：在 Clash Verge Rev / Mihomo Party 中通过 `tongle proxy-check --print-override --override-format clash-script`（或 Web UI 的 L3「导出扩展脚本 (.js)」）合入全局扩展脚本 `Script.js`，保存后重新激活订阅。",
		`备选（独立 Mihomo / 无原白名单时，直接写入配置文件 dns.fake-ip-filter）：
dns:
  fake-ip-filter:
    - "+.ts.net"
    - "+.tailscale.com"`,
	}
}

// endpointViaTUNFix 返回外层打洞流量走代理 TUN 时的修复建议。
func endpointViaTUNFix() []string {
	return []string{
		`Windows（Clash / Mihomo）可在规则最前面加进程直连：
rules:
  - PROCESS-NAME,tailscaled.exe,DIRECT
  - PROCESS-NAME,sunshine.exe,DIRECT
  - PROCESS-NAME,Moonlight.exe,DIRECT`,
		`macOS / Linux 说明：macOS 版 Tailscale.app 实际发包进程是 IPNExtension 与 Tailscale（独立/Linux 版为 tailscaled），可在规则最前面加入直连：
rules:
  - PROCESS-NAME,IPNExtension,DIRECT
  - PROCESS-NAME,Tailscale,DIRECT
  - PROCESS-NAME,tailscaled,DIRECT
  - PROCESS-NAME,Moonlight,DIRECT
  - DOMAIN-SUFFIX,tailscale.com,DIRECT`,
		"提示：Clash Verge Rev 建议优先用 `tongle proxy-check --print-override --override-format clash-script` 生成无损扩展脚本 `Script.js`；若沙盒扩展仍命中拆分路由且急需极低延迟串流，可暂时关闭代理「TUN 模式」（改用系统代理即可），并确认局域网直连网段已绕过。",
	}
}

// dnsFakeIPHijackFix 返回主动探针发现 DNS fake-ip 劫持时的可复制规则片段。
func dnsFakeIPHijackFix(goos string) []string {
	filterSnippet := `在 Clash / Mihomo 的配置文件 dns.fake-ip-filter 里加入以下域名（若原订阅已有大量列表，请改用下方推荐的 Script.js 无损追加）：
dns:
  fake-ip-filter:
    - "+.ts.net"
    - "+.tailscale.com"
    - "+.home.arpa"
    - "+.lan"
    - "+.local"
    - "stun.*"
    - "stun.*.*"`

	var procSnippet string
	switch goos {
	case "windows":
		procSnippet = `同时在 rules 最前面为组网与串流进程及域名加直连（Windows）：
rules:
  - PROCESS-NAME,tailscaled.exe,DIRECT
  - PROCESS-NAME,easytier-core.exe,DIRECT
  - PROCESS-NAME,zerotier-one_x64.exe,DIRECT
  - PROCESS-NAME,sunshine.exe,DIRECT
  - PROCESS-NAME,Moonlight.exe,DIRECT
  - DOMAIN-SUFFIX,ts.net,DIRECT
  - DOMAIN-SUFFIX,tailscale.com,DIRECT`
	case "darwin":
		procSnippet = `同时在 rules 最前面为组网与串流进程及域名加直连（macOS）：
rules:
  - PROCESS-NAME,IPNExtension,DIRECT
  - PROCESS-NAME,Tailscale,DIRECT
  - PROCESS-NAME,tailscaled,DIRECT
  - PROCESS-NAME,easytier-core,DIRECT
  - PROCESS-NAME,zerotier-one,DIRECT
  - PROCESS-NAME,sunshine,DIRECT
  - PROCESS-NAME,Moonlight,DIRECT
  - DOMAIN-SUFFIX,ts.net,DIRECT
  - DOMAIN-SUFFIX,tailscale.com,DIRECT`
	default:
		procSnippet = `同时在 rules 最前面为组网与串流进程及域名加直连（Linux）：
rules:
  - PROCESS-NAME,tailscaled,DIRECT
  - PROCESS-NAME,easytier-core,DIRECT
  - PROCESS-NAME,zerotier-one,DIRECT
  - PROCESS-NAME,sunshine,DIRECT
  - DOMAIN-SUFFIX,ts.net,DIRECT
  - DOMAIN-SUFFIX,tailscale.com,DIRECT`
	}

	return []string{
		filterSnippet,
		procSnippet,
		"Clash Verge Rev 推荐改用 `tongle proxy-check --print-override --override-format clash-script`（或 Web UI 的 L3「导出扩展脚本 (.js)」）以无损追加到 `Script.js`，避免 `Merge.yaml` 覆盖订阅自带的 fake-ip-filter；保存后重新激活订阅 / 重启 TUN，再重跑 `tongle diagnose` 确认。",
	}
}
