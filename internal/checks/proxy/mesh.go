package proxy

import (
	"net/netip"
	"strings"

	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// classifyMeshIface 识别不作为代理的组网隧道网卡。
//
// 顺序很重要：先认 Tailscale，再排除带 fake-ip 的代理 TUN，最后才按
// 名称/展示名匹配 ZeroTier、EasyTier、WireGuard。代理关键词优先于组网
// 关键词，避免把用户命名为 "clash-zerotier" 之类的代理网卡误判成组网。
func classifyMeshIface(it platform.Interface) (kindName string, ok bool) {
	if platform.IsTailscale(it) {
		return "Tailscale", true
	}
	if platform.IsFakeIPTUN(it) {
		return "", false
	}

	lowName := strings.ToLower(it.Name)
	lowAll := strings.ToLower(it.Name + " " + it.DisplayName)
	for _, kw := range []string{"clash", "mihomo", "meta", "sing-box", "singbox", "nekoray", "v2ray", "xray"} {
		if strings.Contains(lowAll, kw) {
			return "", false
		}
	}
	if strings.HasPrefix(lowName, "zt") || strings.Contains(lowAll, "zerotier") {
		return "ZeroTier", true
	}
	if strings.HasPrefix(lowName, "easytier") || strings.HasPrefix(lowName, "et_") || strings.Contains(lowAll, "easytier") {
		return "EasyTier", true
	}
	if strings.HasPrefix(lowName, "wg") || strings.Contains(lowAll, "wireguard") {
		return "WireGuard", true
	}
	return "", false
}

// meshProbePlan 是 Run 内部准备执行的一次探针。
type meshProbePlan struct {
	meshName string
	iface    platform.Interface
	prefix   netip.Prefix
	target   netip.Addr
}

// planMeshProbes 找出需要探测的非 Tailscale 组网子网。
// 每个虚拟子网最多生成一个探针，顺序严格按 Ifaces 顺序及地址顺序排列。
func planMeshProbes(ifaces []platform.Interface, proxyTUNs []ProxyTUN) []meshProbePlan {
	excluded := make(map[string]bool, len(proxyTUNs))
	for _, pt := range proxyTUNs {
		excluded[pt.Iface.Name] = true
	}

	seenPrefix := make(map[netip.Prefix]bool)
	var out []meshProbePlan
	for _, it := range ifaces {
		if !it.Up || excluded[it.Name] {
			continue
		}
		kind, ok := classifyMeshIface(it)
		if !ok || kind == "Tailscale" {
			continue
		}
		for _, p := range it.Addrs {
			local, prefix, valid := meshPrefix4(p)
			if !valid || seenPrefix[prefix] {
				continue
			}
			target, valid := pickMeshProbeAddr(local, prefix)
			if !valid {
				continue
			}
			seenPrefix[prefix] = true
			out = append(out, meshProbePlan{
				meshName: kind,
				iface:    it,
				prefix:   prefix,
				target:   target,
			})
		}
	}
	return out
}

// meshPrefix4 过滤掉不能作为组网探针的 IPv4 前缀（环回、链路本地、/0、/31、/32）。
func meshPrefix4(p netip.Prefix) (netip.Addr, netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Addr{}, netip.Prefix{}, false
	}
	a := p.Addr().Unmap()
	if !a.Is4() || a.IsLoopback() || netx.Classify(a) == netx.ClassLinkLocal {
		return netip.Addr{}, netip.Prefix{}, false
	}
	bits := p.Bits()
	if p.Addr().Is4In6() {
		bits -= 96
	}
	if bits <= 0 || bits >= 31 {
		return netip.Addr{}, netip.Prefix{}, false
	}
	return a, netip.PrefixFrom(a, bits).Masked(), true
}

// pickMeshProbeAddr 构造同子网内一个不等于本机地址的探针目标。
// 只用于查询内核路由表（RouteTo），不会发送任何网络包。
func pickMeshProbeAddr(a netip.Addr, p netip.Prefix) (netip.Addr, bool) {
	a = a.Unmap()
	if !a.Is4() || !p.IsValid() {
		return netip.Addr{}, false
	}
	b := a.As4()
	switch {
	case b[3] == 2 || b[3] == 3:
		b[3] = 4
	case b[3] < 250:
		b[3]++
	default:
		b[3]--
	}
	cand := netip.AddrFrom4(b)
	if p.Contains(cand) && cand != a {
		return cand, true
	}

	// 小前缀（如 /30）下相邻字节可能越界，回退到另一个方向再试一次。
	b = a.As4()
	if b[3] > 0 {
		b[3]--
	} else {
		b[3]++
	}
	cand = netip.AddrFrom4(b)
	if p.Contains(cand) && cand != a {
		return cand, true
	}
	return netip.Addr{}, false
}
