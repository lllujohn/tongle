package platform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/lllujohn/tongle/internal/netx"
)

// linuxRoute 是 `ip -j route ...` / `ip -j route get ...` 的单条记录。
//
// 常见输出（IPv4 默认路由）：
//
//	[{"dst":"default","gateway":"10.20.0.1","dev":"eth0","protocol":"static","metric":100}]
type linuxRoute struct {
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
	Prefsrc string `json:"prefsrc"`
	Metric  int    `json:"metric"`
	UID     int    `json:"uid"`
	Type    string `json:"type"`
}

// linuxLinkInfo 是 `ip -j link show` 里的 linkinfo 字段。
type linuxLinkInfo struct {
	Kind      string `json:"info_kind"`
	SlaveKind string `json:"info_slave_kind"`
}

// linuxLink 是 `ip -j link show` 的单条记录。
type linuxLink struct {
	IfIndex  int            `json:"ifindex"`
	IfName   string         `json:"ifname"`
	LinkType string         `json:"link_type"`
	Address  string         `json:"address"`
	LinkInfo *linuxLinkInfo `json:"linkinfo"`
}

// linuxNeigh 是 `ip -j neigh show` 的单条记录。
type linuxNeigh struct {
	Dst    string   `json:"dst"`
	Dev    string   `json:"dev"`
	LLAddr string   `json:"lladdr"`
	State  []string `json:"state"`
}

// decodeLinuxJSON 兼容 iproute2 在 0/1/N 条结果下的不同输出（空串 / 单对象 / 数组）。
func decodeLinuxJSON[T any](b []byte) ([]T, error) {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	switch b[0] {
	case '[':
		var out []T
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, fmt.Errorf("解析 iproute2 JSON 数组失败：%w", err)
		}
		return out, nil
	case '{':
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, fmt.Errorf("解析 iproute2 JSON 对象失败：%w", err)
		}
		return []T{one}, nil
	default:
		return nil, fmt.Errorf("iproute2 输出不是有效的 JSON：%q", string(b))
	}
}

// parseLinuxLinks 解析 `ip -j link show` 的输出。
func parseLinuxLinks(b []byte) ([]linuxLink, error) {
	return decodeLinuxJSON[linuxLink](b)
}

// parseLinuxPrefix 把 iproute2 的 dst 字段转成 Prefix：
//   - "default" -> 0.0.0.0/0 或 ::/0
//   - 带 "/" 的网段 -> 原样解析
//   - 裸 IP（route get 常见）-> /32 或 /128
func parseLinuxPrefix(s string, fam Family) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, false
	}
	if strings.EqualFold(s, "default") {
		if fam == IPv6 {
			return netip.MustParsePrefix("::/0"), true
		}
		return netip.MustParsePrefix("0.0.0.0/0"), true
	}
	if i := strings.IndexByte(s, '/'); i >= 0 {
		p, err := netip.ParsePrefix(stripScope(s[:i]) + s[i:])
		if err != nil {
			return netip.Prefix{}, false
		}
		return p, true
	}
	a, err := netip.ParseAddr(stripScope(s))
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	if a.Is6() {
		return netip.PrefixFrom(a, 128), true
	}
	return netip.Prefix{}, false
}

// parseLinuxGateway 解析下一跳；空值、0.0.0.0、:: 都表示直连。
func parseLinuxGateway(s string) netip.Addr {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}
	}
	a, err := netip.ParseAddr(stripScope(s))
	if err != nil {
		return netip.Addr{}
	}
	a = a.Unmap()
	if a.IsUnspecified() {
		return netip.Addr{}
	}
	return a
}

// inferLinuxFamily 在 parseLinuxDefaultRoute 没有 fam 参数时，
// 从网关/源地址/dst 推断这条路由属于 IPv4 还是 IPv6。
func inferLinuxFamily(e linuxRoute) Family {
	for _, s := range []string{e.Gateway, e.Prefsrc, e.Dst} {
		s = strings.TrimSpace(s)
		if s == "" || strings.EqualFold(s, "default") {
			continue
		}
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[:i]
		}
		a, err := netip.ParseAddr(stripScope(s))
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.IsUnspecified() {
			continue
		}
		if a.Is6() {
			return IPv6
		}
		if a.Is4() {
			return IPv4
		}
	}
	return IPv4
}

// linuxRouteFromEntry 把一条 iproute2 路由记录转成 Route。
func linuxRouteFromEntry(e linuxRoute, fam Family) (Route, bool) {
	dst, ok := parseLinuxPrefix(e.Dst, fam)
	if !ok {
		return Route{}, false
	}
	r := Route{
		Dst:     dst,
		Gateway: parseLinuxGateway(e.Gateway),
		Iface:   strings.TrimSpace(e.Dev),
		Metric:  e.Metric,
	}
	r.Raw = linuxRouteSummary(e, r)
	return r, true
}

func linuxRouteSummary(e linuxRoute, r Route) string {
	parts := make([]string, 0, 5)
	if s := strings.TrimSpace(e.Dst); s != "" {
		parts = append(parts, "dst="+s)
	} else if r.Dst.IsValid() {
		parts = append(parts, "dst="+r.Dst.String())
	}
	if r.Iface != "" {
		parts = append(parts, "dev="+r.Iface)
	}
	if s := strings.TrimSpace(e.Gateway); s != "" {
		parts = append(parts, "gw="+s)
	} else if r.Gateway.IsValid() {
		parts = append(parts, "gw="+r.Gateway.String())
	}
	if r.Metric != 0 {
		parts = append(parts, fmt.Sprintf("metric=%d", r.Metric))
	}
	return strings.Join(parts, " ")
}

// parseLinuxDefaultRoute 解析 `ip -j -4 route show default` 或 `-6` 的输出。
// 存在多条默认路由时选 Metric 最小的一条；没有默认路由返回 ErrNoRoute。
func parseLinuxDefaultRoute(b []byte) (Route, error) {
	entries, err := decodeLinuxJSON[linuxRoute](b)
	if err != nil {
		return Route{}, err
	}
	if len(entries) == 0 {
		return Route{}, ErrNoRoute
	}
	var best Route
	found := false
	for _, e := range entries {
		r, ok := linuxRouteFromEntry(e, inferLinuxFamily(e))
		if !ok || !r.Dst.IsValid() || r.Dst.Bits() != 0 {
			continue
		}
		if !found || r.Metric < best.Metric {
			best = r
			found = true
		}
	}
	if !found {
		return Route{}, ErrNoRoute
	}
	return best, nil
}

// parseLinuxRouteGet 解析 `ip -j route get <ip>` 的输出（取数组第 1 项）。
func parseLinuxRouteGet(b []byte) (Route, error) {
	entries, err := decodeLinuxJSON[linuxRoute](b)
	if err != nil {
		return Route{}, err
	}
	if len(entries) == 0 {
		return Route{}, ErrNoRoute
	}
	e := entries[0]
	if strings.TrimSpace(e.Dev) == "" {
		return Route{}, ErrNoRoute
	}
	r, ok := linuxRouteFromEntry(e, inferLinuxFamily(e))
	if !ok {
		// dst 解析不了时仍返回 dev/gw，Dst 用零值表示未知。
		r = Route{
			Gateway: parseLinuxGateway(e.Gateway),
			Iface:   strings.TrimSpace(e.Dev),
			Metric:  e.Metric,
		}
		r.Raw = linuxRouteSummary(e, r)
	}
	return r, nil
}

// parseLinuxRouteTable 解析 `ip -j -4 route show` / `-6` 的完整路由表。
func parseLinuxRouteTable(b []byte, fam Family) ([]Route, error) {
	entries, err := decodeLinuxJSON[linuxRoute](b)
	if err != nil {
		return nil, err
	}
	out := make([]Route, 0, len(entries))
	for _, e := range entries {
		r, ok := linuxRouteFromEntry(e, fam)
		if !ok {
			continue
		}
		if fam == IPv4 && !r.Dst.Addr().Is4() {
			continue
		}
		if fam == IPv6 && !r.Dst.Addr().Is6() {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// parseLinuxNeighbor 解析 `ip -j neigh show to <ip>` 的输出。
func parseLinuxNeighbor(b []byte, ip netip.Addr) (Neighbor, error) {
	if !ip.IsValid() {
		return Neighbor{}, ErrNotFound
	}
	entries, err := decodeLinuxJSON[linuxNeigh](b)
	if err != nil {
		return Neighbor{}, err
	}
	if len(entries) == 0 {
		return Neighbor{}, ErrNotFound
	}

	want := ip.Unmap()
	for _, e := range entries {
		entryIP := want
		if s := strings.TrimSpace(e.Dst); s != "" {
			a, perr := netip.ParseAddr(stripScope(s))
			if perr != nil {
				continue
			}
			a = a.Unmap()
			if a != want {
				continue
			}
			entryIP = a
		}

		state := mapLinuxNeighborState(e.State)
		var hw net.HardwareAddr
		if s := strings.TrimSpace(e.LLAddr); s != "" {
			if parsed, merr := net.ParseMAC(s); merr == nil && netx.IsUsableMAC(parsed) {
				hw = parsed
			}
		}
		if state == NeighIncomplete {
			hw = nil
		}
		return Neighbor{
			IP:    entryIP,
			MAC:   hw,
			State: state,
			Iface: strings.TrimSpace(e.Dev),
		}, nil
	}
	return Neighbor{}, ErrNotFound
}

// mapLinuxNeighborState 把 iproute2 的 state 数组映射成统一状态。
//
// 真实输出里 state 通常是单元素数组，但也可能是 ["PERMANENT","NOARP"] 这种组合。
func mapLinuxNeighborState(states []string) NeighborState {
	var reachable, stale, permanent, incomplete bool
	for _, s := range states {
		switch strings.ToUpper(strings.TrimSpace(s)) {
		case "REACHABLE", "DELAY", "PROBE":
			reachable = true
		case "STALE":
			stale = true
		case "PERMANENT", "NOARP":
			permanent = true
		case "INCOMPLETE", "FAILED":
			incomplete = true
		}
	}
	switch {
	case incomplete:
		return NeighIncomplete
	case reachable:
		return NeighReachable
	case permanent:
		return NeighPermanent
	case stale:
		return NeighStale
	default:
		return NeighUnknown
	}
}

var linuxTunnelKinds = map[string]bool{
	"tun":       true,
	"tap":       true,
	"wireguard": true,
	"sit":       true,
	"ipip":      true,
	"gre":       true,
	"gretap":    true,
	"ip6gre":    true,
	"ip6tnl":    true,
	"ip6gretap": true,
	"vti":       true,
	"vti6":      true,
}

var linuxVirtualKinds = map[string]bool{
	"bridge":     true,
	"veth":       true,
	"docker":     true,
	"virbr":      true,
	"bond":       true,
	"bond_slave": true,
	"vlan":       true,
	"macvlan":    true,
	"ipvlan":     true,
	"dummy":      true,
	"ifb":        true,
	"vrf":        true,
	"vxlan":      true,
	"geneve":     true,
}

// classifyLinuxLink 结合 linkinfo.info_kind 和网卡名判断类型。
func classifyLinuxLink(name string, l linuxLink) (IfKind, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if i := strings.IndexByte(n, '@'); i >= 0 {
		n = n[:i]
	}
	if n == "lo" || strings.EqualFold(l.LinkType, "loopback") {
		return KindLoopback, true
	}

	infoKind, slaveKind := "", ""
	if l.LinkInfo != nil {
		infoKind = strings.ToLower(strings.TrimSpace(l.LinkInfo.Kind))
		slaveKind = strings.ToLower(strings.TrimSpace(l.LinkInfo.SlaveKind))
	}
	if linuxTunnelKinds[infoKind] || linuxTunnelKinds[slaveKind] {
		return KindTunnel, true
	}
	if linuxVirtualKinds[infoKind] || linuxVirtualKinds[slaveKind] {
		return KindVirtual, true
	}

	switch {
	case strings.HasPrefix(n, "wl"):
		return KindWiFi, true
	case strings.HasPrefix(n, "eth"),
		strings.HasPrefix(n, "enp"),
		strings.HasPrefix(n, "eno"),
		strings.HasPrefix(n, "ens"),
		strings.HasPrefix(n, "end"):
		return KindEthernet, true
	case strings.HasPrefix(n, "docker"),
		strings.HasPrefix(n, "veth"),
		strings.HasPrefix(n, "virbr"),
		strings.HasPrefix(n, "bridge"),
		strings.HasPrefix(n, "br-"),
		strings.HasPrefix(n, "bond"):
		return KindVirtual, true
	case strings.HasPrefix(n, "tun"),
		strings.HasPrefix(n, "tap"),
		strings.HasPrefix(n, "wg"),
		strings.HasPrefix(n, "zt"),
		strings.HasPrefix(n, "tailscale"),
		strings.HasPrefix(n, "wireguard"),
		strings.HasPrefix(n, "zerotier"),
		strings.HasPrefix(n, "easytier"),
		strings.HasPrefix(n, "clash"),
		strings.HasPrefix(n, "mihomo"),
		strings.HasPrefix(n, "sing-box"),
		strings.HasPrefix(n, "singbox"),
		strings.HasPrefix(n, "v2ray"),
		strings.HasPrefix(n, "xray"),
		strings.HasPrefix(n, "ipip"),
		strings.HasPrefix(n, "sit"),
		strings.HasPrefix(n, "gre"):
		return KindTunnel, true
	default:
		return KindUnknown, false
	}
}

// enrichLinuxInterfaces 用 `ip -j link show` 的结果细分网卡类型。
//
// 匹配顺序：先按网卡名，再按 ifindex 兜底；匹配不到时保留 listInterfaces 的猜测。
func enrichLinuxInterfaces(ifs []Interface, links []linuxLink) []Interface {
	if len(links) == 0 {
		return ifs
	}
	byName := make(map[string]linuxLink, len(links))
	byIndex := make(map[int]linuxLink, len(links))
	for _, l := range links {
		name := strings.TrimSpace(l.IfName)
		if i := strings.IndexByte(name, '@'); i >= 0 {
			name = name[:i]
		}
		if name != "" {
			byName[name] = l
		}
		if l.IfIndex > 0 {
			byIndex[l.IfIndex] = l
		}
	}

	out := make([]Interface, len(ifs))
	copy(out, ifs)
	for i := range out {
		link, ok := byName[out[i].Name]
		if !ok && out[i].Index > 0 {
			link, ok = byIndex[out[i].Index]
		}
		if !ok {
			continue
		}
		if k, ok := classifyLinuxLink(out[i].Name, link); ok {
			out[i].Kind = k
		}
	}
	return out
}
