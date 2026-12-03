package platform

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/lllujohn/tongle/internal/netx"
)

type psAdapter struct {
	InterfaceIndex       int    `json:"InterfaceIndex"`
	Name                 string `json:"Name"`
	InterfaceDescription string `json:"InterfaceDescription"`
	MediaType            string `json:"MediaType"`
	PhysicalMediaType    string `json:"PhysicalMediaType"`
}

type psRoute struct {
	InterfaceIndex    int    `json:"InterfaceIndex"`
	InterfaceAlias    string `json:"InterfaceAlias"`
	DestinationPrefix string `json:"DestinationPrefix"`
	NextHop           string `json:"NextHop"`
	RouteMetric       int    `json:"RouteMetric"`
	InterfaceMetric   int    `json:"InterfaceMetric"`
}

type psNeighbor struct {
	IPAddress        string `json:"IPAddress"`
	LinkLayerAddress string `json:"LinkLayerAddress"`
	InterfaceIndex   int    `json:"InterfaceIndex"`
	InterfaceAlias   string `json:"InterfaceAlias"`
	State            string `json:"State"`
}

// decodePSJSON 兼容 PowerShell ConvertTo-Json 在 0/1/N 条结果下的不同输出（空串 / 单对象 / 数组）。
func decodePSJSON[T any](b []byte) ([]T, error) {
	b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
	b = bytes.TrimSpace(b)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		return nil, nil
	}
	switch b[0] {
	case '[':
		var out []T
		if err := json.Unmarshal(b, &out); err != nil {
			return nil, fmt.Errorf("解析 PowerShell JSON 数组失败：%w", err)
		}
		return out, nil
	case '{':
		var one T
		if err := json.Unmarshal(b, &one); err != nil {
			return nil, fmt.Errorf("解析 PowerShell JSON 对象失败：%w", err)
		}
		return []T{one}, nil
	default:
		return nil, fmt.Errorf("PowerShell 输出不是有效的 JSON：%q", string(b))
	}
}

// parseWinAdapters 解析 Get-NetAdapter 的 JSON 输出。
func parseWinAdapters(b []byte) ([]psAdapter, error) {
	return decodePSJSON[psAdapter](b)
}

// mergeWinAdapters 用 Get-NetAdapter 信息修正 Windows 网卡的 Kind。
func mergeWinAdapters(ifs []Interface, adapters []psAdapter) []Interface {
	if len(adapters) == 0 {
		return ifs
	}
	byIndex := make(map[int]psAdapter, len(adapters))
	byName := make(map[string]psAdapter, len(adapters))
	for _, a := range adapters {
		if a.InterfaceIndex > 0 {
			byIndex[a.InterfaceIndex] = a
		}
		if a.Name != "" {
			byName[a.Name] = a
		}
	}
	out := make([]Interface, len(ifs))
	copy(out, ifs)
	for i := range out {
		if out[i].Kind == KindLoopback {
			continue
		}
		a, ok := byIndex[out[i].Index]
		if !ok {
			a, ok = byName[out[i].Name]
		}
		if !ok {
			continue
		}
		if k, ok := classifyWinAdapter(a); ok {
			out[i].Kind = k
		}
	}
	return out
}

func classifyWinAdapter(a psAdapter) (IfKind, bool) {
	desc := strings.ToLower(a.InterfaceDescription + " " + a.Name)
	for _, kw := range []string{
		"tailscale", "wireguard", "wintun", "mihomo", "clash",
		"sing-box", "singbox", "tap-windows", "zerotier", "openvpn",
		"easytier", "v2ray", "xray", "nekoray",
	} {
		if strings.Contains(desc, kw) {
			return KindTunnel, true
		}
	}
	for _, kw := range []string{
		"hyper-v", "vmware", "virtualbox", "bluetooth", "km-test",
		"teredo", "6to4", "ip-https", "isatap", "vethernet",
	} {
		if strings.Contains(desc, kw) {
			return KindVirtual, true
		}
	}
	pmt := strings.ToLower(a.PhysicalMediaType)
	mt := strings.ToLower(a.MediaType)
	switch {
	case strings.Contains(pmt, "802.11") || strings.Contains(pmt, "wireless") || strings.Contains(pmt, "wi-fi"):
		return KindWiFi, true
	case strings.Contains(pmt, "802.3") || strings.Contains(mt, "802.3"):
		return KindEthernet, true
	default:
		return KindUnknown, false
	}
}

// parseWinRoutes 解析 Get-NetRoute / Find-NetRoute 的 JSON 输出。
func parseWinRoutes(b []byte) ([]Route, error) {
	items, err := decodePSJSON[psRoute](b)
	if err != nil {
		return nil, err
	}
	out := make([]Route, 0, len(items))
	for _, it := range items {
		if it.DestinationPrefix == "" || (it.InterfaceAlias == "" && it.InterfaceIndex == 0) {
			continue
		}
		dst, err := netip.ParsePrefix(strings.TrimSpace(it.DestinationPrefix))
		if err != nil {
			continue
		}
		var gw netip.Addr
		nh := strings.TrimSpace(it.NextHop)
		if nh != "" && nh != "0.0.0.0" && nh != "::" {
			if a, err := netip.ParseAddr(stripScope(nh)); err == nil {
				gw = a.Unmap()
			}
		}
		metric := it.RouteMetric + it.InterfaceMetric
		gwStr := "on-link"
		if gw.IsValid() {
			gwStr = gw.String()
		}
		out = append(out, Route{
			Dst:     dst,
			Gateway: gw,
			Iface:   it.InterfaceAlias,
			IfIndex: it.InterfaceIndex,
			Metric:  metric,
			Raw:     fmt.Sprintf("%s via %s dev %s metric %d", dst, gwStr, it.InterfaceAlias, metric),
		})
	}
	return out, nil
}

func selectWinDefaultRoute(b []byte, fam Family) (Route, error) {
	routes, err := parseWinRoutes(b)
	if err != nil {
		return Route{}, err
	}
	return selectWinDefaultRouteFrom(routes, fam)
}

func selectWinDefaultRouteFrom(routes []Route, fam Family) (Route, error) {
	var best Route
	found := false
	for _, r := range routes {
		if !r.Dst.IsValid() || r.Dst.Bits() != 0 {
			continue
		}
		if (fam == IPv4 && !r.Dst.Addr().Is4()) || (fam == IPv6 && !r.Dst.Addr().Is6()) {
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

func selectWinRouteTo(b []byte, dst netip.Addr) (Route, error) {
	routes, err := parseWinRoutes(b)
	if err != nil {
		return Route{}, err
	}
	dst = dst.Unmap()
	var best Route
	found := false
	for _, r := range routes {
		if !r.Dst.IsValid() {
			continue
		}
		if dst.Is4() != r.Dst.Addr().Is4() {
			continue
		}
		if !found || r.Dst.Bits() > best.Dst.Bits() || (r.Dst.Bits() == best.Dst.Bits() && r.Metric < best.Metric) {
			best = r
			found = true
		}
	}
	if !found {
		return Route{}, ErrNoRoute
	}
	return best, nil
}

// parseWinNeighbors 解析 Get-NetNeighbor 的 JSON 输出。
func parseWinNeighbors(b []byte, wantIP netip.Addr) (Neighbor, error) {
	items, err := decodePSJSON[psNeighbor](b)
	if err != nil {
		return Neighbor{}, err
	}
	if len(items) == 0 {
		return Neighbor{}, ErrNotFound
	}
	want := wantIP.Unmap()
	var candidates []Neighbor
	for _, it := range items {
		ip := want
		if parsed, err := netip.ParseAddr(stripScope(strings.TrimSpace(it.IPAddress))); err == nil {
			parsed = parsed.Unmap()
			if want.IsValid() && parsed != want {
				continue
			}
			ip = parsed
		}
		st := mapWinNeighborState(it.State)
		hw, merr := netx.ParseMAC(it.LinkLayerAddress)
		if merr != nil || !netx.IsUsableMAC(hw) || st == NeighIncomplete {
			hw = nil
			if st != NeighIncomplete {
				st = NeighIncomplete
			}
		}
		candidates = append(candidates, Neighbor{
			IP:    ip,
			MAC:   hw,
			State: st,
			Iface: it.InterfaceAlias,
		})
	}
	if len(candidates) == 0 {
		return Neighbor{}, ErrNotFound
	}
	best := candidates[0]
	for _, c := range candidates[1:] {
		if winNeighborRank(c) > winNeighborRank(best) {
			best = c
		}
	}
	return best, nil
}

func mapWinNeighborState(s string) NeighborState {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "reachable":
		return NeighReachable
	case "stale", "delay", "probe":
		return NeighStale
	case "permanent":
		return NeighPermanent
	case "incomplete", "unreachable":
		return NeighIncomplete
	default:
		return NeighUnknown
	}
}

func winNeighborRank(n Neighbor) int {
	if !netx.IsUsableMAC(n.MAC) {
		return 0
	}
	switch n.State {
	case NeighReachable:
		return 4
	case NeighPermanent:
		return 3
	case NeighStale:
		return 2
	case NeighUnknown:
		return 1
	default:
		return 0
	}
}
