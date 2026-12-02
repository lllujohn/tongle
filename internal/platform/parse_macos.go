package platform

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/netx"
)

// parseHardwarePorts 解析 `networksetup -listallhardwareports` 的输出，返回 设备名 -> 硬件端口名 映射。
func parseHardwarePorts(b []byte) map[string]string {
	ports := make(map[string]string)
	var curPort string
	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(rawLine)
		switch {
		case line == "":
			curPort = ""
		case strings.HasPrefix(line, "Hardware Port:"):
			curPort = strings.TrimSpace(strings.TrimPrefix(line, "Hardware Port:"))
		case strings.HasPrefix(line, "Device:"):
			dev := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if curPort != "" && dev != "" {
				ports[dev] = curPort
			}
		}
	}
	return ports
}

// mergeMacHardwarePorts 用 networksetup 的端口名补充网卡的 DisplayName 与 Kind。
func mergeMacHardwarePorts(ifs []Interface, ports map[string]string) []Interface {
	if len(ports) == 0 {
		return ifs
	}
	out := make([]Interface, len(ifs))
	copy(out, ifs)
	for i := range out {
		port, ok := ports[out[i].Name]
		if !ok {
			continue
		}
		if out[i].Kind == KindTunnel || out[i].Kind == KindLoopback {
			continue
		}
		out[i].DisplayName = port
		if kind, ok := classifyMacPort(port); ok {
			out[i].Kind = kind
		}
	}
	return out
}

func classifyMacPort(port string) (IfKind, bool) {
	lp := strings.ToLower(port)
	switch {
	case strings.Contains(lp, "wi-fi") || strings.Contains(lp, "airport"):
		return KindWiFi, true
	case strings.Contains(lp, "thunderbolt bridge") || strings.Contains(lp, "bluetooth"):
		return KindVirtual, true
	case strings.Contains(lp, "ethernet") || strings.Contains(lp, "lan") || strings.Contains(lp, "usb 10/100"):
		return KindEthernet, true
	case strings.Contains(lp, "thunderbolt"):
		return KindVirtual, true
	default:
		return KindUnknown, false
	}
}

// parseRouteGet 解析 `route -n get ...` 的输出。
func parseRouteGet(b []byte, fam Family) (Route, error) {
	text := string(b)
	lower := strings.ToLower(text)
	if strings.Contains(lower, "not in table") ||
		strings.Contains(lower, "writing to routing socket") ||
		strings.Contains(lower, "bad address") {
		return Route{}, ErrNoRoute
	}

	var r Route
	var dstStr, maskStr, gwStr string
	var summary []string

	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(line[:idx]))
		v := strings.TrimSpace(line[idx+1:])
		switch k {
		case "route to":
			summary = append(summary, "route_to="+v)
		case "destination":
			dstStr = v
			summary = append(summary, "dst="+v)
		case "mask":
			maskStr = v
			summary = append(summary, "mask="+v)
		case "gateway":
			gwStr = v
			summary = append(summary, "gw="+v)
		case "interface":
			r.Iface = v
			summary = append(summary, "iface="+v)
		}
	}

	if r.Iface == "" {
		return Route{}, ErrNoRoute
	}

	if gwStr != "" && !strings.HasPrefix(strings.ToLower(gwStr), "link#") {
		if gw, err := netip.ParseAddr(stripScope(gwStr)); err == nil {
			r.Gateway = gw.Unmap()
		}
	}

	r.Dst = buildRouteGetPrefix(dstStr, maskStr, fam)
	if len(summary) > 0 {
		r.Raw = strings.Join(summary, " ")
	} else {
		r.Raw = strings.TrimSpace(string(bytes.TrimSpace(b)))
	}
	return r, nil
}

func buildRouteGetPrefix(dstStr, maskStr string, fam Family) netip.Prefix {
	if dstStr == "" {
		return netip.Prefix{}
	}
	if dstStr == "default" {
		if fam == IPv6 {
			return netip.MustParsePrefix("::/0")
		}
		return netip.MustParsePrefix("0.0.0.0/0")
	}
	if dstStr == "::" && maskStr == "default" {
		return netip.MustParsePrefix("::/0")
	}

	dstIP, err := netip.ParseAddr(stripScope(dstStr))
	if err != nil {
		return netip.Prefix{}
	}
	dstIP = dstIP.Unmap()

	if maskStr == "" {
		if dstIP.Is4() {
			return netip.PrefixFrom(dstIP, 32)
		}
		return netip.PrefixFrom(dstIP, 128)
	}
	if maskStr == "default" {
		return netip.PrefixFrom(dstIP, 0)
	}
	if ones, ok := parseRouteMask(maskStr, dstIP.Is4()); ok {
		return netip.PrefixFrom(dstIP, ones)
	}
	return netip.Prefix{}
}

func parseRouteMask(maskStr string, is4 bool) (int, bool) {
	if addr, err := netip.ParseAddr(stripScope(maskStr)); err == nil {
		addr = addr.Unmap()
		if is4 && addr.Is4() {
			ones, bits := net.IPMask(addr.AsSlice()).Size()
			if bits == 32 {
				return ones, true
			}
		}
		if !is4 && addr.Is6() {
			ones, bits := net.IPMask(addr.AsSlice()).Size()
			if bits == 128 {
				return ones, true
			}
		}
		return 0, false
	}
	if is4 {
		h := strings.TrimPrefix(strings.ToLower(maskStr), "0x")
		if len(h) == 8 {
			if v, err := strconv.ParseUint(h, 16, 32); err == nil {
				var buf [4]byte
				binary.BigEndian.PutUint32(buf[:], uint32(v))
				ones, bits := net.IPMask(buf[:]).Size()
				if bits == 32 {
					return ones, true
				}
			}
		}
	}
	return 0, false
}

// parseBSDPrefix 解析 macOS `netstat -rn` 中的 BSD 缩写网段，如 "default"、"1"、"64/2"、"10.20/22"、"fe80::%en0/64"。
func parseBSDPrefix(s string, fam Family) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, false
	}
	if s == "default" {
		if fam == IPv6 {
			return netip.MustParsePrefix("::/0"), true
		}
		return netip.MustParsePrefix("0.0.0.0/0"), true
	}

	if fam == IPv6 {
		if idx := strings.IndexByte(s, '/'); idx >= 0 {
			p, err := netip.ParsePrefix(stripScope(s[:idx]) + s[idx:])
			if err != nil {
				return netip.Prefix{}, false
			}
			return p, true
		}
		a, err := netip.ParseAddr(stripScope(s))
		if err != nil || !a.Is6() {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(a, 128), true
	}

	// IPv4 BSD 缩写格式
	base := s
	bitsStr := ""
	hasSlash := false
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		base = s[:idx]
		bitsStr = s[idx+1:]
		hasSlash = true
	}
	segs := strings.Split(base, ".")
	if len(segs) < 1 || len(segs) > 4 {
		return netip.Prefix{}, false
	}
	ones := len(segs) * 8
	for len(segs) < 4 {
		segs = append(segs, "0")
	}
	full := strings.Join(segs, ".")
	if hasSlash {
		p, err := netip.ParsePrefix(full + "/" + bitsStr)
		if err != nil || !p.Addr().Is4() {
			return netip.Prefix{}, false
		}
		return p, true
	}
	p, err := netip.ParsePrefix(fmt.Sprintf("%s/%d", full, ones))
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p, true
}

// parseNetstatTable 解析 `netstat -rn -f inet` / `-f inet6` 输出。
func parseNetstatTable(b []byte, fam Family) []Route {
	var routes []Route
	inTable := false
	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "Destination ") || strings.HasPrefix(line, "Destination\t") {
			inTable = true
			continue
		}
		if !inTable {
			continue
		}
		// macOS netstat -rn 有时会在后面接其他协议族的表头，遇到新的表头时重新对齐或停止。
		if strings.HasPrefix(line, "Internet") || strings.HasPrefix(line, "Routing") {
			inTable = false
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 4 {
			continue
		}
		dst, ok := parseBSDPrefix(fields[0], fam)
		if !ok {
			continue
		}
		var gw netip.Addr
		if a, err := netip.ParseAddr(stripScope(fields[1])); err == nil {
			a = a.Unmap()
			if (fam == IPv4 && a.Is4()) || (fam == IPv6 && a.Is6()) {
				gw = a
			}
		}
		routes = append(routes, Route{
			Dst:     dst,
			Gateway: gw,
			Iface:   fields[3],
			Raw:     line,
		})
	}
	return routes
}

// parseARP 解析 `arp -n <ip>` 输出。
func parseARP(b []byte, ip netip.Addr) (Neighbor, error) {
	want := ip.Unmap()
	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		if strings.Contains(strings.ToLower(line), "no entry") {
			return Neighbor{}, ErrNotFound
		}
		atIdx := strings.Index(line, " at ")
		onIdx := strings.Index(line, " on ")
		if atIdx < 0 || onIdx <= atIdx {
			continue
		}
		entryIP := want
		if l := strings.IndexByte(line[:atIdx], '('); l >= 0 {
			if r := strings.IndexByte(line[l+1:atIdx], ')'); r >= 0 {
				if parsed, err := netip.ParseAddr(line[l+1 : l+1+r]); err == nil {
					parsed = parsed.Unmap()
					if want.IsValid() && parsed != want {
						continue
					}
					entryIP = parsed
				}
			}
		}
		macToken := strings.TrimSpace(line[atIdx+4 : onIdx])
		restFields := strings.Fields(line[onIdx+4:])
		if len(restFields) == 0 {
			continue
		}
		iface := restFields[0]
		if macToken == "(incomplete)" {
			return Neighbor{
				IP:    entryIP,
				MAC:   nil,
				State: NeighIncomplete,
				Iface: iface,
			}, nil
		}
		hw, err := netx.ParseMAC(macToken)
		if err != nil || !netx.IsUsableMAC(hw) {
			return Neighbor{
				IP:    entryIP,
				MAC:   nil,
				State: NeighIncomplete,
				Iface: iface,
			}, nil
		}
		state := NeighReachable
		for _, tok := range restFields[1:] {
			if tok == "permanent" {
				state = NeighPermanent
				break
			}
		}
		return Neighbor{
			IP:    entryIP,
			MAC:   hw,
			State: state,
			Iface: iface,
		}, nil
	}
	return Neighbor{}, ErrNotFound
}

// parseNDP 解析 `ndp -n <ip>` 输出。
func parseNDP(b []byte, ip netip.Addr) (Neighbor, error) {
	want := ip.Unmap()
	for _, rawLine := range strings.Split(string(b), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "Neighbor ") {
			continue
		}
		if strings.Contains(strings.ToLower(line), "no entry") {
			return Neighbor{}, ErrNotFound
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		addrStr := stripScope(fields[0])
		parsed, err := netip.ParseAddr(addrStr)
		if err != nil {
			continue
		}
		parsed = parsed.Unmap()
		if want.IsValid() && parsed != want {
			continue
		}
		macToken := fields[1]
		iface := fields[2]
		if macToken == "(incomplete)" {
			return Neighbor{
				IP:    parsed,
				MAC:   nil,
				State: NeighIncomplete,
				Iface: iface,
			}, nil
		}
		hw, err := netx.ParseMAC(macToken)
		if err != nil || !netx.IsUsableMAC(hw) {
			return Neighbor{
				IP:    parsed,
				MAC:   nil,
				State: NeighIncomplete,
				Iface: iface,
			}, nil
		}
		st := NeighUnknown
		stTok := ""
		if len(fields) >= 5 {
			stTok = fields[4]
		} else if len(fields) == 4 && len(fields[3]) == 1 {
			stTok = fields[3]
		}
		switch stTok {
		case "R":
			st = NeighReachable
		case "S", "D", "P", "W":
			st = NeighStale
		case "I":
			st = NeighIncomplete
		default:
			st = NeighReachable
		}
		return Neighbor{
			IP:    parsed,
			MAC:   hw,
			State: st,
			Iface: iface,
		}, nil
	}
	return Neighbor{}, ErrNotFound
}

func stripScope(s string) string {
	if i := strings.IndexByte(s, '%'); i >= 0 {
		return s[:i]
	}
	return s
}
