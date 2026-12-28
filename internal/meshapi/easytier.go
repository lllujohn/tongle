// Package meshapi 读取 EasyTier 与 ZeroTier 本地 CLI 的 JSON 状态输出。
//
// 所有外部命令均通过 sysexec.Runner 执行，解析函数无系统后缀且兼容常见字段命名差异，
// 方便在任何平台离线单测。
package meshapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// EasyTierStatus 表示汇总后的 EasyTier 节点与邻居状态。
type EasyTierStatus struct {
	Node  *EasyTierNode
	Peers []EasyTierPeer
}

// EasyTierNode 对应 `easytier-cli -o json node` 的主要字段。
type EasyTierNode struct {
	PeerID   string   `json:"peer_id"`
	Hostname string   `json:"hostname"`
	IPv4     string   `json:"ipv4"`
	Version  string   `json:"version"`
	NATType  string   `json:"nat_type"`
	Proxy    []string `json:"proxy_cidrs"`
	Listener []string `json:"listeners"`
}

// EasyTierPeer 对应 `easytier-cli -o json peer` 中的一条记录。
type EasyTierPeer struct {
	ID              string  `json:"id"`
	CIDR            string  `json:"cidr"`
	IPv4            string  `json:"ipv4"`
	Hostname        string  `json:"hostname"`
	Cost            string  `json:"cost"`
	LatMS           float64 `json:"lat_ms"`
	HasLat          bool    `json:"-"`
	LossRate        string  `json:"loss_rate"`
	TunnelProto     string  `json:"tunnel_proto"`
	NATType         string  `json:"nat_type"`
	Version         string  `json:"version"`
	NextHopHostname string  `json:"next_hop_hostname"`
}

// Name 返回适合展示的节点名。
func (p EasyTierPeer) Name() string {
	if s := strings.TrimSpace(p.Hostname); s != "" {
		return s
	}
	if s := strings.TrimSpace(p.IPv4); s != "" {
		return s
	}
	return strings.TrimSpace(p.ID)
}

// IsLocal 判断记录是否为本机节点。
func (p EasyTierPeer) IsLocal() bool {
	return strings.EqualFold(strings.TrimSpace(p.Cost), "local")
}

// IsDirect 判断是否为点对点直连（非本机，且 cost 为 p2p / 1）。
func (p EasyTierPeer) IsDirect() bool {
	if p.IsLocal() {
		return false
	}
	c := strings.ToLower(strings.TrimSpace(p.Cost))
	if c == "p2p" || strings.HasPrefix(c, "p2p") || c == "1" {
		return true
	}
	if n, err := strconv.Atoi(c); err == nil {
		return n == 1
	}
	return false
}

// SelfName 返回本机展示名，优先使用 Node，其次回退到 Local peer。
func (s *EasyTierStatus) SelfName() string {
	if s == nil {
		return ""
	}
	if s.Node != nil {
		if h := strings.TrimSpace(s.Node.Hostname); h != "" {
			return h
		}
		if ip := strings.TrimSpace(s.Node.IPv4); ip != "" {
			return ip
		}
		if id := strings.TrimSpace(s.Node.PeerID); id != "" {
			return id
		}
	}
	for _, p := range s.Peers {
		if p.IsLocal() {
			return p.Name()
		}
	}
	return ""
}

// flexString 兼容 JSON 字符串、数字或 null。
type flexString string

func (fs *flexString) UnmarshalJSON(data []byte) error {
	b := bytes.TrimSpace(data)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) {
		*fs = ""
		return nil
	}
	if b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*fs = flexString(s)
		return nil
	}
	*fs = flexString(string(b))
	return nil
}

func parseFlexFloat(s string) (float64, bool) {
	t := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(s), "ms"))
	if t == "" || t == "-" || strings.EqualFold(t, "n/a") || strings.EqualFold(t, "null") {
		return 0, false
	}
	v, err := strconv.ParseFloat(t, 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return v, true
}

func stripBOMAndSpace(b []byte) []byte {
	return bytes.TrimSpace(bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF}))
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

type rawEasyTierPeer struct {
	ID              flexString `json:"id"`
	CIDR            flexString `json:"cidr"`
	IPv4            flexString `json:"ipv4"`
	IPv4Addr        flexString `json:"ipv4_addr"`
	IPv4AddrCamel   flexString `json:"ipv4Addr"`
	Hostname        flexString `json:"hostname"`
	Cost            flexString `json:"cost"`
	LatMS           flexString `json:"lat_ms"`
	LatMSCamel      flexString `json:"latMs"`
	LatencyMS       flexString `json:"latency_ms"`
	LossRate        flexString `json:"loss_rate"`
	LossRateCamel   flexString `json:"lossRate"`
	TunnelProto     flexString `json:"tunnel_proto"`
	TunnelProtoCml  flexString `json:"tunnelProto"`
	Proto           flexString `json:"proto"`
	NATType         flexString `json:"nat_type"`
	NATTypeCamel    flexString `json:"natType"`
	Version         flexString `json:"version"`
	NextHopHostname flexString `json:"next_hop_hostname"`
	NextHopCamel    flexString `json:"nextHopHostname"`
	NextHop         flexString `json:"next_hop"`
	RouteNextHop    flexString `json:"route_next_hop"`
}

func (r rawEasyTierPeer) normalize() EasyTierPeer {
	latStr := firstNonEmpty(string(r.LatMS), string(r.LatMSCamel), string(r.LatencyMS))
	lat, hasLat := parseFlexFloat(latStr)
	return EasyTierPeer{
		ID:              strings.TrimSpace(string(r.ID)),
		CIDR:            strings.TrimSpace(string(r.CIDR)),
		IPv4:            firstNonEmpty(string(r.IPv4), string(r.IPv4Addr), string(r.IPv4AddrCamel)),
		Hostname:        strings.TrimSpace(string(r.Hostname)),
		Cost:            strings.TrimSpace(string(r.Cost)),
		LatMS:           lat,
		HasLat:          hasLat,
		LossRate:        firstNonEmpty(string(r.LossRate), string(r.LossRateCamel)),
		TunnelProto:     firstNonEmpty(string(r.TunnelProto), string(r.TunnelProtoCml), string(r.Proto)),
		NATType:         firstNonEmpty(string(r.NATType), string(r.NATTypeCamel)),
		Version:         strings.TrimSpace(string(r.Version)),
		NextHopHostname: firstNonEmpty(string(r.NextHopHostname), string(r.NextHopCamel), string(r.NextHop), string(r.RouteNextHop)),
	}
}

// ParseEasyTierPeers 解析 `easytier-cli -o json peer` 的 JSON 输出。
// 兼容顶层数组以及 {"peers": [...]} / {"data": [...]} 等包装形态。
func ParseEasyTierPeers(data []byte) ([]EasyTierPeer, error) {
	clean := stripBOMAndSpace(data)
	if len(clean) == 0 {
		return nil, errors.New("easytier peer 输出为空")
	}
	var rawList []rawEasyTierPeer
	if clean[0] == '[' {
		if err := json.Unmarshal(clean, &rawList); err != nil {
			return nil, fmt.Errorf("解析 easytier peer 列表失败：%w", err)
		}
	} else {
		var wrap struct {
			Peers json.RawMessage `json:"peers"`
			Peer  json.RawMessage `json:"peer"`
			Data  json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(clean, &wrap); err != nil {
			return nil, fmt.Errorf("解析 easytier peer 对象失败：%w", err)
		}
		var payload json.RawMessage
		switch {
		case len(bytes.TrimSpace(wrap.Peers)) > 0:
			payload = wrap.Peers
		case len(bytes.TrimSpace(wrap.Peer)) > 0:
			payload = wrap.Peer
		case len(bytes.TrimSpace(wrap.Data)) > 0:
			payload = wrap.Data
		default:
			return nil, errors.New("easytier peer JSON 缺少 peers 数组")
		}
		if err := json.Unmarshal(payload, &rawList); err != nil {
			return nil, fmt.Errorf("解析 easytier peer 内层数组失败：%w", err)
		}
	}
	out := make([]EasyTierPeer, 0, len(rawList))
	for _, r := range rawList {
		out = append(out, r.normalize())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Name() < out[j].Name()
	})
	return out, nil
}

type rawEasyTierNode struct {
	PeerID      flexString      `json:"peer_id"`
	PeerIDCamel flexString      `json:"peerId"`
	ID          flexString      `json:"id"`
	Hostname    flexString      `json:"hostname"`
	IPv4Addr    flexString      `json:"ipv4_addr"`
	IPv4Camel   flexString      `json:"ipv4Addr"`
	IPv4        flexString      `json:"ipv4"`
	VirtualIP   flexString      `json:"virtual_ip"`
	Version     flexString      `json:"version"`
	NATType     flexString      `json:"nat_type"`
	NATCamel    flexString      `json:"natType"`
	StunInfo    json.RawMessage `json:"stun_info"`
	ProxyCIDRs  []string        `json:"proxy_cidrs"`
	Listeners   []string        `json:"listeners"`
}

func (r rawEasyTierNode) normalize() *EasyTierNode {
	nat := firstNonEmpty(string(r.NATType), string(r.NATCamel))
	if nat == "" && len(bytes.TrimSpace(r.StunInfo)) > 0 {
		var stun struct {
			UDPNATType flexString `json:"udp_nat_type"`
		}
		if err := json.Unmarshal(r.StunInfo, &stun); err == nil {
			nat = strings.TrimSpace(string(stun.UDPNATType))
		}
	}
	return &EasyTierNode{
		PeerID:   firstNonEmpty(string(r.PeerID), string(r.PeerIDCamel), string(r.ID)),
		Hostname: strings.TrimSpace(string(r.Hostname)),
		IPv4:     firstNonEmpty(string(r.IPv4Addr), string(r.IPv4Camel), string(r.IPv4), string(r.VirtualIP)),
		Version:  strings.TrimSpace(string(r.Version)),
		NATType:  nat,
		Proxy:    append([]string(nil), r.ProxyCIDRs...),
		Listener: append([]string(nil), r.Listeners...),
	}
}

// ParseEasyTierNode 解析 `easytier-cli -o json node` 的 JSON 输出。
// 兼容单对象、单元素数组以及 {"node": {...}} / {"data": {...}} 包装。
func ParseEasyTierNode(data []byte) (*EasyTierNode, error) {
	clean := stripBOMAndSpace(data)
	if len(clean) == 0 {
		return nil, errors.New("easytier node 输出为空")
	}
	if clean[0] == '[' {
		var list []rawEasyTierNode
		if err := json.Unmarshal(clean, &list); err != nil {
			return nil, fmt.Errorf("解析 easytier node 数组失败：%w", err)
		}
		if len(list) == 0 {
			return nil, errors.New("easytier node 数组为空")
		}
		return list[0].normalize(), nil
	}
	var wrap struct {
		Node json.RawMessage `json:"node"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(clean, &wrap); err == nil {
		var inner json.RawMessage
		if len(bytes.TrimSpace(wrap.Node)) > 0 {
			inner = wrap.Node
		} else if len(bytes.TrimSpace(wrap.Data)) > 0 {
			inner = wrap.Data
		}
		if len(inner) > 0 {
			var raw rawEasyTierNode
			if err := json.Unmarshal(inner, &raw); err != nil {
				return nil, fmt.Errorf("解析 easytier node 内层对象失败：%w", err)
			}
			return raw.normalize(), nil
		}
	}
	var raw rawEasyTierNode
	if err := json.Unmarshal(clean, &raw); err != nil {
		return nil, fmt.Errorf("解析 easytier node 对象失败：%w", err)
	}
	return raw.normalize(), nil
}

// FindCLI 通过 sysexec.Runner 查找指定组网 CLI（如 "easytier-cli" / "zerotier-cli"）。
func FindCLI(ctx context.Context, r sysexec.Runner, tool string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if r == nil {
		return "", fmt.Errorf("%w: %s", sysexec.ErrNotFound, tool)
	}
	candidates := []string{tool}
	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "easytier-cli":
		candidates = append(candidates, "easytier-cli.exe")
	case "zerotier-cli":
		candidates = append(candidates, "zerotier-cli.bat", "zerotier-cli.exe")
	}
	for _, name := range candidates {
		if p, err := r.LookPath(name); err == nil {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: %s", sysexec.ErrNotFound, tool)
}

// GetEasyTierStatus 执行 `<cli> -o json node` 与 `<cli> -o json peer` 并解析。
// 若其中一个子命令成功、另一个不可用，仍返回已取得的部分数据。
func GetEasyTierStatus(ctx context.Context, r sysexec.Runner, cli string) (*EasyTierStatus, error) {
	if r == nil {
		return nil, errors.New("缺少系统命令执行器")
	}
	st := &EasyTierStatus{}
	var nodeErr, peerErr error

	if res, err := r.Run(ctx, cli, "-o", "json", "node"); err != nil {
		nodeErr = err
	} else if n, perr := ParseEasyTierNode(res.Stdout); perr != nil {
		nodeErr = fmt.Errorf("%w（退出码 %d，stderr：%s）", perr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	} else {
		st.Node = n
	}

	if res, err := r.Run(ctx, cli, "-o", "json", "peer"); err != nil {
		peerErr = err
	} else if peers, perr := ParseEasyTierPeers(res.Stdout); perr != nil {
		peerErr = fmt.Errorf("%w（退出码 %d，stderr：%s）", perr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	} else {
		st.Peers = peers
	}

	if st.Node == nil && len(st.Peers) == 0 {
		if peerErr != nil && nodeErr != nil {
			return nil, fmt.Errorf("读取 EasyTier 状态失败：node=%v; peer=%v", nodeErr, peerErr)
		}
		if peerErr != nil {
			return nil, peerErr
		}
		if nodeErr != nil {
			return nil, nodeErr
		}
	}
	return st, nil
}
