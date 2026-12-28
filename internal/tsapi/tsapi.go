// Package tsapi 读取 Tailscale 本地状态（tailscale status --json）。
//
// 封装 tailscale status / ping / netcheck 的只读调用与解析。
// 字段取自 tailscale 的 ipnstate.Status，只保留 tongle 用得到的部分；未知字段自动忽略，
// 所以 Tailscale 升级新增字段不会导致解析失败。
package tsapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// Status 对应 `tailscale status --json` 的顶层结构。
type Status struct {
	Version        string                 `json:"Version"`
	BackendState   string                 `json:"BackendState"` // Running / Stopped / NeedsLogin / Starting / NoState
	Self           *PeerStatus            `json:"Self"`
	Peer           map[string]*PeerStatus `json:"Peer"`
	MagicDNSSuffix string                 `json:"MagicDNSSuffix"`
	Health         []string               `json:"Health"`
}

// PeerStatus 是一台设备的状态。
type PeerStatus struct {
	HostName      string    `json:"HostName"`
	DNSName       string    `json:"DNSName"` // 例如 "my-pc.tail1234.ts.net."
	OS            string    `json:"OS"`
	TailscaleIPs  []string  `json:"TailscaleIPs"`
	Addrs         []string  `json:"Addrs"`     // 对方上报的候选端点（ip:port），可能为空
	CurAddr       string    `json:"CurAddr"`   // 非空 = 当前直连地址
	Relay         string    `json:"Relay"`     // DERP 区域代码，如 "hkg"
	PeerRelay     string    `json:"PeerRelay"` // 新版 Tailscale 的 peer relay，可能为空
	Online        bool      `json:"Online"`
	Active        bool      `json:"Active"` // 最近有流量
	ExitNode      bool      `json:"ExitNode"`
	LastHandshake time.Time `json:"LastHandshake"`
}

// ConnKind 是连接方式。
type ConnKind string

const (
	ConnDirect  ConnKind = "direct"
	ConnRelay   ConnKind = "relay"
	ConnIdle    ConnKind = "idle" // 最近无流量，status 不能反映真实情况
	ConnOffline ConnKind = "offline"
)

// Conn 按 docs/RULES.md 的判定表给出连接方式。
func (p *PeerStatus) Conn() ConnKind {
	switch {
	case !p.Online:
		return ConnOffline
	case p.CurAddr != "":
		return ConnDirect
	case p.Active && (p.Relay != "" || p.PeerRelay != ""):
		return ConnRelay
	default:
		return ConnIdle
	}
}

// Name 返回最适合展示的设备名。
func (p *PeerStatus) Name() string {
	if p.DNSName != "" {
		return strings.SplitN(p.DNSName, ".", 2)[0]
	}
	return p.HostName
}

// IPs 返回解析后的 Tailscale 地址。
func (p *PeerStatus) IPs() []netip.Addr {
	var out []netip.Addr
	for _, s := range p.TailscaleIPs {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// Peers 返回按名字排序的设备列表（map 遍历顺序不稳定，输出前必须排序）。
func (s *Status) Peers() []*PeerStatus {
	out := make([]*PeerStatus, 0, len(s.Peer))
	for _, p := range s.Peer {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// ParseStatus 解析 `tailscale status --json` 的输出。
func ParseStatus(b []byte) (*Status, error) {
	var s Status
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("解析 tailscale status 失败：%w", err)
	}
	return &s, nil
}

// GetStatus 执行 `<cli> status --json` 并解析。
// 注意：Tailscale 未运行时该命令可能返回非 0 退出码，但 stdout 仍有 JSON（BackendState=Stopped），
// 所以先尝试解析 stdout，解析不了再报错。
func GetStatus(ctx context.Context, r sysexec.Runner, cli string) (*Status, error) {
	res, err := r.Run(ctx, cli, "status", "--json")
	if err != nil {
		return nil, err
	}
	s, perr := ParseStatus(res.Stdout)
	if perr != nil {
		return nil, fmt.Errorf("%w（退出码 %d，stderr：%s）", perr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	return s, nil
}
