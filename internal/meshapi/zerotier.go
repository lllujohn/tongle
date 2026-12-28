package meshapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// ZeroTierStatus 表示汇总后的 ZeroTier 本机、网络与节点状态。
type ZeroTierStatus struct {
	Info     *ZeroTierInfo
	Networks []ZeroTierNetwork
	Peers    []ZeroTierPeer
}

// ZeroTierInfo 对应 `zerotier-cli -j info` 的主要字段。
type ZeroTierInfo struct {
	Address string `json:"address"`
	Version string `json:"version"`
	Online  bool   `json:"online"`
}

// ZeroTierNetwork 对应 `zerotier-cli -j listnetworks` 中的一条网络记录。
type ZeroTierNetwork struct {
	NWID              string   `json:"nwid"`
	Name              string   `json:"name"`
	Status            string   `json:"status"`
	Type              string   `json:"type"`
	MAC               string   `json:"mac"`
	PortDeviceName    string   `json:"portDeviceName"`
	AssignedAddresses []string `json:"assignedAddresses"`
}

// ZeroTierPath 表示 ZeroTier peer 的一条传输路径。
type ZeroTierPath struct {
	Active      bool   `json:"active"`
	Address     string `json:"address"`
	Expired     bool   `json:"expired"`
	LastReceive int64  `json:"lastReceive"`
	LastSend    int64  `json:"lastSend"`
	Preferred   bool   `json:"preferred"`
}

// ZeroTierPeer 对应 `zerotier-cli -j peers` 中的一条节点记录。
type ZeroTierPeer struct {
	Address string         `json:"address"`
	Latency int            `json:"latency"`
	Role    string         `json:"role"`
	Version string         `json:"version"`
	Paths   []ZeroTierPath `json:"paths"`
}

// ActivePath 返回优选且有效的直连路径（active && !expired）。
func (p ZeroTierPeer) ActivePath() (ZeroTierPath, bool) {
	var fallback ZeroTierPath
	hasFallback := false
	for _, path := range p.Paths {
		if !path.Active || path.Expired || strings.TrimSpace(path.Address) == "" {
			continue
		}
		if path.Preferred {
			return path, true
		}
		if !hasFallback {
			fallback = path
			hasFallback = true
		}
	}
	return fallback, hasFallback
}

// SelfName 返回最适合展示的 ZeroTier 本机标识。
func (s *ZeroTierStatus) SelfName() string {
	if s == nil {
		return ""
	}
	if s.Info != nil && strings.TrimSpace(s.Info.Address) != "" {
		return strings.TrimSpace(s.Info.Address)
	}
	for _, n := range s.Networks {
		if d := strings.TrimSpace(n.PortDeviceName); d != "" {
			return d
		}
		if name := strings.TrimSpace(n.Name); name != "" {
			return name
		}
		if n.NWID != "" {
			return n.NWID
		}
	}
	return ""
}

// ParseZeroTierInfo 解析 `zerotier-cli -j info` 的输出。
func ParseZeroTierInfo(data []byte) (*ZeroTierInfo, error) {
	clean := stripBOMAndSpace(data)
	if len(clean) == 0 {
		return nil, errors.New("zerotier info 输出为空")
	}
	var info ZeroTierInfo
	if err := json.Unmarshal(clean, &info); err != nil {
		return nil, fmt.Errorf("解析 zerotier info 失败：%w", err)
	}
	return &info, nil
}

type rawZeroTierNetwork struct {
	NWID              string   `json:"nwid"`
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	Status            string   `json:"status"`
	Type              string   `json:"type"`
	MAC               string   `json:"mac"`
	PortDeviceName    string   `json:"portDeviceName"`
	PortDeviceSnake   string   `json:"port_device_name"`
	AssignedAddresses []string `json:"assignedAddresses"`
	AssignedSnake     []string `json:"assigned_addresses"`
}

func (r rawZeroTierNetwork) normalize() ZeroTierNetwork {
	addrs := r.AssignedAddresses
	if len(addrs) == 0 {
		addrs = r.AssignedSnake
	}
	return ZeroTierNetwork{
		NWID:              firstNonEmpty(r.NWID, r.ID),
		Name:              strings.TrimSpace(r.Name),
		Status:            strings.TrimSpace(r.Status),
		Type:              strings.TrimSpace(r.Type),
		MAC:               strings.TrimSpace(r.MAC),
		PortDeviceName:    firstNonEmpty(r.PortDeviceName, r.PortDeviceSnake),
		AssignedAddresses: append([]string(nil), addrs...),
	}
}

// ParseZeroTierNetworks 解析 `zerotier-cli -j listnetworks` 的 JSON 输出。
// 兼容顶层数组及 {"networks": [...]} / {"data": [...]} 包装。
func ParseZeroTierNetworks(data []byte) ([]ZeroTierNetwork, error) {
	clean := stripBOMAndSpace(data)
	if len(clean) == 0 {
		return nil, errors.New("zerotier listnetworks 输出为空")
	}
	var rawList []rawZeroTierNetwork
	if clean[0] == '[' {
		if err := json.Unmarshal(clean, &rawList); err != nil {
			return nil, fmt.Errorf("解析 zerotier listnetworks 失败：%w", err)
		}
	} else {
		var wrap struct {
			Networks json.RawMessage `json:"networks"`
			Data     json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(clean, &wrap); err != nil {
			return nil, fmt.Errorf("解析 zerotier listnetworks 对象失败：%w", err)
		}
		var payload json.RawMessage
		if len(bytes.TrimSpace(wrap.Networks)) > 0 {
			payload = wrap.Networks
		} else if len(bytes.TrimSpace(wrap.Data)) > 0 {
			payload = wrap.Data
		} else {
			return nil, errors.New("zerotier listnetworks JSON 缺少 networks 数组")
		}
		if err := json.Unmarshal(payload, &rawList); err != nil {
			return nil, fmt.Errorf("解析 zerotier listnetworks 内层数组失败：%w", err)
		}
	}
	out := make([]ZeroTierNetwork, 0, len(rawList))
	for _, r := range rawList {
		out = append(out, r.normalize())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].NWID < out[j].NWID
	})
	return out, nil
}

// ParseZeroTierPeers 解析 `zerotier-cli -j peers` 的 JSON 输出。
// 兼容顶层数组及 {"peers": [...]} / {"data": [...]} 包装。
func ParseZeroTierPeers(data []byte) ([]ZeroTierPeer, error) {
	clean := stripBOMAndSpace(data)
	if len(clean) == 0 {
		return nil, errors.New("zerotier peers 输出为空")
	}
	var list []ZeroTierPeer
	if clean[0] == '[' {
		if err := json.Unmarshal(clean, &list); err != nil {
			return nil, fmt.Errorf("解析 zerotier peers 失败：%w", err)
		}
	} else {
		var wrap struct {
			Peers json.RawMessage `json:"peers"`
			Data  json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(clean, &wrap); err != nil {
			return nil, fmt.Errorf("解析 zerotier peers 对象失败：%w", err)
		}
		var payload json.RawMessage
		if len(bytes.TrimSpace(wrap.Peers)) > 0 {
			payload = wrap.Peers
		} else if len(bytes.TrimSpace(wrap.Data)) > 0 {
			payload = wrap.Data
		} else {
			return nil, errors.New("zerotier peers JSON 缺少 peers 数组")
		}
		if err := json.Unmarshal(payload, &list); err != nil {
			return nil, fmt.Errorf("解析 zerotier peers 内层数组失败：%w", err)
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].Address < list[j].Address
	})
	return list, nil
}

// GetZeroTierStatus 执行 zerotier-cli 的 info（可选）、listnetworks 和 peers 并解析。
func GetZeroTierStatus(ctx context.Context, r sysexec.Runner, cli string) (*ZeroTierStatus, error) {
	if r == nil {
		return nil, errors.New("缺少系统命令执行器")
	}
	st := &ZeroTierStatus{}
	var netErr, peerErr error

	// info 用于补全本机节点 ID，缺失或失败时不阻断网络/节点解析。
	if res, err := r.Run(ctx, cli, "-j", "info"); err == nil {
		if info, perr := ParseZeroTierInfo(res.Stdout); perr == nil {
			st.Info = info
		}
	}

	if res, err := r.Run(ctx, cli, "-j", "listnetworks"); err != nil {
		netErr = err
	} else if nets, perr := ParseZeroTierNetworks(res.Stdout); perr != nil {
		netErr = fmt.Errorf("%w（退出码 %d，stderr：%s）", perr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	} else {
		st.Networks = nets
	}

	if res, err := r.Run(ctx, cli, "-j", "peers"); err != nil {
		peerErr = err
	} else if peers, perr := ParseZeroTierPeers(res.Stdout); perr != nil {
		peerErr = fmt.Errorf("%w（退出码 %d，stderr：%s）", perr, res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	} else {
		st.Peers = peers
	}

	if netErr != nil && peerErr != nil && st.Info == nil {
		return nil, fmt.Errorf("读取 ZeroTier 状态失败：listnetworks=%v; peers=%v", netErr, peerErr)
	}
	return st, nil
}
