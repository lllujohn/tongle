// Package mesh 检查除 Tailscale 之外的异地组网工具（EasyTier / ZeroTier / WireGuard）。
//
// 所有命令行调用均通过 internal/meshapi（底层为 sysexec.Runner），100% 只读。
package mesh

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/meshapi"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
)

// Check 实现 engine.Check。
type Check struct{}

// New 创建异地组网检查项。
func New() *Check { return &Check{} }

func (*Check) ID() string    { return "mesh" }
func (*Check) Title() string { return "异地组网 (EasyTier / ZeroTier)" }

// Facts 是 Analyze 需要的全部原始事实，支持完全离线单测。
type Facts struct {
	Ifaces      []platform.Interface
	IfacesErr   error
	EasyTierCLI string
	EasyTier    *meshapi.EasyTierStatus
	EasyTierErr error
	ZeroTierCLI string
	ZeroTier    *meshapi.ZeroTierStatus
	ZeroTierErr error
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	var f Facts
	if env != nil && env.Platform != nil {
		f.Ifaces, f.IfacesErr = env.Platform.Interfaces(ctx)
	}
	if env != nil && env.Exec != nil {
		if cli, err := meshapi.FindCLI(ctx, env.Exec, "easytier-cli"); err == nil {
			f.EasyTierCLI = cli
			f.EasyTier, f.EasyTierErr = meshapi.GetEasyTierStatus(ctx, env.Exec, cli)
		}
		if cli, err := meshapi.FindCLI(ctx, env.Exec, "zerotier-cli"); err == nil {
			f.ZeroTierCLI = cli
			f.ZeroTier, f.ZeroTierErr = meshapi.GetZeroTierStatus(ctx, env.Exec, cli)
		}
	}
	return Analyze(f)
}

// Analyze 是纯函数：根据网卡与 CLI 状态生成异地组网诊断结论。
func Analyze(f Facts) []finding.Finding {
	var etIfaces, ztIfaces, wgIfaces []platform.Interface
	for _, it := range f.Ifaces {
		if !it.Up {
			continue
		}
		switch platform.DetectMesh(it) {
		case platform.MeshEasyTier:
			etIfaces = append(etIfaces, it)
		case platform.MeshZeroTier:
			ztIfaces = append(ztIfaces, it)
		case platform.MeshWireGuard:
			wgIfaces = append(wgIfaces, it)
		}
	}

	hasET := f.EasyTierCLI != "" || f.EasyTier != nil || len(etIfaces) > 0
	hasZT := f.ZeroTierCLI != "" || f.ZeroTier != nil || len(ztIfaces) > 0
	hasWG := len(wgIfaces) > 0

	if !hasET && !hasZT && !hasWG {
		return []finding.Finding{
			finding.New("mesh.not_detected", finding.Skip, "没有检测到 EasyTier / ZeroTier 组网").
				WithDetail("如果你只用 Tailscale 或未启用其他异地组网工具，可以忽略这一节。"),
		}
	}

	var out []finding.Finding

	// EasyTier
	if f.EasyTier != nil && f.EasyTierErr == nil {
		out = append(out, analyzeEasyTier(f.EasyTier)...)
	} else if len(etIfaces) > 0 {
		out = append(out, nicActiveFinding("EasyTier", etIfaces, f.EasyTierCLI, f.EasyTierErr)...)
	}

	// ZeroTier
	if f.ZeroTier != nil && f.ZeroTierErr == nil {
		out = append(out, analyzeZeroTier(f.ZeroTier)...)
	} else if len(ztIfaces) > 0 {
		out = append(out, nicActiveFinding("ZeroTier", ztIfaces, f.ZeroTierCLI, f.ZeroTierErr)...)
	}

	// WireGuard（仅探测网卡存在与 IP）
	if len(wgIfaces) > 0 {
		out = append(out, nicActiveFinding("WireGuard", wgIfaces, "", nil)...)
	}

	if len(out) == 0 {
		return []finding.Finding{
			finding.New("mesh.not_detected", finding.Skip, "未读取到有效的 EasyTier / ZeroTier 状态").
				WithDetail("已找到命令行工具，但暂时没有获取到可用网卡或运行中节点信息，请确认组网客户端已启动。"),
		}
	}
	return out
}

func analyzeEasyTier(st *meshapi.EasyTierStatus) []finding.Finding {
	var out []finding.Finding
	selfName := st.SelfName()
	if selfName != "" {
		title := fmt.Sprintf("EasyTier 本机节点：%s", selfName)
		if st.Node != nil && st.Node.IPv4 != "" && st.Node.IPv4 != selfName {
			title = fmt.Sprintf("EasyTier 本机节点：%s（%s）", selfName, st.Node.IPv4)
		}
		fnd := finding.New("mesh.easytier_self", finding.Info, title).
			WithEvidence("self_name", selfName)
		if st.Node != nil && st.Node.Version != "" {
			fnd = fnd.WithDetail("EasyTier 版本 %s，当前已从本地命令行读取到节点状态。", st.Node.Version).
				WithEvidence("version", st.Node.Version)
		}
		if st.Node != nil && st.Node.NATType != "" {
			fnd = fnd.WithEvidence("nat_type", st.Node.NATType)
		}
		out = append(out, fnd)
	}

	for _, p := range st.Peers {
		if p.IsLocal() {
			continue
		}
		name := p.Name()
		if p.IsDirect() {
			rttText := "-"
			title := fmt.Sprintf("EasyTier 节点 %s：直连", name)
			if p.HasLat {
				rttText = formatRoundMS(p.LatMS)
				title = fmt.Sprintf("EasyTier 节点 %s：直连，延迟 %s ms", name, rttText)
			}
			proto := p.TunnelProto
			if proto == "" || proto == "-" {
				proto = "unknown"
			}
			fnd := finding.New("mesh.easytier_direct", finding.OK, title).
				WithDetail("与对方设备之间已建立点对点直连（协议 %s），串流和远程桌面延迟更低。", proto).
				WithEvidence("peer", name).
				WithEvidence("rtt_ms", rttText).
				WithEvidence("proto", proto)
			out = append(out, fnd)
			continue
		}

		cost := p.Cost
		if cost == "" {
			cost = "relay"
		}
		nextHop := p.NextHopHostname
		if nextHop == "" {
			nextHop = "unknown"
		}
		title := fmt.Sprintf("EasyTier 节点 %s：当前走中继（%s）", name, cost)
		fnd := finding.New("mesh.easytier_relay", finding.Warn, title).
			WithDetail("与节点 %s 的直连没有打通，流量正在经由 %s 转发，高码率串流或远程桌面可能会卡顿。", name, nextHop).
			WithFix("查看「NAT 与 UDP」和「代理冲突」检查结果，确认代理 TUN 没有接管 EasyTier 虚拟网段或外层打洞流量。",
				"检查双端系统防火墙是否放行 EasyTier 监听端口（默认 UDP/TCP 11010），或尝试开启 IPv6 / 切换有线网络。",
				"如果校园网为难打洞的对称型 NAT，可在双端使用同一合规中继节点降低绕行延迟。").
			WithEvidence("peer", name).
			WithEvidence("cost", cost).
			WithEvidence("next_hop", nextHop)
		out = append(out, fnd)
	}
	return out
}

func analyzeZeroTier(st *meshapi.ZeroTierStatus) []finding.Finding {
	var out []finding.Finding
	selfName := st.SelfName()
	if selfName != "" {
		fnd := finding.New("mesh.zerotier_self", finding.Info,
			fmt.Sprintf("ZeroTier 本机节点：%s", selfName)).
			WithEvidence("self_name", selfName)
		if st.Info != nil && st.Info.Version != "" {
			fnd = fnd.WithDetail("ZeroTier 版本 %s，当前已从本地命令行读取到状态。", st.Info.Version).
				WithEvidence("version", st.Info.Version)
		}
		out = append(out, fnd)
	}

	for _, n := range st.Networks {
		statusUpper := strings.ToUpper(strings.TrimSpace(n.Status))
		if statusUpper == "ACCESS_DENIED" || statusUpper == "REQUESTING_CONFIGURATION" {
			detail := fmt.Sprintf("ZeroTier 网络 %s 当前状态为 %s，还没有从控制器拿到可用配置或尚未通过授权。", n.NWID, statusUpper)
			fixStep := fmt.Sprintf("打开 ZeroTier Central（或自建控制器），找到网络 `%s` 并将本机节点勾选为已授权（Auth）。", n.NWID)
			if statusUpper == "REQUESTING_CONFIGURATION" {
				fixStep = fmt.Sprintf("确认本机可以连接 ZeroTier 控制器且网络 ID `%s` 填写正确，稍等几十秒或重启 ZeroTier 服务后再重测。", n.NWID)
			}
			out = append(out, finding.New("mesh.zerotier_network_unauth", finding.Warn,
				fmt.Sprintf("ZeroTier 网络 %s 尚未授权或配置未就绪（%s）", n.NWID, statusUpper)).
				WithDetail("%s", detail).
				WithFix(fixStep,
					"在「代理冲突」中确认代理软件没有拦截 ZeroTier 的控制流量（UDP 9993）。").
				WithEvidence("nwid", n.NWID).
				WithEvidence("status", statusUpper))
		}
	}

	for _, p := range st.Peers {
		role := strings.ToUpper(strings.TrimSpace(p.Role))
		if role == "" {
			role = "LEAF"
		}
		// PLANET / MOON 属于基础设施中继节点，不作为普通终端对等设备报直连/中继告警。
		if role == "PLANET" || role == "MOON" {
			continue
		}
		if path, ok := p.ActivePath(); ok {
			rttText := "-"
			title := fmt.Sprintf("ZeroTier 节点 %s：直连", p.Address)
			if p.Latency >= 0 {
				rttText = strconv.Itoa(p.Latency)
				title = fmt.Sprintf("ZeroTier 节点 %s：直连，延迟 %s ms", p.Address, rttText)
			}
			out = append(out, finding.New("mesh.zerotier_direct", finding.OK, title).
				WithDetail("与节点 %s 已建立有效的直连路径（%s）。", p.Address, path.Address).
				WithEvidence("peer", p.Address).
				WithEvidence("rtt_ms", rttText).
				WithEvidence("path", path.Address))
		} else {
			out = append(out, finding.New("mesh.zerotier_relay", finding.Warn,
				fmt.Sprintf("ZeroTier 节点 %s：当前走中继", p.Address)).
				WithDetail("节点 %s 当前没有活跃的直连路径，流量可能绕行 Root/Planet 服务器，延迟和抖动会明显增大。", p.Address).
				WithFix("确认双端防火墙放行 ZeroTier 端口（默认 UDP 9993），并在代理软件中排除 ZeroTier 虚拟网段。",
					"检查「NAT 与 UDP」结果；如果双端处于难打洞网络，可考虑接入校园网有线 / IPv6 或配置近距离合规 Moon 节点。").
				WithEvidence("peer", p.Address).
				WithEvidence("role", role))
		}
	}
	return out
}

func nicActiveFinding(meshName string, ifaces []platform.Interface, cli string, cliErr error) []finding.Finding {
	var out []finding.Finding
	for _, it := range ifaces {
		var ips []string
		for _, p := range it.Addrs {
			a := p.Addr().Unmap()
			if netx.Classify(a) == netx.ClassInvalid || netx.Classify(a) == netx.ClassLoopback || netx.Classify(a) == netx.ClassLinkLocal {
				continue
			}
			ips = append(ips, a.String())
		}
		if len(ips) == 0 {
			continue
		}
		detail := fmt.Sprintf("检测到 %s 虚拟网卡 %s 已启用（%s），但未找到对应的命令行工具，无法继续读取各节点直连/中继状态。",
			meshName, it.Label(), strings.Join(ips, ", "))
		if cli != "" && cliErr != nil {
			detail = fmt.Sprintf("检测到 %s 虚拟网卡 %s 已启用（%s），但调用命令行工具读取详情失败，可能是服务未启动或权限受限。",
				meshName, it.Label(), strings.Join(ips, ", "))
		} else if meshName == "WireGuard" {
			detail = fmt.Sprintf("检测到 WireGuard 虚拟网卡 %s 已启用（%s）。目前只读识别网卡与虚拟地址，不读取私钥配置。",
				it.Label(), strings.Join(ips, ", "))
		}
		fnd := finding.New("mesh.nic_active", finding.Info,
			fmt.Sprintf("检测到 %s 虚拟网卡已启用（%s）", meshName, it.Name)).
			WithDetail("%s", detail).
			WithEvidence("mesh", meshName).
			WithEvidence("iface", it.Name).
			WithEvidence("ips", strings.Join(ips, ","))
		if cliErr != nil {
			fnd = fnd.WithEvidence("cli_error", cliErr.Error())
		}
		out = append(out, fnd)
	}
	return out
}

func formatRoundMS(v float64) string {
	r := int(math.Round(v))
	if r == 0 && v > 0 {
		r = 1
	}
	return strconv.Itoa(r)
}
