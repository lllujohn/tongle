// Package netinfo 检查网络基础：网卡、网关、IPv6、地址段冲突。
//
// 这是【参考实现】：其他检查项请照这个结构写——Run 只采集，Analyze 是纯函数。
// 负责任务：T03 在此基础上补全（网关、IPv6 连通性测试、Wi-Fi/有线区分后的文案）。
package netinfo

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/finding"
	"github.com/yuehan/tongle/internal/netx"
	"github.com/yuehan/tongle/internal/platform"
)

// Check 实现 engine.Check。
type Check struct{}

// New 创建检查项。
func New() *Check { return &Check{} }

func (*Check) ID() string    { return "netinfo" }
func (*Check) Title() string { return "网络基础" }

// Facts 是 Analyze 需要的全部事实。
type Facts struct {
	Ifaces      []platform.Interface
	IfacesErr   error
	Default4    platform.Route
	Default4Err error
}

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	var f Facts
	f.Ifaces, f.IfacesErr = env.Platform.Interfaces(ctx)
	f.Default4, f.Default4Err = env.Platform.DefaultRoute(ctx, platform.IPv4)
	return Analyze(f)
}

// Analyze 根据事实给出结论。规则见 docs/RULES.md 的 netinfo.* 条目。
func Analyze(f Facts) []finding.Finding {
	if f.IfacesErr != nil {
		return []finding.Finding{
			finding.New("netinfo.iface_error", finding.Fail, "读取网卡信息失败").
				WithDetail("tongle 没能读到这台电脑的网卡列表，后面的检查都没法做。").
				WithFix("请把完整报错贴到 Issue。").
				WithEvidence("error", f.IfacesErr.Error()),
		}
	}

	var out []finding.Finding
	physical := activePhysical(f.Ifaces)

	// 1. 默认路由（网关）
	switch {
	case f.Default4Err == nil:
		label := f.Default4.Iface
		if it, ok := platform.FindInterface(f.Ifaces, f.Default4.Iface); ok {
			label = it.Label()
			if it.Kind == platform.KindTunnel {
				out = append(out, finding.New("netinfo.default_via_tunnel", finding.Info,
					fmt.Sprintf("上网流量默认走隧道网卡 %s", label)).
					WithDetail("这通常说明开着代理软件的 TUN 模式或全局 VPN。本身不是问题，但可能影响组网，详见“代理冲突”一节。").
					WithEvidence("default_iface", f.Default4.Iface))
			}
		}
		gw := "直连"
		if f.Default4.Gateway.IsValid() {
			gw = f.Default4.Gateway.String()
		}
		out = append(out, finding.New("netinfo.online", finding.OK,
			fmt.Sprintf("已联网：出口网卡 %s，网关 %s", label, gw)).
			WithEvidence("default_route", f.Default4.Raw))
	case platform.IsNotImplemented(f.Default4Err):
		out = append(out, finding.New("netinfo.gateway", finding.Skip, "网关检测：尚未实现").
			WithDetail("见 docs/tasks/T01（macOS）/ T02（Windows）。"))
	case errors.Is(f.Default4Err, platform.ErrNoRoute):
		out = append(out, finding.New("netinfo.no_default_route", finding.Fail, "没有默认路由：这台电脑现在没联网").
			WithDetail("系统里找不到“默认出口”，所有发往外网的包都无处可去。").
			WithFix("确认 Wi-Fi 已连接、网线已插好，并完成校园网登录认证。"))
	case errors.Is(f.Default4Err, platform.ErrUnsupported):
		// 非正式支持的系统，静默跳过
	default:
		out = append(out, finding.New("netinfo.gateway_error", finding.Warn, "读取默认路由失败").
			WithEvidence("error", f.Default4Err.Error()))
	}

	// 2. 物理网卡
	if len(physical) == 0 {
		out = append(out, finding.New("netinfo.offline", finding.Fail, "没有找到已连接的有线或无线网卡").
			WithFix("确认 Wi-Fi 已打开并连上，或网线已插好。"))
		return out
	}
	var names []string
	for _, it := range physical {
		names = append(names, fmt.Sprintf("%s：%s", it.Label(), joinAddrs(it.Addrs, true)))
	}
	out = append(out, finding.New("netinfo.ifaces", finding.Info,
		fmt.Sprintf("已连接的网卡 %d 块", len(physical))).
		WithDetail("%s", strings.Join(names, "\n")))

	// 3. 校园网用了 100.64/10 → 与 Tailscale 地址段重叠
	for _, it := range physical {
		for _, a := range it.Addrs {
			if netx.Classify(a.Addr()) == netx.ClassCGNAT {
				out = append(out, finding.New("netinfo.cgnat_conflict", finding.Warn,
					"学校分给你的地址和 Tailscale 用的是同一个网段").
					WithDetail("你的网卡 %s 拿到的是 100.64.0.0/10 段的地址，Tailscale 也用这个段。两者重叠时，"+
						"发往 Tailscale 设备的流量可能被错误地送进校园网，或者防火墙规则“只放行 100.64.0.0/10”会把校园网里的陌生人也放进来。", it.Label()).
					WithFix("组网时尽量用 Tailscale 的 MagicDNS 名字（如 my-pc）而不是直接写 IP。",
						"设置防火墙规则时，除了限制来源网段，还要限定只在 Tailscale 网卡上生效。").
					WithEvidence("iface", it.Name).WithEvidence("addr", a.String()))
			}
		}
	}

	// 4. 公网 IPv6
	var v6 []string
	for _, it := range physical {
		for _, a := range it.Addrs {
			if a.Addr().Is6() && netx.Classify(a.Addr()) == netx.ClassPublic {
				v6 = append(v6, a.Addr().String())
			}
		}
	}
	if len(v6) > 0 {
		out = append(out, finding.New("netinfo.ipv6_public", finding.OK, "有公网 IPv6 地址").
			WithDetail("如果对方设备也有公网 IPv6，Tailscale 等组网工具通常能直接连上，不用绕中继，延迟更低。").
			WithEvidence("ipv6", strings.Join(v6, ", ")))
	} else {
		out = append(out, finding.New("netinfo.ipv6_none", finding.Info, "没有公网 IPv6 地址").
			WithDetail("不影响正常上网。只是设备之间想直连时少了一条最容易打通的路，只能靠 IPv4 打洞或走中继。").
			WithFix("如果宿舍有网线口，可以插网线再跑一次对比：不少学校的有线网有 IPv6，Wi-Fi 没有。"))
	}
	return out
}

// activePhysical 返回已启用、有可用地址的物理网卡。
func activePhysical(ifs []platform.Interface) []platform.Interface {
	var out []platform.Interface
	for _, it := range ifs {
		if !it.Up || !it.Kind.Physical() {
			continue
		}
		for _, a := range it.Addrs {
			c := netx.Classify(a.Addr())
			if c != netx.ClassLinkLocal && c != netx.ClassLoopback && c != netx.ClassInvalid {
				out = append(out, it)
				break
			}
		}
	}
	return out
}

func joinAddrs(ps []netip.Prefix, skipLinkLocal bool) string {
	var s []string
	for _, p := range ps {
		if skipLinkLocal && netx.Classify(p.Addr()) == netx.ClassLinkLocal {
			continue
		}
		s = append(s, p.String())
	}
	if len(s) == 0 {
		return "（无地址）"
	}
	return strings.Join(s, ", ")
}
