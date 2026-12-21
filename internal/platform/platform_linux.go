//go:build linux

package platform

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// Linux 实现：采集网卡、路由和邻居表。
//
// 所有外部命令都通过 sysexec.Runner 调用，方便用 Fake 回放测试数据；
// 解析逻辑放在不带构建标签的 parse_linux.go 里，任何系统都能跑离线单测。
type linux struct{ exec sysexec.Runner }

// New 返回当前系统的 Platform 实现。
func New(r sysexec.Runner) Platform { return &linux{exec: r} }

func (l *linux) Name() string { return "linux" }

func (l *linux) Interfaces(ctx context.Context) ([]Interface, error) {
	ifs, err := listInterfaces()
	if err != nil {
		return nil, err
	}
	res, rerr := l.exec.Run(ctx, "ip", "-j", "link", "show")
	if rerr != nil || !res.OK() {
		// ip 命令不可用或输出异常时退回标准库结果，不影响其余检查项。
		return ifs, nil
	}
	links, perr := parseLinuxLinks(res.Stdout)
	if perr != nil {
		return ifs, nil
	}
	return enrichLinuxInterfaces(ifs, links), nil
}

func (l *linux) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	famFlag := "-4"
	if fam == IPv6 {
		famFlag = "-6"
	}
	res, err := l.exec.Run(ctx, "ip", "-j", famFlag, "route", "show", "default")
	if err != nil {
		return Route{}, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return Route{}, fmt.Errorf("ip route show default 失败（exit=%d）：%s", res.ExitCode, string(res.Stderr))
	}
	return parseLinuxDefaultRoute(res.Stdout)
}

func (l *linux) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	if !dst.IsValid() {
		return Route{}, ErrNoRoute
	}
	dst = dst.Unmap()

	args := []string{"-j"}
	if dst.Is6() {
		args = append(args, "-6")
	}
	args = append(args, "route", "get", dst.String())

	res, err := l.exec.Run(ctx, "ip", args...)
	if err != nil {
		return Route{}, err
	}
	if !res.OK() || len(res.Stdout) == 0 {
		return Route{}, ErrNoRoute
	}
	return parseLinuxRouteGet(res.Stdout)
}

func (l *linux) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	famFlag := "-4"
	if fam == IPv6 {
		famFlag = "-6"
	}
	res, err := l.exec.Run(ctx, "ip", "-j", famFlag, "route", "show")
	if err != nil {
		return nil, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return nil, fmt.Errorf("ip route show 失败（exit=%d）：%s", res.ExitCode, string(res.Stderr))
	}
	return parseLinuxRouteTable(res.Stdout, fam)
}

func (l *linux) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	if !ip.IsValid() {
		return Neighbor{}, ErrNotFound
	}
	ip = ip.Unmap()

	args := []string{"-j"}
	if ip.Is6() {
		args = append(args, "-6")
	}
	args = append(args, "neigh", "show", "to", ip.String())

	res, err := l.exec.Run(ctx, "ip", args...)
	if err != nil {
		return Neighbor{}, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return Neighbor{}, ErrNotFound
	}
	return parseLinuxNeighbor(res.Stdout, ip)
}

func (l *linux) TailscaleCLI(ctx context.Context) (string, error) {
	return findTailscale(l.exec, []string{
		"/usr/bin/tailscale",
		"/usr/local/bin/tailscale",
		"/snap/bin/tailscale",
	})
}
