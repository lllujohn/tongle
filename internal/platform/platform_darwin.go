//go:build darwin

package platform

import (
	"context"
	"net/netip"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// macOS 实现。负责任务：T01（见 docs/tasks/T01-platform-macos.md）。
type darwin struct{ exec sysexec.Runner }

// New 返回当前系统的 Platform 实现。
func New(r sysexec.Runner) Platform { return &darwin{exec: r} }

func (d *darwin) Name() string { return "darwin" }

func (d *darwin) Interfaces(ctx context.Context) ([]Interface, error) {
	ifs, err := listInterfaces()
	if err != nil {
		return nil, err
	}
	res, rerr := d.exec.Run(ctx, "networksetup", "-listallhardwareports")
	if rerr != nil || !res.OK() {
		return ifs, nil
	}
	return mergeMacHardwarePorts(ifs, parseHardwarePorts(res.Stdout)), nil
}

func (d *darwin) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	inetFlag := "-inet"
	if fam == IPv6 {
		inetFlag = "-inet6"
	}
	res, err := d.exec.Run(ctx, "route", "-n", "get", inetFlag, "default")
	if err != nil {
		return Route{}, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return Route{}, ErrNoRoute
	}
	return parseRouteGet(append(res.Stdout, res.Stderr...), fam)
}

func (d *darwin) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	if !dst.IsValid() {
		return Route{}, ErrNoRoute
	}
	dst = dst.Unmap()
	fam := IPv4
	inetFlag := "-inet"
	if dst.Is6() {
		fam = IPv6
		inetFlag = "-inet6"
	}
	res, err := d.exec.Run(ctx, "route", "-n", "get", inetFlag, dst.String())
	if err != nil {
		return Route{}, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return Route{}, ErrNoRoute
	}
	return parseRouteGet(append(res.Stdout, res.Stderr...), fam)
}

func (d *darwin) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	flag := "inet"
	if fam == IPv6 {
		flag = "inet6"
	}
	res, err := d.exec.Run(ctx, "netstat", "-rn", "-f", flag)
	if err != nil {
		return nil, err
	}
	return parseNetstatTable(res.Stdout, fam), nil
}

func (d *darwin) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	if !ip.IsValid() {
		return Neighbor{}, ErrNotFound
	}
	ip = ip.Unmap()
	if ip.Is6() {
		res, err := d.exec.Run(ctx, "ndp", "-n", ip.String())
		if err != nil {
			return Neighbor{}, err
		}
		return parseNDP(append(res.Stdout, res.Stderr...), ip)
	}
	res, err := d.exec.Run(ctx, "arp", "-n", ip.String())
	if err != nil {
		return Neighbor{}, err
	}
	return parseARP(append(res.Stdout, res.Stderr...), ip)
}

func (d *darwin) TailscaleCLI(ctx context.Context) (string, error) {
	return findTailscale(d.exec, []string{
		"/Applications/Tailscale.app/Contents/MacOS/Tailscale", // App Store / 官网 GUI 版
		"/opt/homebrew/bin/tailscale",
		"/usr/local/bin/tailscale",
	})
}
