//go:build !darwin && !windows && !linux

package platform

import (
	"context"
	"net/netip"
	"runtime"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// 其他系统（FreeBSD 等非 macOS/Windows/Linux 平台）。
// v0.1 不正式支持，只提供网卡列表。
type other struct{ exec sysexec.Runner }

// New 返回当前系统的 Platform 实现。
func New(r sysexec.Runner) Platform { return &other{exec: r} }

func (o *other) Name() string { return runtime.GOOS }

func (o *other) Interfaces(ctx context.Context) ([]Interface, error) { return listInterfaces() }

func (o *other) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	return Route{}, ErrUnsupported
}

func (o *other) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	return Route{}, ErrUnsupported
}

func (o *other) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	return nil, ErrUnsupported
}

func (o *other) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	return Neighbor{}, ErrUnsupported
}

func (o *other) TailscaleCLI(ctx context.Context) (string, error) {
	return findTailscale(o.exec, []string{"/usr/bin/tailscale", "/usr/local/bin/tailscale"})
}
