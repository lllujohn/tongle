//go:build darwin

package platform

import (
	"context"
	"net/netip"

	"github.com/yuehan/tongle/internal/sysexec"
)

// macOS 实现。负责任务：T01（见 docs/tasks/T01-platform-macos.md）。
//
// 实现要点（详见任务卡）：
//   - DefaultRoute / RouteTo：route -n get default / route -n get <ip>
//   - RouteTable：netstat -rn -f inet / -f inet6
//   - Neighbor：arp -n <ip>（MAC 可能省略前导 0，用 netx.ParseMAC）
//   - Interfaces：在 listInterfaces() 基础上用 networksetup -listallhardwareports 标记 Wi-Fi/有线
//   - 解析函数写在 parse_macos.go（无编译条件），fixtures 放 testdata/darwin/
type darwin struct{ exec sysexec.Runner }

// New 返回当前系统的 Platform 实现。
func New(r sysexec.Runner) Platform { return &darwin{exec: r} }

func (d *darwin) Name() string { return "darwin" }

func (d *darwin) Interfaces(ctx context.Context) ([]Interface, error) {
	// TODO(T01): 用 networksetup 补充 Kind/DisplayName。
	return listInterfaces()
}

func (d *darwin) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	return Route{}, ErrNotImplemented // TODO(T01)
}

func (d *darwin) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	return Route{}, ErrNotImplemented // TODO(T01)
}

func (d *darwin) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	return nil, ErrNotImplemented // TODO(T01)
}

func (d *darwin) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	return Neighbor{}, ErrNotImplemented // TODO(T01)
}

func (d *darwin) TailscaleCLI(ctx context.Context) (string, error) {
	return findTailscale(d.exec, []string{
		"/Applications/Tailscale.app/Contents/MacOS/Tailscale", // App Store / 官网 GUI 版
		"/opt/homebrew/bin/tailscale",
		"/usr/local/bin/tailscale",
	})
}
