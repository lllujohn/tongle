//go:build windows

package platform

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/yuehan/tongle/internal/sysexec"
)

// Windows 实现。负责任务：T02（见 docs/tasks/T02-platform-windows.md）。
//
// 铁律：中文版 Windows 的 route print / arp -a / ipconfig 输出是本地化文字（"物理地址""动态"），
// 禁止解析。一律用 sysexec.PowerShell 调 Get-NetRoute / Find-NetRoute / Get-NetNeighbor /
// Get-NetAdapter，Select-Object 挑字段、枚举 .ToString()，ConvertTo-Json -Compress。
// 解析函数写在 parse_win.go（无编译条件），fixtures 放 testdata/windows/。
type windows struct{ exec sysexec.Runner }

// New 返回当前系统的 Platform 实现。
func New(r sysexec.Runner) Platform { return &windows{exec: r} }

func (w *windows) Name() string { return "windows" }

func (w *windows) Interfaces(ctx context.Context) ([]Interface, error) {
	// TODO(T02): 用 Get-NetAdapter 的 InterfaceDescription / PhysicalMediaType 修正 Kind。
	return listInterfaces()
}

func (w *windows) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	return Route{}, ErrNotImplemented // TODO(T02)
}

func (w *windows) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	return Route{}, ErrNotImplemented // TODO(T02)
}

func (w *windows) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	return nil, ErrNotImplemented // TODO(T02)
}

func (w *windows) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	return Neighbor{}, ErrNotImplemented // TODO(T02)
}

func (w *windows) TailscaleCLI(ctx context.Context) (string, error) {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return findTailscale(w.exec, []string{filepath.Join(pf, "Tailscale", "tailscale.exe")})
}
