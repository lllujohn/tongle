//go:build windows

package platform

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"

	"github.com/lllujohn/tongle/internal/sysexec"
)

// Windows 实现。负责任务：T02（见 docs/tasks/T02-platform-windows.md）。
//
// 一律用 sysexec.PowerShell 调 Get-Net* + ConvertTo-Json，禁止解析中文系统本地化命令输出。
type routeTableCache struct {
	mu     sync.Mutex
	routes []Route
	ready  bool
}

type windows struct {
	exec      sysexec.Runner
	ifMu      sync.Mutex
	ifCached  []Interface
	ifReady   bool
	rt4       routeTableCache
	rt6       routeTableCache
	routeToMu sync.Mutex
	routeTo   map[netip.Addr]Route
}

// New 返回当前系统的 Platform 实现。
func New(r sysexec.Runner) Platform { return &windows{exec: r} }

func (w *windows) Name() string { return "windows" }

func (w *windows) Interfaces(ctx context.Context) ([]Interface, error) {
	w.ifMu.Lock()
	defer w.ifMu.Unlock()

	if w.ifReady {
		return append([]Interface(nil), w.ifCached...), nil
	}
	ifs, err := listInterfaces()
	if err != nil {
		return nil, err
	}
	const script = "Get-NetAdapter -IncludeHidden | Select-Object InterfaceIndex, Name, InterfaceDescription, @{N='MediaType';E={$_.MediaType.ToString()}}, @{N='PhysicalMediaType';E={$_.PhysicalMediaType.ToString()}} | ConvertTo-Json -Compress"
	enriched := false
	res, rerr := sysexec.PowerShell(ctx, w.exec, script)
	if rerr == nil && res.OK() {
		if adapters, perr := parseWinAdapters(res.Stdout); perr == nil {
			ifs = mergeWinAdapters(ifs, adapters)
			enriched = true
		}
	}
	if ctx.Err() == nil && enriched {
		w.ifCached = append([]Interface(nil), ifs...)
		w.ifReady = true
	}
	return ifs, nil
}

func (w *windows) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	routes, err := w.RouteTable(ctx, fam)
	if err != nil {
		return Route{}, err
	}
	return selectWinDefaultRouteFrom(routes, fam)
}

func (w *windows) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	if !dst.IsValid() {
		return Route{}, ErrNoRoute
	}
	dst = dst.Unmap()

	w.routeToMu.Lock()
	if rt, ok := w.routeTo[dst]; ok {
		w.routeToMu.Unlock()
		return rt, nil
	}
	w.routeToMu.Unlock()

	script := fmt.Sprintf(
		"Find-NetRoute -RemoteIPAddress '%s' | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress",
		dst.String(),
	)
	res, err := sysexec.PowerShell(ctx, w.exec, script)
	if err != nil {
		return Route{}, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return Route{}, ErrNoRoute
	}
	rt, perr := selectWinRouteTo(res.Stdout, dst)
	if perr != nil {
		return Route{}, perr
	}
	if ctx.Err() == nil && res.OK() {
		w.routeToMu.Lock()
		if w.routeTo == nil {
			w.routeTo = make(map[netip.Addr]Route)
		}
		w.routeTo[dst] = rt
		w.routeToMu.Unlock()
	}
	return rt, nil
}

func (w *windows) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	cache := &w.rt4
	af := "IPv4"
	if fam == IPv6 {
		cache = &w.rt6
		af = "IPv6"
	}

	cache.mu.Lock()
	defer cache.mu.Unlock()

	if cache.ready {
		return append([]Route(nil), cache.routes...), nil
	}
	script := fmt.Sprintf(
		"Get-NetRoute -AddressFamily %s -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress",
		af,
	)
	res, err := sysexec.PowerShell(ctx, w.exec, script)
	if err != nil {
		return nil, err
	}
	if !res.OK() && len(res.Stdout) == 0 {
		return nil, fmt.Errorf("Get-NetRoute 失败（exit=%d）：%s", res.ExitCode, string(res.Stderr))
	}
	routes, perr := parseWinRoutes(res.Stdout)
	if perr != nil {
		return nil, perr
	}
	if ctx.Err() == nil && res.OK() {
		cache.routes = append([]Route(nil), routes...)
		cache.ready = true
	}
	return routes, nil
}

func (w *windows) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	if !ip.IsValid() {
		return Neighbor{}, ErrNotFound
	}
	ip = ip.Unmap()
	script := fmt.Sprintf(
		"Get-NetNeighbor -IPAddress '%s' -ErrorAction SilentlyContinue | Select-Object IPAddress, LinkLayerAddress, InterfaceIndex, InterfaceAlias, @{N='State';E={$_.State.ToString()}} | ConvertTo-Json -Compress",
		ip.String(),
	)
	res, err := sysexec.PowerShell(ctx, w.exec, script)
	if err != nil {
		return Neighbor{}, err
	}
	return parseWinNeighbors(res.Stdout, ip)
}

func (w *windows) TailscaleCLI(ctx context.Context) (string, error) {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return findTailscale(w.exec, []string{filepath.Join(pf, "Tailscale", "tailscale.exe")})
}
