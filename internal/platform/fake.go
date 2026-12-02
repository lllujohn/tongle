package platform

import (
	"context"
	"net/netip"
)

// Fake 是测试用 Platform：直接返回预设的事实。检查项的单测一律用它，不碰真实系统。
type Fake struct {
	OSName string

	Ifaces    []Interface
	IfacesErr error

	Default4, Default6       Route
	Default4Err, Default6Err error

	// RoutesTo 按目的 IP 返回结果；未登记的 IP 返回 RouteToErr（为空时返回 ErrNoRoute）。
	RoutesTo   map[netip.Addr]Route
	RouteToErr error

	Table4, Table6 []Route
	TableErr       error

	// Neighbors 未登记的 IP 返回 NeighborErr（为空时返回 ErrNotFound）。
	Neighbors   map[netip.Addr]Neighbor
	NeighborErr error

	TailscalePath string // 为空表示没安装
}

func (f *Fake) Name() string {
	if f.OSName == "" {
		return "fake"
	}
	return f.OSName
}

func (f *Fake) Interfaces(ctx context.Context) ([]Interface, error) { return f.Ifaces, f.IfacesErr }

func (f *Fake) DefaultRoute(ctx context.Context, fam Family) (Route, error) {
	if fam == IPv6 {
		return f.Default6, f.Default6Err
	}
	return f.Default4, f.Default4Err
}

func (f *Fake) RouteTo(ctx context.Context, dst netip.Addr) (Route, error) {
	if r, ok := f.RoutesTo[dst]; ok {
		return r, nil
	}
	if f.RouteToErr != nil {
		return Route{}, f.RouteToErr
	}
	return Route{}, ErrNoRoute
}

func (f *Fake) RouteTable(ctx context.Context, fam Family) ([]Route, error) {
	if fam == IPv6 {
		return f.Table6, f.TableErr
	}
	return f.Table4, f.TableErr
}

func (f *Fake) Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error) {
	if n, ok := f.Neighbors[ip]; ok {
		return n, nil
	}
	if f.NeighborErr != nil {
		return Neighbor{}, f.NeighborErr
	}
	return Neighbor{}, ErrNotFound
}

func (f *Fake) TailscaleCLI(ctx context.Context) (string, error) {
	if f.TailscalePath == "" {
		return "", ErrNotFound
	}
	return f.TailscalePath, nil
}
