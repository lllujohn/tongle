//go:build windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"testing"

	"github.com/lllujohn/tongle/internal/sysexec"
)

func TestWindowsRouteTableAndDefaultRouteCache(t *testing.T) {
	const script = "Get-NetRoute -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress"
	const payload = `[{"InterfaceIndex":12,"InterfaceAlias":"WLAN","DestinationPrefix":"0.0.0.0/0","NextHop":"10.20.0.1","RouteMetric":0,"InterfaceMetric":35},{"InterfaceIndex":12,"InterfaceAlias":"WLAN","DestinationPrefix":"10.20.0.0/16","NextHop":"0.0.0.0","RouteMetric":256,"InterfaceMetric":35}]`

	fk := sysexec.NewFake().SetPowerShell(payload, script)
	p := New(fk)
	ctx := context.Background()

	def1, err := p.DefaultRoute(ctx, IPv4)
	if err != nil {
		t.Fatalf("DefaultRoute(1) 失败：%v", err)
	}
	if def1.Iface != "WLAN" || def1.Gateway != netip.MustParseAddr("10.20.0.1") {
		t.Fatalf("DefaultRoute 结果异常：%+v", def1)
	}

	routes, err := p.RouteTable(ctx, IPv4)
	if err != nil {
		t.Fatalf("RouteTable 失败：%v", err)
	}
	if len(routes) != 2 {
		t.Fatalf("RouteTable 期望 2 条，得到 %d", len(routes))
	}
	// 验证返回的是拷贝，外部修改不应污染缓存
	routes[0].Iface = "MUTATED"

	def2, err := p.DefaultRoute(ctx, IPv4)
	if err != nil {
		t.Fatalf("DefaultRoute(2) 失败：%v", err)
	}
	if def2.Iface != "WLAN" {
		t.Fatalf("外部修改返回值污染了缓存：%+v", def2)
	}
	if len(fk.Calls) != 1 {
		t.Fatalf("期望只调用 1 次 PowerShell Get-NetRoute，实际 %d 次：%v", len(fk.Calls), fk.Calls)
	}
}

func TestWindowsRouteToCacheAndFailureNotCached(t *testing.T) {
	dst := netip.MustParseAddr("1.1.1.1")
	script := fmt.Sprintf(
		"Find-NetRoute -RemoteIPAddress '%s' | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress",
		dst.String(),
	)
	name, args := sysexec.PowerShellArgs(script)
	key := sysexec.Key(name, args...)

	fk := sysexec.NewFake()
	fk.Errs[key] = errors.New("temporary ps failure")
	p := New(fk)
	ctx := context.Background()

	if _, err := p.RouteTo(ctx, dst); err == nil {
		t.Fatal("第一次模拟 PowerShell 失败应返回错误")
	}

	delete(fk.Errs, key)
	fk.SetPowerShell(`{"InterfaceIndex":12,"InterfaceAlias":"WLAN","DestinationPrefix":"0.0.0.0/0","NextHop":"10.20.0.1","RouteMetric":0,"InterfaceMetric":35}`, script)

	rt1, err := p.RouteTo(ctx, dst)
	if err != nil {
		t.Fatalf("重试 RouteTo 失败：%v", err)
	}
	if rt1.Iface != "WLAN" {
		t.Fatalf("RouteTo 结果异常：%+v", rt1)
	}

	rt2, err := p.RouteTo(ctx, dst)
	if err != nil {
		t.Fatalf("命中缓存 RouteTo 失败：%v", err)
	}
	if rt2.Iface != "WLAN" {
		t.Fatalf("缓存 RouteTo 结果异常：%+v", rt2)
	}
	if len(fk.Calls) != 2 {
		t.Fatalf("期望 1 次失败 + 1 次成功命中缓存后共 2 次 PowerShell 调用，实际 %d 次：%v", len(fk.Calls), fk.Calls)
	}
}

func TestWindowsRouteTableNonZeroExitNotCached(t *testing.T) {
	const script = "Get-NetRoute -AddressFamily IPv6 -ErrorAction SilentlyContinue | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress"
	name, args := sysexec.PowerShellArgs(script)
	key := sysexec.Key(name, args...)

	fk := sysexec.NewFake()
	fk.Responses[key] = sysexec.Result{ExitCode: 1, Stderr: []byte("denied")}
	p := New(fk)
	ctx := context.Background()

	if _, err := p.RouteTable(ctx, IPv6); err == nil {
		t.Fatal("非零退出码且无 stdout 应返回错误")
	}

	fk.SetPowerShell(`{"InterfaceIndex":12,"InterfaceAlias":"WLAN","DestinationPrefix":"::/0","NextHop":"fe80::1","RouteMetric":0,"InterfaceMetric":35}`, script)
	routes, err := p.RouteTable(ctx, IPv6)
	if err != nil || len(routes) != 1 {
		t.Fatalf("失败后重试 RouteTable 应恢复：routes=%+v err=%v", routes, err)
	}
	if len(fk.Calls) != 2 {
		t.Fatalf("期望 2 次 PowerShell 调用，实际 %d 次", len(fk.Calls))
	}
}

func TestWindowsParallelRouteToNoRace(t *testing.T) {
	targets := []netip.Addr{
		netip.MustParseAddr("100.100.100.100"),
		netip.MustParseAddr("1.1.1.1"),
		netip.MustParseAddr("10.20.0.2"),
	}
	fk := sysexec.NewFake()
	for _, tgt := range targets {
		script := fmt.Sprintf(
			"Find-NetRoute -RemoteIPAddress '%s' | Select-Object InterfaceIndex, InterfaceAlias, DestinationPrefix, NextHop, RouteMetric, InterfaceMetric | ConvertTo-Json -Compress",
			tgt.String(),
		)
		fk.SetPowerShell(`{"InterfaceIndex":12,"InterfaceAlias":"WLAN","DestinationPrefix":"0.0.0.0/0","NextHop":"10.20.0.1","RouteMetric":0,"InterfaceMetric":35}`, script)
	}
	p := New(fk)
	ctx := context.Background()

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		tgt := targets[i%len(targets)]
		wg.Add(1)
		go func() {
			defer wg.Done()
			rt, err := p.RouteTo(ctx, tgt)
			if err != nil || rt.Iface != "WLAN" {
				t.Errorf("并发 RouteTo(%s) 异常：rt=%+v err=%v", tgt, rt, err)
			}
		}()
	}
	wg.Wait()
}
