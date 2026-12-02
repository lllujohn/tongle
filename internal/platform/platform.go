// Package platform 屏蔽 macOS / Windows 差异，向检查项提供"原始事实"。
//
// 【契约文件】Platform 接口与本文件中的类型是各任务之间的边界：
//   - T01 实现 platform_darwin.go（macOS）
//   - T02 实现 platform_windows.go（Windows）
//   - 检查项（checks/*）只能通过这个接口取数据，测试时用 Fake。
//
// 分层规则：
//  1. platform 只"采集 + 解析"，不做诊断判断（判断写在 checks/* 的 Analyze 里）。
//  2. 解析函数必须放在不带系统后缀的文件里（如 parse_macos.go、parse_win.go），
//     这样在任何系统上都能用 testdata/ 里的真实输出跑单测。
//     注意：文件名以 _darwin.go / _windows.go 结尾会被 Go 当作编译条件，解析代码不要这样命名。
package platform

import (
	"context"
	"errors"
	"net"
	"net/netip"
)

var (
	// ErrNotImplemented 表示该功能还没写完。检查项遇到它应输出 Skip 结论。
	ErrNotImplemented = errors.New("尚未实现")
	// ErrUnsupported 表示当前操作系统不支持（例如 Linux）。
	ErrUnsupported = errors.New("当前系统暂不支持")
	// ErrNoRoute 表示没有匹配的路由（例如没联网时没有默认路由）。
	ErrNoRoute = errors.New("没有可用的路由")
	// ErrNotFound 表示查询对象不存在（例如邻居表里没有这个 IP）。
	ErrNotFound = errors.New("没有找到")
)

// Family 是地址族。
type Family int

const (
	IPv4 Family = 4
	IPv6 Family = 6
)

// IfKind 是网卡类型。
type IfKind string

const (
	KindEthernet IfKind = "ethernet" // 有线
	KindWiFi     IfKind = "wifi"     // 无线
	KindTunnel   IfKind = "tunnel"   // 隧道：Tailscale、Clash TUN、VPN 等
	KindLoopback IfKind = "loopback"
	KindVirtual  IfKind = "virtual" // 虚拟机网卡、awdl、bridge 等，诊断时忽略
	KindUnknown  IfKind = "unknown"
)

// Physical 表示这是能直接接入校园网的网卡（有线/无线/暂时判断不出的）。
func (k IfKind) Physical() bool {
	return k == KindEthernet || k == KindWiFi || k == KindUnknown
}

// Interface 是一块网卡。
type Interface struct {
	Name        string           // 系统名：macOS 为 en0/utun6；Windows 为别名，如 "WLAN"、"Tailscale"
	DisplayName string           // 给人看的名字，如 "Wi-Fi"、"以太网"；为空时用 Name
	Index       int              // 系统网卡序号（Windows 的 ifIndex）
	MAC         net.HardwareAddr // 隧道网卡通常为空
	Up          bool
	Kind        IfKind
	Addrs       []netip.Prefix // 地址 + 前缀长度，例如 10.20.3.4/22
}

// Label 返回"Wi-Fi（en0）"这样的展示名。
func (i Interface) Label() string {
	if i.DisplayName == "" || i.DisplayName == i.Name {
		return i.Name
	}
	return i.DisplayName + "（" + i.Name + "）"
}

// Route 是一条路由（或"去某个 IP 实际走哪条路"的查询结果）。
type Route struct {
	Dst     netip.Prefix // 目的网段；RouteTo 的结果里可以是匹配到的网段，未知时为零值
	Gateway netip.Addr   // 下一跳；零值表示直连（on-link）
	Iface   string       // 出口网卡名，与 Interface.Name 一致
	IfIndex int
	Metric  int
	Raw     string // 原始输出行，用于 --verbose 展示和排错
}

// NeighborState 是邻居表（ARP/NDP）条目的状态。
type NeighborState string

const (
	NeighReachable  NeighborState = "reachable"
	NeighStale      NeighborState = "stale"
	NeighIncomplete NeighborState = "incomplete" // 发了 ARP 请求但没人回
	NeighPermanent  NeighborState = "permanent"
	NeighUnknown    NeighborState = "unknown"
)

// Neighbor 是邻居表里的一条记录。
type Neighbor struct {
	IP    netip.Addr
	MAC   net.HardwareAddr // nil 表示没解析到
	State NeighborState
	Iface string
}

// Platform 是各操作系统需要实现的接口。所有方法都必须：
//   - 尊重 ctx 超时；
//   - 不需要管理员权限；
//   - 不修改任何系统设置（v0.1 只读）。
type Platform interface {
	// Name 返回 "darwin" / "windows" / runtime.GOOS。
	Name() string

	// Interfaces 列出网卡，并尽量填好 Kind 和 DisplayName。
	Interfaces(ctx context.Context) ([]Interface, error)

	// DefaultRoute 返回指定地址族下当前生效的默认路由。没有时返回 ErrNoRoute。
	// 注意：Clash TUN 等代理常用 0/1 + 128/1 或 1/8、2/7…64/2、128/1 这类拆分路由"盖住"默认路由，
	// 这里只返回真正的 default，拆分路由请用 RouteTable 自行分析。
	DefaultRoute(ctx context.Context, fam Family) (Route, error)

	// RouteTo 询问系统"发往 dst 的包实际从哪块网卡出去"（macOS: route -n get；Windows: Find-NetRoute）。
	// 这是判断代理/组网冲突的权威依据：按最长前缀匹配的最终结果，而不是自己读路由表猜。
	RouteTo(ctx context.Context, dst netip.Addr) (Route, error)

	// RouteTable 返回完整路由表。
	RouteTable(ctx context.Context, fam Family) ([]Route, error)

	// Neighbor 只读取邻居表中 ip 的条目，不负责触发 ARP（触发由调用方先发一个包完成）。
	// 表中没有该 IP 时返回 ErrNotFound。
	Neighbor(ctx context.Context, ip netip.Addr) (Neighbor, error)

	// TailscaleCLI 返回 tailscale 命令行程序的路径；没安装返回 ErrNotFound。
	TailscaleCLI(ctx context.Context) (string, error)
}
