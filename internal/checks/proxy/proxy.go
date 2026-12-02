// Package proxy 检查代理软件（Clash/mihomo/sing-box 的 TUN 模式）与组网工具（Tailscale）是否冲突。
//
// 负责任务：T06（见 docs/tasks/T06-check-proxy.md）。
// 核心判据：用 Platform.RouteTo 问系统"发往某 IP 实际走哪块网卡"（最长前缀匹配的最终结果），
// 不靠肉眼读路由表。要查两类目标：
//  1. Tailscale 地址（100.x / MagicDNS 100.100.100.100）是否走 Tailscale 网卡；
//  2. 对端的真实公网地址 / DERP / STUN 服务器是否被代理 TUN 吃掉——这才是"明明能连但总走中继"的常见原因。
package proxy

import (
	"context"
	"net/netip"

	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/finding"
)

// Config 是检查参数。
type Config struct {
	// Targets 是用户指定要检查的 Tailscale IP；为空时自动从 tailscale status 里取在线设备，
	// 再取不到就只查 100.100.100.100。
	Targets []netip.Addr
}

// Check 实现 engine.Check。
type Check struct{ cfg Config }

// New 创建检查项。
func New(cfg Config) *Check { return &Check{cfg: cfg} }

func (*Check) ID() string    { return "proxy" }
func (*Check) Title() string { return "代理冲突" }

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	// TODO(T06)
	return []finding.Finding{finding.NotImplemented("proxy", "代理与组网冲突检测", "T06-check-proxy.md")}
}
