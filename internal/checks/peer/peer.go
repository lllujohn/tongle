// Package peer 判断本机与同一校园网里另一台设备之间是否被隔离（AP 隔离 / 网关代答）。
//
// 负责任务：T05（见 docs/tasks/T05-check-peer.md）。
// 核心判据：先向对方发一个 UDP 包触发 ARP，再读邻居表——
// 对方 MAC == 网关 MAC（且对方不是网关本身）⇒ 网关在代答 ARP（proxy ARP），二层被隔离。
// 再用 TCP 探测常用端口区分"端口没开（RST，说明能到达）"和"完全不通（超时）"。
package peer

import (
	"context"
	"net/netip"
	"time"

	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/finding"
)

// DefaultPorts 是默认探测的端口：远程桌面、SSH、文件共享、VNC。
var DefaultPorts = []int{3389, 22, 445, 5900}

// Config 是检查参数。
type Config struct {
	Target      netip.Addr
	Ports       []int         // 为空时用 DefaultPorts
	DialTimeout time.Duration // 单个端口的 TCP 连接超时，默认 1.5s
}

// Check 实现 engine.Check。
type Check struct{ cfg Config }

// New 创建检查项。
func New(cfg Config) *Check {
	if len(cfg.Ports) == 0 {
		cfg.Ports = DefaultPorts
	}
	if cfg.DialTimeout == 0 {
		cfg.DialTimeout = 1500 * time.Millisecond
	}
	return &Check{cfg: cfg}
}

func (*Check) ID() string    { return "peer" }
func (*Check) Title() string { return "设备隔离检测" }

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	// TODO(T05)
	return []finding.Finding{finding.NotImplemented("peer", "设备隔离检测", "T05-check-peer.md").
		WithEvidence("target", c.cfg.Target.String())}
}
