// Package nat 用 STUN 判断 UDP 是否通、NAT 是"容易打洞"还是"难打洞"。
//
// 负责任务：T04（见 docs/tasks/T04-check-nat.md）。
// 核心算法：用【同一个】UDP socket 向 ≥2 个不同 IP 的 STUN 服务器发 Binding 请求，
// 比较映射出来的公网端口是否一致（与 tailscale netcheck 的 MappingVariesByDestIP 同思路）。
// 不做 RFC 3489 的 Full Cone / Restricted 分类：公网 STUN 服务器大多不支持 CHANGE-REQUEST，结果不可靠。
package nat

import (
	"context"
	"time"

	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/finding"
)

// DefaultServers 是默认 STUN 服务器（需在国内校园网可达；T04 负责实测并更新本列表）。
// 每次运行会联网访问这些地址，README 的“联网说明”必须同步列出。
var DefaultServers = []string{
	"stun.miwifi.com:3478",
	"stun.chat.bilibili.com:3478",
	"stun.qq.com:3478",
	"stun.cloudflare.com:3478",
}

// Config 是检查参数。
type Config struct {
	Servers []string      // 为空时用 DefaultServers
	Timeout time.Duration // 单个服务器的等待时间，默认 2s
}

// Check 实现 engine.Check。
type Check struct{ cfg Config }

// New 创建检查项。
func New(cfg Config) *Check {
	if len(cfg.Servers) == 0 {
		cfg.Servers = DefaultServers
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 2 * time.Second
	}
	return &Check{cfg: cfg}
}

func (*Check) ID() string    { return "nat" }
func (*Check) Title() string { return "NAT 与 UDP" }

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	// TODO(T04)
	return []finding.Finding{finding.NotImplemented("nat", "NAT 类型与 UDP 检测", "T04-check-nat.md")}
}
