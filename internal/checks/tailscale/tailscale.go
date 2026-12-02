// Package tailscale 读取 Tailscale 状态，告诉用户每台设备是直连还是走中继。
//
// 负责任务：T07（见 docs/tasks/T07-check-tailscale.md）。
// 数据来源：`tailscale status --json`（禁止解析文本输出），可选 `tailscale ping`。
// 注意：长时间没通信的设备在 status 里会显示为走中继，必须 ping 一次才知道真实情况。
package tailscale

import (
	"context"
	"time"

	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/finding"
)

// Config 是检查参数。
type Config struct {
	Ping        bool          // 是否对每台在线设备执行 tailscale ping（更准，但更慢）
	PingTimeout time.Duration // 默认 5s
	MaxPeers    int           // 最多 ping 几台，默认 8
}

// Check 实现 engine.Check。
type Check struct{ cfg Config }

// New 创建检查项。
func New(cfg Config) *Check {
	if cfg.PingTimeout == 0 {
		cfg.PingTimeout = 5 * time.Second
	}
	if cfg.MaxPeers == 0 {
		cfg.MaxPeers = 8
	}
	return &Check{cfg: cfg}
}

func (*Check) ID() string    { return "tailscale" }
func (*Check) Title() string { return "Tailscale 连接" }

func (c *Check) Run(ctx context.Context, env *engine.Env) []finding.Finding {
	if _, err := env.Platform.TailscaleCLI(ctx); err != nil {
		return []finding.Finding{finding.New("tailscale.not_installed", finding.Skip, "没有检测到 Tailscale").
			WithDetail("如果你没用 Tailscale 组网，可以忽略这一节。")}
	}
	// TODO(T07)
	return []finding.Finding{finding.NotImplemented("tailscale", "Tailscale 直连/中继检测", "T07-check-tailscale.md")}
}
