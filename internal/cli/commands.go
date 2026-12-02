package cli

import (
	"fmt"
	"net/netip"
	"runtime"

	"github.com/spf13/cobra"

	"github.com/yuehan/tongle/internal/checks/nat"
	"github.com/yuehan/tongle/internal/checks/netinfo"
	"github.com/yuehan/tongle/internal/checks/peer"
	"github.com/yuehan/tongle/internal/checks/proxy"
	"github.com/yuehan/tongle/internal/checks/tailscale"
	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/version"
)

// diagnoseChecks 是“一键体检”包含的检查项：所有不需要用户提供目标的检查。
func diagnoseChecks() []engine.Check {
	return []engine.Check{
		netinfo.New(),
		nat.New(nat.Config{}),
		proxy.New(proxy.Config{}),
		tailscale.New(tailscale.Config{}),
	}
}

func newDiagnoseCmd(g *globalFlags, exit *int) *cobra.Command {
	var stunServers []string
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "一键体检（只读）：网卡、网关、IPv6、NAT、代理冲突、Tailscale",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			checks := diagnoseChecks()
			if len(stunServers) > 0 {
				checks[1] = nat.New(nat.Config{Servers: stunServers})
			}
			*exit = run(cmd, g, "diagnose", checks)
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&stunServers, "stun", nil, "自定义 STUN 服务器，如 stun.example.com:3478（可多个）")
	return cmd
}

func newPeerCmd(g *globalFlags, exit *int) *cobra.Command {
	var ports []int
	cmd := &cobra.Command{
		Use:   "peer <对方IP>",
		Short: "判断你和同一网络里的另一台设备是不是被隔离了",
		Example: `  tongle peer 10.20.3.88
  tongle peer 192.168.1.23 --ports 3389,22`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ip, err := netip.ParseAddr(args[0])
			if err != nil {
				return fmt.Errorf("%q 不是有效的 IP 地址", args[0])
			}
			*exit = run(cmd, g, "peer", []engine.Check{peer.New(peer.Config{Target: ip.Unmap(), Ports: ports})})
			return nil
		},
	}
	cmd.Flags().IntSliceVar(&ports, "ports", nil, "要探测的 TCP 端口（默认 3389,22,445,5900）")
	return cmd
}

func newProxyCheckCmd(g *globalFlags, exit *int) *cobra.Command {
	var targets []string
	cmd := &cobra.Command{
		Use:   "proxy-check",
		Short: "检查代理软件（Clash 等 TUN 模式）会不会和 Tailscale 打架",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var ips []netip.Addr
			for _, t := range targets {
				ip, err := netip.ParseAddr(t)
				if err != nil {
					return fmt.Errorf("--target %q 不是有效的 IP 地址", t)
				}
				ips = append(ips, ip.Unmap())
			}
			*exit = run(cmd, g, "proxy-check", []engine.Check{proxy.New(proxy.Config{Targets: ips})})
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&targets, "target", nil, "指定要检查的 Tailscale IP（默认自动发现）")
	return cmd
}

func newTailscaleCmd(g *globalFlags, exit *int) *cobra.Command {
	var ping bool
	cmd := &cobra.Command{
		Use:     "tailscale",
		Aliases: []string{"ts"},
		Short:   "看每台 Tailscale 设备是直连还是走中继",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			*exit = run(cmd, g, "tailscale", []engine.Check{tailscale.New(tailscale.Config{Ping: ping})})
			return nil
		},
	}
	cmd.Flags().BoolVar(&ping, "ping", false, "逐台 ping 一次，得到真实的连接方式和延迟（更准但更慢）")
	return cmd
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "显示版本信息",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, args []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "tongle %s (commit %s, built %s, %s, %s/%s)\n",
				version.Version, version.Commit, version.Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
		},
	}
}
