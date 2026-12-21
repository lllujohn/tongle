package cli

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/lllujohn/tongle/internal/checks/peer"
	"github.com/lllujohn/tongle/internal/checks/proxy"
	"github.com/lllujohn/tongle/internal/checks/stream"
	"github.com/lllujohn/tongle/internal/checks/tailscale"
	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/version"
	"github.com/lllujohn/tongle/internal/webui"
)

func newDiagnoseCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var stunServers []string
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "一键体检（只读）：网卡、网关、IPv6、NAT、代理冲突、Tailscale",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			*exit = run(cmd, g, deps, "diagnose", deps.diagnoseChecks(stunServers))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&stunServers, "stun", nil, "自定义 STUN 服务器，如 stun.example.com:3478（可多个）")
	return cmd
}

func newPeerCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var ports []int
	var profile string
	cmd := &cobra.Command{
		Use:   "peer <对方IP>",
		Short: "判断你和同一网络里的另一台设备是不是被隔离了",
		Example: `  tongle peer 10.20.3.88
  tongle peer 192.168.1.23 --ports 3389,22
  tongle peer 10.20.3.88 --profile moonlight`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ip, err := parsePeerTarget(args[0])
			if err != nil {
				return err
			}
			if profile != "" {
				if _, _, err := peer.ResolveProfilePorts(profile); err != nil {
					return err
				}
			}
			*exit = run(cmd, g, deps, "peer", []engine.Check{deps.peerCheck(peer.Config{Target: ip, Ports: ports, Profile: profile})})
			return nil
		},
	}
	cmd.Flags().IntSliceVar(&ports, "ports", nil, "要探测的 TCP 端口（默认 3389,22,445,5900）")
	cmd.Flags().StringVarP(&profile, "profile", "p", "", "远控/串流协议预设：moonlight, rdp, rustdesk, parsec, ssh")
	return cmd
}

func parsePeerTarget(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return netip.Addr{}, fmt.Errorf("请只输入 IP 地址，不要带 http://；端口请用 --ports 指定，例如：tongle peer 10.20.3.88 --ports 3389")
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap(), nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.Addr{}, fmt.Errorf("请只输入 IP 地址，端口请用 --ports 指定，例如：tongle peer %s --ports %d", ap.Addr().Unmap(), ap.Port())
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		return netip.Addr{}, fmt.Errorf("请只输入 IP 地址，端口请用 --ports 指定，例如：tongle peer %s --ports %s", h, p)
	}
	return netip.Addr{}, fmt.Errorf("%q 不是有效的 IP 地址；peer 命令需要输入对方的局域网 IP 地址（例如 10.x.x.x 或 192.168.x.x），而不是设备名或网址", s)
}

func newProxyCheckCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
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
			*exit = run(cmd, g, deps, "proxy-check", []engine.Check{deps.proxyCheck(proxy.Config{Targets: ips})})
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&targets, "target", nil, "指定要检查的 Tailscale IP（默认自动发现）")
	return cmd
}

func newTailscaleCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var ping bool
	cmd := &cobra.Command{
		Use:     "tailscale",
		Aliases: []string{"ts"},
		Short:   "看每台 Tailscale 设备是直连还是走中继",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			*exit = run(cmd, g, deps, "tailscale", []engine.Check{deps.tsCheck(tailscale.Config{Ping: ping})})
			return nil
		},
	}
	cmd.Flags().BoolVar(&ping, "ping", false, "逐台 ping 一次，得到真实的连接方式和延迟（更准但更慢）")
	return cmd
}

func newStreamCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "stream",
		Short: "检查本机远控与串流宿主服务（Sunshine / RDP / VNC）就绪度与暴露风险",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var check engine.Check = stream.New()
			if deps.streamCheck != nil {
				check = deps.streamCheck()
			}
			*exit = run(cmd, g, deps, "stream", []engine.Check{check})
			return nil
		},
	}
}

func newUICmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var port int
	var noOpen bool
	cmd := &cobra.Command{
		Use:   "ui",
		Short: "启动本地浏览器可视化诊断界面（仅本机 127.0.0.1 可访问，默认只读）",
		Example: `  tongle ui
  tongle ui --port 18923 --no-open`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			srv, err := webui.NewServer(webui.Deps{
				NewEnv:           deps.newEnv,
				DiagnoseChecks:   deps.diagnoseChecks,
				PeerCheck:        deps.peerCheck,
				ProxyCheck:       deps.proxyCheck,
				TSCheck:          deps.tsCheck,
				RedactBytes:      deps.redactBytes,
				CollectHostnames: collectReportHostnames,
				Timeout:          g.timeout,
			})
			if err != nil {
				*exit = ExitError
				return err
			}
			url, done, err := srv.Start(port)
			if err != nil {
				*exit = ExitError
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "通了可视化界面已启动：%s\n仅本机可访问（127.0.0.1），默认只读且零遥测。关闭本窗口或按 Ctrl+C 即可退出。\n", url)
			if !noOpen {
				if oerr := webui.OpenBrowser(url); oerr != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "自动打开浏览器失败（请手动访问上方地址）：%v\n", oerr)
				}
			}
			select {
			case <-cmd.Context().Done():
				shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = srv.Shutdown(shutCtx)
				*exit = ExitOK
				return nil
			case serr := <-done:
				if serr != nil {
					*exit = ExitError
					return serr
				}
				*exit = ExitOK
				return nil
			}
		},
	}
	cmd.Flags().IntVar(&port, "port", 0, "本机监听端口（默认 0 自动分配空闲端口）")
	cmd.Flags().BoolVar(&noOpen, "no-open", false, "仅启动服务，不自动拉起系统浏览器")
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
