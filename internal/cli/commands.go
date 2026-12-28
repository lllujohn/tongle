package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/lllujohn/tongle/internal/change"
	"github.com/lllujohn/tongle/internal/checks/firewall"
	"github.com/lllujohn/tongle/internal/checks/mesh"
	"github.com/lllujohn/tongle/internal/checks/peer"
	"github.com/lllujohn/tongle/internal/checks/proxy"
	"github.com/lllujohn/tongle/internal/checks/stream"
	"github.com/lllujohn/tongle/internal/checks/tailscale"
	"github.com/lllujohn/tongle/internal/diff"
	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/netx"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/probe"
	"github.com/lllujohn/tongle/internal/proxycfg"
	"github.com/lllujohn/tongle/internal/redact"
	"github.com/lllujohn/tongle/internal/version"
	"github.com/lllujohn/tongle/internal/webui"
)

func newDiagnoseCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var stunServers []string
	cmd := &cobra.Command{
		Use:   "diagnose",
		Short: "一键体检（只读）：网卡、网关、IPv6、防火墙、NAT、代理冲突、Tailscale、其他组网、串流宿主",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			*exit = run(cmd, g, deps, "diagnose", deps.diagnoseChecks(stunServers))
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&stunServers, "stun", nil, "自定义 STUN 服务器，如 stun.example.com:3478（可多个）")
	return cmd
}

func newFirewallCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "firewall",
		Short: "检查本机防火墙状态、网卡网络类别与远控/串流端口入站策略（只读）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var check engine.Check = firewall.New()
			if deps.firewallCheck != nil {
				check = deps.firewallCheck()
			}
			*exit = run(cmd, g, deps, "firewall", []engine.Check{check})
			return nil
		},
	}
}

func newMeshCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "mesh",
		Short: "检查 EasyTier / ZeroTier / WireGuard 异地组网状态（只读）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			var check engine.Check = mesh.New()
			if deps.meshCheck != nil {
				check = deps.meshCheck()
			}
			*exit = run(cmd, g, deps, "mesh", []engine.Check{check})
			return nil
		},
	}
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
	var printOverride bool
	var overrideFormat string
	cmd := &cobra.Command{
		Use:   "proxy-check",
		Short: "检查代理软件（Clash 等 TUN 模式）会不会和 Tailscale 打架",
		Example: `  tongle proxy-check
  tongle proxy-check --print-override
  tongle proxy-check --print-override --override-format clash-script -o tongle-clash-verge-script.js
  tongle proxy-check --print-override --override-format sing-box -o tongle-sing-box-override.json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if printOverride {
				format := strings.ToLower(strings.TrimSpace(overrideFormat))
				if format != "clash-verge" && format != "clash-script" && format != "sing-box" {
					*exit = ExitError
					return fmt.Errorf("无效的覆写格式 %q；请使用 clash-verge、clash-script 或 sing-box", overrideFormat)
				}
				var ifaces []platform.Interface
				if deps.newEnv != nil {
					if env := deps.newEnv(g.timeout); env != nil && env.Platform != nil {
						ifaces, _ = env.Platform.Interfaces(cmd.Context())
					}
				}
				prefixes := collectMeshPrefixes(ifaces)
				var content string
				switch format {
				case "sing-box":
					content = proxycfg.GenerateSingBoxTUNOverrideJSON(prefixes) + "\n"
				case "clash-script":
					content = proxycfg.GenerateClashVergeScriptJS(prefixes, runtime.GOOS) + "\n"
				default:
					content = proxycfg.GenerateClashVergeMergeYAML(prefixes, runtime.GOOS) + "\n"
				}
				if err := writeCLIOutput(cmd, g, []byte(content)); err != nil {
					*exit = ExitError
					return err
				}
				*exit = ExitOK
				return nil
			}
			var ips []netip.Addr
			for _, t := range targets {
				ip, err := netip.ParseAddr(t)
				if err != nil {
					*exit = ExitError
					return fmt.Errorf("--target %q 不是有效的 IP 地址", t)
				}
				ips = append(ips, ip.Unmap())
			}
			*exit = run(cmd, g, deps, "proxy-check", []engine.Check{deps.proxyCheck(proxy.Config{Targets: ips})})
			return nil
		},
	}
	cmd.Flags().StringSliceVar(&targets, "target", nil, "指定要检查的 Tailscale IP（默认自动发现）")
	cmd.Flags().BoolVar(&printOverride, "print-override", false, "输出可直接导入代理客户端的组网/STUN 排除覆写配置（不含节点、订阅或密钥）")
	cmd.Flags().StringVar(&overrideFormat, "override-format", "clash-verge", "覆写配置格式：clash-verge、clash-script 或 sing-box（需配合 --print-override）")
	return cmd
}

func collectMeshPrefixes(ifaces []platform.Interface) []string {
	var out []string
	for _, it := range ifaces {
		if !it.Up || !platform.IsMeshTunnel(it) {
			continue
		}
		for _, p := range it.Addrs {
			if !p.IsValid() {
				continue
			}
			addr := p.Addr().Unmap()
			bits := p.Bits()
			if p.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			cls := netx.Classify(addr)
			if cls == netx.ClassLoopback || cls == netx.ClassLinkLocal || cls == netx.ClassInvalid {
				continue
			}
			if bits <= 0 || (addr.Is4() && bits >= 32) || (addr.Is6() && bits >= 128) {
				continue
			}
			out = append(out, netip.PrefixFrom(addr, bits).Masked().String())
		}
	}
	return out
}

func newTailscaleCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var ping bool
	var netcheck bool
	cmd := &cobra.Command{
		Use:     "tailscale",
		Aliases: []string{"ts"},
		Short:   "看每台 Tailscale 设备是直连还是走中继",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			*exit = run(cmd, g, deps, "tailscale", []engine.Check{deps.tsCheck(tailscale.Config{Ping: ping, Netcheck: netcheck})})
			return nil
		},
	}
	cmd.Flags().BoolVar(&ping, "ping", false, "逐台 ping 一次，得到真实的连接方式和延迟（更准但更慢）")
	cmd.Flags().BoolVar(&netcheck, "netcheck", false, "执行 tailscale netcheck，探测各 DERP 中继延迟并生成雷达摘要")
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

func newListenCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var bind string
	var port int
	var ttl time.Duration
	var once bool
	var allowLAN bool
	cmd := &cobra.Command{
		Use:   "listen",
		Short: "启动临时带认证 UDP 串流探针服务端（默认 90 秒后自动退出）",
		Example: `  tongle listen
  tongle listen --ttl 120s --once=false
  tongle listen --bind 100.101.2.3 --allow-lan`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			env := deps.newEnv(g.timeout)
			var ifaces []platform.Interface
			if env != nil && env.Platform != nil {
				ifaces, _ = env.Platform.Interfaces(cmd.Context())
			}
			ln, err := probe.Listen(cmd.Context(), probe.ListenConfig{
				BindIP:   strings.TrimSpace(bind),
				Port:     port,
				TTL:      ttl,
				Once:     once,
				AllowLAN: allowLAN,
				Ifaces:   ifaces,
			})
			if err != nil {
				*exit = ExitError
				return err
			}
			defer func() { _ = ln.Close() }()

			out := cmd.OutOrStdout()
			rem := int(time.Until(ln.ExpiresAt()).Round(time.Second).Seconds())
			if rem < 0 {
				rem = 0
			}
			st := ln.Stats()
			fmt.Fprintln(out, "通了双端 UDP 串流探针已启动（带一次性认证口令，限时自动退出）")
			fmt.Fprintln(out, "提示：配对码含一次性口令，请勿公开截图")
			fmt.Fprintf(out, "过期时间：%s（剩余约 %d 秒）\n", ln.ExpiresAt().Local().Format("15:04:05"), rem)
			if st.DFEnforced {
				fmt.Fprintln(out, "路径 MTU 探测：已启用不分片（DF）标记")
			} else {
				fmt.Fprintln(out, "路径 MTU 探测：当前平台不支持强制 DF，结果仅供参考")
			}
			if once {
				fmt.Fprintln(out, "模式：单次实测完成后自动退出（按 Ctrl+C 可提前停止）")
			} else {
				fmt.Fprintln(out, "模式：允许多次实测直到过期（按 Ctrl+C 可提前停止）")
			}

			codes := ln.PairingCodes()
			if len(codes) == 0 {
				ba := ln.BoundAddr()
				bPort := 0
				if ba != nil {
					bPort = ba.Port
				}
				fmt.Fprintf(out, "已监听 UDP 端口 %d，但未自动发现可用组网或私网地址；请指定 --bind <IP> 或加 --allow-lan。\n", bPort)
			} else {
				fmt.Fprintln(out, "\n请在另一台设备复制以下任意配对码并执行 `tongle bench <配对码>`：")
				for _, c := range codes {
					label := c.Label
					if c.Iface != "" {
						label = fmt.Sprintf("%s / %s", label, c.Iface)
					}
					fmt.Fprintf(out, "  [%s] %s  （%s）\n", c.Scope, c.Code, label)
				}
			}
			fmt.Fprintln(out, "\n等待对端连接中……")

			if err := ln.Wait(); err != nil {
				*exit = ExitError
				return err
			}
			endStats := ln.Stats()
			fmt.Fprintf(out, "探针监听已结束（共响应 %d 个包，完成 %d 次测试）。\n", endStats.PacketsServed, endStats.RunsCompleted)
			*exit = ExitOK
			return nil
		},
	}
	cmd.Flags().StringVar(&bind, "bind", "", "指定监听 IP 地址（默认自动监听并优先展示组网网卡）")
	cmd.Flags().IntVar(&port, "port", 0, "指定监听 UDP 端口（默认 0 自动分配空闲端口）")
	cmd.Flags().DurationVar(&ttl, "ttl", 90*time.Second, "监听自动过期时长（默认 90s，上限 5m）")
	cmd.Flags().BoolVar(&once, "once", true, "完成一次压测后自动退出")
	cmd.Flags().BoolVar(&allowLAN, "allow-lan", false, "在有组网网卡时也附带物理局域网候选配对码")
	return cmd
}

type probeBenchCheck struct {
	cfg probe.BenchConfig
}

func (c probeBenchCheck) ID() string    { return "probe" }
func (c probeBenchCheck) Title() string { return "双端串流链路实测" }

func (c probeBenchCheck) Run(ctx context.Context, _ *engine.Env) []finding.Finding {
	res, err := probe.RunBench(ctx, c.cfg)
	if err != nil {
		return []finding.Finding{
			finding.New("probe.udp_unreachable", finding.Fail, "双端 UDP 探针执行失败").
				WithDetail("执行双端 UDP 探针时发生错误：%v", err).
				WithEvidence("target", c.cfg.Target.String()).
				WithEvidence("error", err.Error()),
		}
	}
	return probe.AnalyzeBench(res)
}

func newBenchCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var duration time.Duration
	var bitrate int
	var direction string
	cmd := &cobra.Command{
		Use:   "bench <IP:端口#口令>",
		Short: "向对端 `tongle listen` 发起双向实测：DF-MTU、60fps 突发抖动与串流码率处方",
		Example: `  tongle bench 100.101.2.3:48921#a1b2c3d4e5f6
  tongle bench 100.101.2.3:48921#a1b2c3d4e5f6 --direction downlink --duration 3s --bitrate 30
  tongle bench 100.101.2.3:48921#a1b2c3d4e5f6 --direction uplink --duration 3s --bitrate 30`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := strings.ToLower(strings.TrimSpace(direction))
			if dir != "downlink" && dir != "uplink" {
				*exit = ExitError
				return fmt.Errorf("无效的测速方向 %q；请使用 downlink 或 uplink", direction)
			}
			target, err := probe.ParsePairingCode(args[0])
			if err != nil {
				*exit = ExitError
				return err
			}
			check := probeBenchCheck{
				cfg: probe.BenchConfig{
					Target:      target,
					Direction:   dir,
					Duration:    duration,
					BitrateMbps: bitrate,
				},
			}
			*exit = run(cmd, g, deps, "bench", []engine.Check{check})
			return nil
		},
	}
	cmd.Flags().StringVar(&direction, "direction", "downlink", "测速方向：downlink（模拟被控端推流到本机，默认）或 uplink（本机发包到对端）")
	cmd.Flags().DurationVar(&duration, "duration", 2400*time.Millisecond, "60fps 突发压测时长（默认 2400ms，范围 150ms–8s）")
	cmd.Flags().IntVar(&bitrate, "bitrate", 20, "模拟串流码率 Mbps（默认 20，范围 2–50）")
	return cmd
}

func newFixCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fix",
		Short: "本机加固预览、事务化应用与快照回滚（默认只读 preview）",
		Long: `默认运行 ` + "`tongle fix preview`" + `（100% 只读 dry-run，不修改任何系统设置）。
执行变更仅支持在命令行显式运行 ` + "`tongle fix apply <action-id>`" + `，并在修改前自动保存可回滚快照。`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFixPreview(cmd, g, exit, deps)
		},
	}
	cmd.AddCommand(
		newFixPreviewCmd(g, exit, deps),
		newFixApplyCmd(g, exit, deps),
		newFixSnapshotsCmd(g, exit, deps),
		newFixRestoreCmd(g, exit, deps),
	)
	return cmd
}

func newFixPreviewCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "preview",
		Short: "预览针对当前系统的组网安全加固计划（100% 只读，不写任何配置）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runFixPreview(cmd, g, exit, deps)
		},
	}
}

func runFixPreview(cmd *cobra.Command, g *globalFlags, exit *int, deps runtimeDeps) error {
	env := deps.newEnv(g.timeout)
	var ifaces []platform.Interface
	if env != nil && env.Platform != nil {
		ifaces, _ = env.Platform.Interfaces(cmd.Context())
	}
	if env == nil || env.Exec == nil {
		*exit = ExitError
		return fmt.Errorf("缺少系统命令执行器，无法生成预览")
	}
	plans, err := change.PreviewAll(cmd.Context(), runtime.GOOS, ifaces, env.Exec)
	if err != nil {
		*exit = ExitError
		return err
	}
	if plans == nil {
		plans = []change.ActionPlan{}
	}

	var buf bytes.Buffer
	if g.json {
		payload := map[string]any{
			"os":        runtime.GOOS,
			"read_only": true,
			"plans":     plans,
		}
		enc := json.NewEncoder(&buf)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(payload); err != nil {
			*exit = ExitError
			return fmt.Errorf("序列化预览结果失败：%w", err)
		}
	} else {
		writeFixPreviewText(&buf, runtime.GOOS, plans)
	}
	out := buf.Bytes()
	if g.redact {
		out = redactRawBytes(deps, out, nil)
	}
	if err := writeCLIOutput(cmd, g, out); err != nil {
		*exit = ExitError
		return err
	}
	*exit = ExitOK
	return nil
}

func newFixApplyCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var yes bool
	cmd := &cobra.Command{
		Use:   "apply <action-id>",
		Short: "应用指定加固计划（执行前自动保存 JSON 快照，失败自动回滚）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			env := deps.newEnv(g.timeout)
			var ifaces []platform.Interface
			if env != nil && env.Platform != nil {
				ifaces, _ = env.Platform.Interfaces(cmd.Context())
			}
			if env == nil || env.Exec == nil {
				*exit = ExitError
				return fmt.Errorf("缺少系统命令执行器，无法执行变更")
			}
			plans, err := change.PreviewAll(cmd.Context(), runtime.GOOS, ifaces, env.Exec)
			if err != nil {
				*exit = ExitError
				return err
			}
			plan, ok := change.FindPlan(plans, args[0])
			if !ok {
				*exit = ExitError
				return fmt.Errorf("未找到变更计划 %q；请先运行 `tongle fix preview` 查看当前系统可用 ID", args[0])
			}
			if plan.ManualOnly {
				*exit = ExitError
				return fmt.Errorf("变更计划 %q 仅提供手动指引，不支持自动执行", plan.ID)
			}
			if len(plan.ApplyCmds) == 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "变更计划 %s（%s）当前无需执行任何修改。\n", plan.ID, plan.Title)
				*exit = ExitOK
				return nil
			}

			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "即将执行：%s (%s)\n", plan.Title, plan.ID)
			if plan.RequiresAdmin {
				fmt.Fprintln(out, "注意：此操作需要管理员 / root 权限。")
			}
			writePlanDiffAndCmds(out, plan)

			if !yes {
				fmt.Fprint(out, "\n确认执行以上命令？[y/N]：")
				line, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans != "y" && ans != "yes" {
					fmt.Fprintln(out, "已取消，未修改任何系统设置。")
					*exit = ExitOK
					return nil
				}
			}

			store, err := change.DefaultStore()
			if err != nil {
				*exit = ExitError
				return err
			}
			snap, err := change.Apply(cmd.Context(), env.Exec, store, plan)
			if err != nil {
				if snap != nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "快照已记录：%s（状态：%s）\n", snap.ID, snap.Status)
				}
				*exit = ExitError
				return err
			}
			fmt.Fprintf(out, "\n已完成加固！快照 ID：%s\n如需撤销本次变更，请运行：tongle fix restore --last\n", snap.ID)
			*exit = ExitOK
			return nil
		},
	}
	cmd.Flags().BoolVar(&yes, "yes", false, "跳过交互确认提示，直接执行")
	return cmd
}

func newFixSnapshotsCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	return &cobra.Command{
		Use:   "snapshots",
		Short: "列出本机保存的加固变更快照（只读）",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := change.DefaultStore()
			if err != nil {
				*exit = ExitError
				return err
			}
			snaps, err := store.List()
			if err != nil {
				*exit = ExitError
				return err
			}
			if snaps == nil {
				snaps = []*change.Snapshot{}
			}
			var buf bytes.Buffer
			if g.json {
				enc := json.NewEncoder(&buf)
				enc.SetIndent("", "  ")
				enc.SetEscapeHTML(false)
				if err := enc.Encode(map[string]any{"snapshots": snaps}); err != nil {
					*exit = ExitError
					return err
				}
			} else if len(snaps) == 0 {
				buf.WriteString("当前没有保存任何变更快照。\n")
			} else {
				fmt.Fprintf(&buf, "变更快照列表（共 %d 条，按时间倒序）：\n", len(snaps))
				for _, s := range snaps {
					fmt.Fprintf(&buf, "  - %s  [%s]  %s  %s  %s\n",
						s.ID, s.Status, s.CreatedAt.Local().Format("2006-01-02 15:04:05"), s.ActionID, s.Title)
				}
			}
			out := buf.Bytes()
			if g.redact {
				out = redactRawBytes(deps, out, nil)
			}
			if err := writeCLIOutput(cmd, g, out); err != nil {
				*exit = ExitError
				return err
			}
			*exit = ExitOK
			return nil
		},
	}
}

func newFixRestoreCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var last bool
	var id string
	cmd := &cobra.Command{
		Use:   "restore",
		Short: "按快照回滚本机加固修改",
		Example: `  tongle fix restore --last
  tongle fix restore --id <快照ID>`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			targetID := strings.TrimSpace(id)
			if last && targetID != "" {
				*exit = ExitError
				return fmt.Errorf("--last 和 --id 不能同时使用")
			}
			if !last && targetID == "" {
				*exit = ExitError
				return fmt.Errorf("请指定 --last 或 --id <快照ID>（可用 `tongle fix snapshots` 查看快照列表）")
			}
			if last {
				targetID = "last"
			}
			env := deps.newEnv(g.timeout)
			if env == nil || env.Exec == nil {
				*exit = ExitError
				return fmt.Errorf("缺少系统命令执行器，无法执行回滚")
			}
			store, err := change.DefaultStore()
			if err != nil {
				*exit = ExitError
				return err
			}
			snap, err := change.Restore(cmd.Context(), env.Exec, store, targetID)
			if err != nil {
				*exit = ExitError
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "已成功回滚快照：%s（操作：%s，状态：%s）\n", snap.ID, snap.ActionID, snap.Status)
			*exit = ExitOK
			return nil
		},
	}
	cmd.Flags().BoolVar(&last, "last", false, "回滚最近一次已应用的快照")
	cmd.Flags().StringVar(&id, "id", "", "指定要回滚的快照 ID")
	return cmd
}

func newDiffCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	var md bool
	cmd := &cobra.Command{
		Use:   "diff <before.json> <after.json>",
		Short: "对比改前与改后两份 JSON 诊断报告的差异",
		Example: `  tongle diff before.json after.json
  tongle diff before.json after.json --md
  tongle diff before.json after.json --json --redact -o diff.json`,
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			before, err := loadReportJSON(args[0])
			if err != nil {
				*exit = ExitError
				return err
			}
			after, err := loadReportJSON(args[1])
			if err != nil {
				*exit = ExitError
				return err
			}
			res := diff.Compare(before, after)

			var buf bytes.Buffer
			switch {
			case g.json:
				err = diff.WriteJSON(&buf, res)
			case md:
				err = diff.WriteMarkdown(&buf, res)
			default:
				err = diff.WriteText(&buf, res, g.ascii)
			}
			if err != nil {
				*exit = ExitError
				return fmt.Errorf("渲染对比报告失败：%w", err)
			}
			out := buf.Bytes()
			if g.redact {
				hosts := append(collectReportHostnames(before), collectReportHostnames(after)...)
				out = redactRawBytes(deps, out, hosts)
			}
			if err := writeCLIOutput(cmd, g, out); err != nil {
				*exit = ExitError
				return err
			}
			*exit = ExitOK
			return nil
		},
	}
	cmd.Flags().BoolVar(&md, "md", false, "输出适合粘贴到 Issue / PR 的 Markdown 对比报告")
	return cmd
}

func loadReportJSON(path string) (engine.Report, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return engine.Report{}, fmt.Errorf("读取报告文件 %s 失败：%w", path, err)
	}
	var rep engine.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		return engine.Report{}, fmt.Errorf("解析报告 JSON %s 失败：%w", path, err)
	}
	return rep, nil
}

func writeFixPreviewText(w *bytes.Buffer, osName string, plans []change.ActionPlan) {
	fmt.Fprintf(w, "通了本机加固预览（%s · 100%% 只读，不会修改任何系统设置）\n", osName)
	if len(plans) == 0 {
		w.WriteString("\n当前系统暂无可用的加固计划。\n")
		return
	}
	for _, p := range plans {
		status := "无需修改"
		switch {
		case p.ManualOnly:
			status = "仅手动指引"
		case p.Needed:
			status = "建议执行"
		}
		admin := ""
		if p.RequiresAdmin {
			admin = " · 需管理员"
		}
		fmt.Fprintf(w, "\n[%s] %s（%s%s）\n", status, p.Title, p.ID, admin)
		if p.Summary != "" {
			fmt.Fprintf(w, "  说明：%s\n", p.Summary)
		}
		writePlanDiffAndCmds(w, p)
		if !p.ManualOnly && p.Needed && p.CLIApply != "" {
			fmt.Fprintf(w, "  应用：%s\n", p.CLIApply)
		}
		if !p.ManualOnly && p.Needed && p.CLIRestore != "" {
			fmt.Fprintf(w, "  回滚：%s\n", p.CLIRestore)
		}
	}
	w.WriteString("\n注：本命令为纯只读预览；Web UI 永久保持只读，如需执行修改请在终端手动运行 `tongle fix apply <action-id>`。\n")
}

func writePlanDiffAndCmds(w interface{ Write([]byte) (int, error) }, p change.ActionPlan) {
	keys := make(map[string]bool, len(p.Before)+len(p.After))
	for k := range p.Before {
		keys[k] = true
	}
	for k := range p.After {
		keys[k] = true
	}
	if len(keys) > 0 {
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		fmt.Fprintln(w, "  变更对比（Before → After）：")
		for _, k := range sorted {
			bv, hasB := p.Before[k]
			av, hasA := p.After[k]
			if !hasB {
				bv = "-"
			}
			if !hasA {
				av = "（保持不变）"
			}
			fmt.Fprintf(w, "    %s: %s → %s\n", k, bv, av)
		}
	}
	if len(p.ApplyCmds) > 0 {
		fmt.Fprintln(w, "  计划执行命令：")
		for _, c := range p.ApplyCmds {
			fmt.Fprintf(w, "    $ %s\n", c.Display)
		}
	}
	if len(p.RollbackCmds) > 0 {
		fmt.Fprintln(w, "  对应回滚命令：")
		for _, c := range p.RollbackCmds {
			fmt.Fprintf(w, "    $ %s\n", c.Display)
		}
	}
}

func redactRawBytes(deps runtimeDeps, b []byte, extraHosts []string) []byte {
	if deps.redactBytes != nil {
		return deps.redactBytes(b, extraHosts)
	}
	return (&redact.Redactor{}).WithTrustedHostnames(extraHosts...).Bytes(b)
}

func writeCLIOutput(cmd *cobra.Command, g *globalFlags, out []byte) error {
	_, _ = cmd.OutOrStdout().Write(out)
	if g.output != "" {
		if werr := os.WriteFile(g.output, out, 0o600); werr != nil {
			return fmt.Errorf("保存输出到 %s 失败：%w", g.output, werr)
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "已保存报告到：%s\n", g.output)
	}
	return nil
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
				FirewallCheck:    deps.firewallCheck,
				MeshCheck:        deps.meshCheck,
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
