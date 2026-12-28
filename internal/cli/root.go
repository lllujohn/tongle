// Package cli 定义命令行界面。只做参数解析和组装，不写诊断逻辑。
package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"time"

	"github.com/inconshreveable/mousetrap"
	"github.com/spf13/cobra"

	"github.com/lllujohn/tongle/internal/checks/firewall"
	"github.com/lllujohn/tongle/internal/checks/mesh"
	"github.com/lllujohn/tongle/internal/checks/nat"
	"github.com/lllujohn/tongle/internal/checks/netinfo"
	"github.com/lllujohn/tongle/internal/checks/peer"
	"github.com/lllujohn/tongle/internal/checks/proxy"
	"github.com/lllujohn/tongle/internal/checks/stream"
	"github.com/lllujohn/tongle/internal/checks/tailscale"
	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/redact"
	"github.com/lllujohn/tongle/internal/report"
	"github.com/lllujohn/tongle/internal/sysexec"
)

// 退出码：0 = 没有问题（可能有提醒）；1 = 发现问题；2 = 用法错误或程序内部错误。
const (
	ExitOK      = 0
	ExitProblem = 1
	ExitError   = 2
)

type globalFlags struct {
	json    bool
	redact  bool
	verbose bool
	ascii   bool
	output  string
	html    string
	timeout time.Duration
}

type runtimeDeps struct {
	stdout         io.Writer
	stderr         io.Writer
	newEnv         func(timeout time.Duration) *engine.Env
	diagnoseChecks func(stunServers []string) []engine.Check
	peerCheck      func(cfg peer.Config) engine.Check
	proxyCheck     func(cfg proxy.Config) engine.Check
	tsCheck        func(cfg tailscale.Config) engine.Check
	firewallCheck  func() engine.Check
	meshCheck      func() engine.Check
	streamCheck    func() engine.Check
	redactBytes    func(b []byte, extraHosts []string) []byte
}

func defaultDeps() runtimeDeps {
	host, _ := os.Hostname()
	shortHost := strings.SplitN(host, ".", 2)[0]
	redactor := redact.New(host, shortHost)
	return runtimeDeps{
		stdout: os.Stdout,
		stderr: os.Stderr,
		newEnv: func(timeout time.Duration) *engine.Env {
			runner := sysexec.OS{}
			return &engine.Env{
				Platform:     platform.New(runner),
				Exec:         runner,
				CheckTimeout: timeout,
			}
		},
		diagnoseChecks: func(stunServers []string) []engine.Check {
			return []engine.Check{
				netinfo.New(),
				firewall.New(),
				proxy.New(proxy.Config{}),
				nat.New(nat.Config{Servers: stunServers}),
				tailscale.New(tailscale.Config{}),
				mesh.New(),
				stream.New(),
			}
		},
		peerCheck:     func(cfg peer.Config) engine.Check { return peer.New(cfg) },
		proxyCheck:    func(cfg proxy.Config) engine.Check { return proxy.New(cfg) },
		tsCheck:       func(cfg tailscale.Config) engine.Check { return tailscale.New(cfg) },
		firewallCheck: func() engine.Check { return firewall.New() },
		meshCheck:     func() engine.Check { return mesh.New() },
		streamCheck:   func() engine.Check { return stream.New() },
		redactBytes: func(b []byte, extraHosts []string) []byte {
			return redactor.WithTrustedHostnames(extraHosts...).Bytes(b)
		},
	}
}

// Execute 运行命令行，返回进程退出码。
func Execute() int {
	// Windows 双击运行时，cobra 默认会提示“请在 cmd 里运行”然后退出；
	// 我们改为：无参双击直接启动一体化本地可视化界面并自动拉起浏览器，一步完成全部体检。
	cobra.MousetrapHelpText = ""

	fromExplorer := mousetrap.StartedByExplorer()
	args, autoUI := resolveLaunchArgs(os.Args[1:], fromExplorer)
	exit := execute(args, defaultDeps())
	// 仅在命令行带参双击或 UI 启动失败时停留等待回车，避免正常关闭窗口时卡住，也避免报错一闪而过。
	if fromExplorer && (!autoUI || exit != ExitOK) {
		pauseForEnter()
	}
	return exit
}

// resolveLaunchArgs 在 Windows 资源管理器无参双击时自动切入可视化界面（ui），
// 终端调用则保持命令行默认行为不变。
func resolveLaunchArgs(rawArgs []string, startedByExplorer bool) ([]string, bool) {
	if startedByExplorer && len(rawArgs) == 0 {
		return []string{"ui"}, true
	}
	return rawArgs, false
}

func execute(args []string, deps runtimeDeps) int {
	g := &globalFlags{}
	exit := ExitOK
	root := newRootCmd(g, &exit, deps)
	root.SetArgs(args)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := root.ExecuteContext(ctx); err != nil {
		fmt.Fprintln(deps.stderr, "错误：", err)
		return ExitError
	}
	return exit
}

func newRootCmd(g *globalFlags, exit *int, deps runtimeDeps) *cobra.Command {
	root := &cobra.Command{
		Use:   "tongle",
		Short: "通了：多设备远控与串流直连跨层诊断工具",
		Long: `通了（tongle）帮你搞清楚：宿舍里的几台设备为什么连不上、该怎么办。

默认只读，不修改任何系统设置，不收集任何数据。
推荐使用 tongle ui 打开一体化可视化诊断台（Windows 双击默认直接打开）；
终端不带参数运行等同于 tongle diagnose。`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			*exit = run(cmd, g, deps, "diagnose", deps.diagnoseChecks(nil))
			return nil
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true
	if deps.stdout != nil {
		root.SetOut(deps.stdout)
	}
	if deps.stderr != nil {
		root.SetErr(deps.stderr)
	}

	pf := root.PersistentFlags()
	pf.BoolVar(&g.json, "json", false, "输出 JSON（给程序或 Wiki 汇总用）")
	pf.BoolVar(&g.redact, "redact", false, "隐藏 IP、MAC 等可识别信息，方便发到网上求助")
	pf.BoolVarP(&g.verbose, "verbose", "v", false, "显示每条结论的判断依据")
	pf.BoolVar(&g.ascii, "ascii", defaultASCII(), "用文字图标代替 emoji（老式 Windows 控制台）")
	pf.StringVarP(&g.output, "output", "o", "", "同时把报告保存到指定文件")
	pf.StringVar(&g.html, "html", "", "同时生成单文件交互式 HTML 可视化报告（如 report.html）")
	pf.DurationVar(&g.timeout, "timeout", defaultTimeout(), "每项检查的超时时间")

	root.AddCommand(
		newDiagnoseCmd(g, exit, deps),
		newFirewallCmd(g, exit, deps),
		newPeerCmd(g, exit, deps),
		newProxyCheckCmd(g, exit, deps),
		newTailscaleCmd(g, exit, deps),
		newMeshCmd(g, exit, deps),
		newStreamCmd(g, exit, deps),
		newListenCmd(g, exit, deps),
		newBenchCmd(g, exit, deps),
		newFixCmd(g, exit, deps),
		newDiffCmd(g, exit, deps),
		newUICmd(g, exit, deps),
		newVersionCmd(),
	)
	return root
}

// run 执行一组检查并输出报告，返回退出码。
func run(cmd *cobra.Command, g *globalFlags, deps runtimeDeps, name string, checks []engine.Check) int {
	env := deps.newEnv(g.timeout)
	rep := engine.Run(cmd.Context(), env, name, checks)

	var buf bytes.Buffer
	var err error
	if g.json {
		err = report.WriteJSON(&buf, rep)
	} else {
		err = report.WriteText(&buf, rep, report.TextOptions{ASCII: g.ascii, Verbose: g.verbose, Redacted: g.redact})
	}
	if err != nil {
		fmt.Fprintln(cmd.ErrOrStderr(), "输出报告失败：", err)
		return ExitError
	}
	out := buf.Bytes()
	if g.redact {
		out = redactReportBytes(deps, out, rep)
	}
	_, _ = cmd.OutOrStdout().Write(out)

	if g.output != "" {
		if werr := os.WriteFile(g.output, out, 0o600); werr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "保存报告到 %s 失败：%v\n", g.output, werr)
			return ExitError
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "已保存报告到：%s\n", g.output)
	}

	if g.html != "" {
		var jbuf bytes.Buffer
		if jerr := report.WriteJSON(&jbuf, rep); jerr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "生成 HTML 报告失败：%v\n", jerr)
			return ExitError
		}
		jbytes := jbuf.Bytes()
		if g.redact {
			jbytes = redactReportBytes(deps, jbytes, rep)
		}
		var hbuf bytes.Buffer
		if herr := report.WriteHTMLFromJSON(&hbuf, jbytes, report.HTMLOptions{Redacted: g.redact}); herr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "生成 HTML 报告失败：%v\n", herr)
			return ExitError
		}
		if werr := os.WriteFile(g.html, hbuf.Bytes(), 0o600); werr != nil {
			fmt.Fprintf(cmd.ErrOrStderr(), "保存可视化报告到 %s 失败：%v\n", g.html, werr)
			return ExitError
		}
		fmt.Fprintf(cmd.ErrOrStderr(), "已生成可视化报告：%s\n", g.html)
	}

	if rep.Worst() == finding.Fail {
		return ExitProblem
	}
	return ExitOK
}

func redactReportBytes(deps runtimeDeps, b []byte, rep engine.Report) []byte {
	extraHosts := collectReportHostnames(rep)
	if deps.redactBytes != nil {
		return deps.redactBytes(b, extraHosts)
	}
	return (&redact.Redactor{}).WithTrustedHostnames(extraHosts...).Bytes(b)
}

func collectReportHostnames(rep engine.Report) []string {
	var hosts []string
	for _, s := range rep.Sections {
		for _, f := range s.Findings {
			for _, ev := range f.Evidence {
				switch ev.Key {
				case "peer", "mesh_peer", "self_name", "self_host", "idle_peer", "offline_peer":
					if ev.Value != "" {
						hosts = append(hosts, ev.Value)
					}
				}
			}
		}
	}
	return hosts
}

func defaultTimeout() time.Duration {
	if runtime.GOOS == "windows" {
		// Windows 上连续冷启动 PowerShell 较慢，默认留足 20s
		return 20 * time.Second
	}
	return 10 * time.Second
}

func defaultASCII() bool {
	if os.Getenv("NO_COLOR") != "" {
		return true
	}
	// Windows Terminal 会设置 WT_SESSION，能正常显示 emoji；老的 conhost 不行。
	return runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == ""
}

func pauseForEnter() {
	fmt.Print("\n按回车键关闭窗口……")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
