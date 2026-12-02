// Package cli 定义命令行界面。只做参数解析和组装，不写诊断逻辑。
package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"time"

	"github.com/inconshreveable/mousetrap"
	"github.com/spf13/cobra"

	"github.com/yuehan/tongle/internal/engine"
	"github.com/yuehan/tongle/internal/finding"
	"github.com/yuehan/tongle/internal/platform"
	"github.com/yuehan/tongle/internal/redact"
	"github.com/yuehan/tongle/internal/report"
	"github.com/yuehan/tongle/internal/sysexec"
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
	timeout time.Duration
}

// Execute 运行命令行，返回进程退出码。
func Execute() int {
	// Windows 双击运行时，cobra 默认会提示“请在 cmd 里运行”然后退出；
	// 我们改为：直接执行体检，结束后等待回车再关窗口。
	cobra.MousetrapHelpText = ""

	g := &globalFlags{}
	exit := ExitOK

	root := &cobra.Command{
		Use:   "tongle",
		Short: "通了：大学生多设备互联体检工具",
		Long: `通了（tongle）帮你搞清楚：宿舍里的几台设备为什么连不上、该怎么办。

默认只读，不修改任何系统设置，不收集任何数据。
不带参数运行等同于 tongle diagnose。`,
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			exit = run(cmd, g, "diagnose", diagnoseChecks())
			return nil
		},
	}
	root.CompletionOptions.DisableDefaultCmd = true

	pf := root.PersistentFlags()
	pf.BoolVar(&g.json, "json", false, "输出 JSON（给程序或 Wiki 汇总用）")
	pf.BoolVar(&g.redact, "redact", false, "隐藏 IP、MAC 等可识别信息，方便发到网上求助")
	pf.BoolVarP(&g.verbose, "verbose", "v", false, "显示每条结论的判断依据")
	pf.BoolVar(&g.ascii, "ascii", defaultASCII(), "用文字图标代替 emoji（老式 Windows 控制台）")
	pf.DurationVar(&g.timeout, "timeout", 10*time.Second, "每项检查的超时时间")

	root.AddCommand(
		newDiagnoseCmd(g, &exit),
		newPeerCmd(g, &exit),
		newProxyCheckCmd(g, &exit),
		newTailscaleCmd(g, &exit),
		newVersionCmd(),
	)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	err := root.ExecuteContext(ctx)
	if err != nil {
		fmt.Fprintln(os.Stderr, "错误：", err)
		exit = ExitError
	}
	pauseIfDoubleClicked()
	return exit
}

// run 执行一组检查并输出报告，返回退出码。
func run(cmd *cobra.Command, g *globalFlags, name string, checks []engine.Check) int {
	runner := sysexec.OS{}
	env := &engine.Env{
		Platform:     platform.New(runner),
		Exec:         runner,
		CheckTimeout: g.timeout,
	}
	rep := engine.Run(cmd.Context(), env, name, checks)

	var buf bytes.Buffer
	var err error
	if g.json {
		err = report.WriteJSON(&buf, rep)
	} else {
		err = report.WriteText(&buf, rep, report.TextOptions{ASCII: g.ascii, Verbose: g.verbose, Redacted: g.redact})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "输出报告失败：", err)
		return ExitError
	}
	out := buf.Bytes()
	if g.redact {
		out = redact.Bytes(out)
	}
	_, _ = cmd.OutOrStdout().Write(out)

	if rep.Worst() == finding.Fail {
		return ExitProblem
	}
	return ExitOK
}

func defaultASCII() bool {
	// Windows Terminal 会设置 WT_SESSION，能正常显示 emoji；老的 conhost 不行。
	return runtime.GOOS == "windows" && os.Getenv("WT_SESSION") == ""
}

func pauseIfDoubleClicked() {
	if !mousetrap.StartedByExplorer() {
		return
	}
	fmt.Print("\n按回车键关闭窗口……")
	_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
}
