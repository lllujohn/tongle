// Package engine 定义检查项接口，并负责并发运行检查、汇总成报告。
//
// 【契约文件】Check 接口和 Report 结构（含 JSON 字段名）是对外稳定格式：
// v0.3 的各校数据汇总会直接消费 `tongle diagnose --json --redact` 的输出。
// 改 JSON 字段必须同时把 SchemaVersion 加 1。
package engine

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
	"github.com/lllujohn/tongle/internal/version"
)

// SchemaVersion 是 JSON 报告格式版本。
const SchemaVersion = 1

// Env 是检查项能用到的全部外部依赖。测试时换成 Fake 即可。
type Env struct {
	Platform     platform.Platform
	Exec         sysexec.Runner
	CheckTimeout time.Duration // 单项检查超时；0 表示不限
}

// Check 是一个检查项。
//
// 推荐写法（参考 checks/netinfo）：
//
//	Run()     采集事实（调用 Platform/Exec/网络），装进 Facts 结构
//	Analyze() 纯函数：Facts → []finding.Finding，不做任何 I/O，单测覆盖所有分支
type Check interface {
	ID() string    // 例如 "peer"；也是 Finding.ID 的前缀
	Title() string // 报告中的小节标题，例如 "设备隔离检测"
	Run(ctx context.Context, env *Env) []finding.Finding
}

// Section 是报告中的一节（对应一个检查项）。
type Section struct {
	CheckID   string            `json:"check_id"`
	Title     string            `json:"title"`
	Findings  []finding.Finding `json:"findings"`
	ElapsedMS int64             `json:"elapsed_ms"`
}

// Summary 统计各级别结论数量。
type Summary struct {
	OK   int `json:"ok"`
	Info int `json:"info"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
	Skip int `json:"skip"`
}

// Report 是一次运行的完整报告。
type Report struct {
	SchemaVersion int       `json:"schema_version"`
	Tool          string    `json:"tool"`
	Version       string    `json:"version"`
	OS            string    `json:"os"`
	Arch          string    `json:"arch"`
	Command       string    `json:"command"`
	StartedAt     time.Time `json:"started_at"`
	Sections      []Section `json:"sections"`
	Summary       Summary   `json:"summary"`
}

// Worst 返回报告中最严重的级别（忽略 Skip）。
func (r Report) Worst() finding.Severity {
	worst := finding.Skip
	for _, s := range r.Sections {
		for _, f := range s.Findings {
			if f.Severity.Rank() > worst.Rank() {
				worst = f.Severity
			}
		}
	}
	return worst
}

// Run 并发执行所有检查项，按传入顺序输出各节。单项崩溃或超时不影响其他项。
func Run(ctx context.Context, env *Env, command string, checks []Check) Report {
	r := Report{
		SchemaVersion: SchemaVersion,
		Tool:          "tongle",
		Version:       version.Version,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Command:       command,
		StartedAt:     time.Now(),
		Sections:      make([]Section, len(checks)),
	}
	var wg sync.WaitGroup
	for i, c := range checks {
		wg.Add(1)
		go func(i int, c Check) {
			defer wg.Done()
			r.Sections[i] = runOne(ctx, env, c)
		}(i, c)
	}
	wg.Wait()
	for _, s := range r.Sections {
		for _, f := range s.Findings {
			switch f.Severity {
			case finding.OK:
				r.Summary.OK++
			case finding.Info:
				r.Summary.Info++
			case finding.Warn:
				r.Summary.Warn++
			case finding.Fail:
				r.Summary.Fail++
			case finding.Skip:
				r.Summary.Skip++
			}
		}
	}
	return r
}

func runOne(ctx context.Context, env *Env, c Check) (s Section) {
	start := time.Now()
	s = Section{CheckID: c.ID(), Title: c.Title()}
	cctx := ctx
	if env.CheckTimeout > 0 {
		var cancel context.CancelFunc
		cctx, cancel = context.WithTimeout(ctx, env.CheckTimeout)
		defer cancel()
	}
	defer func() {
		if p := recover(); p != nil {
			s.Findings = append(s.Findings, finding.New(c.ID()+".internal_error", finding.Fail, "内部错误：这项检查崩溃了").
				WithDetail("这是 tongle 自身的 bug，不是你的网络问题。").
				WithFix("请把下面的错误信息贴到项目 Issue 里，帮助我们修复。").
				WithEvidence("panic", fmt.Sprint(p)))
		}
		s.ElapsedMS = time.Since(start).Milliseconds()
	}()
	s.Findings = c.Run(cctx, env)
	if errors.Is(cctx.Err(), context.DeadlineExceeded) {
		s.Findings = append(s.Findings, finding.New(c.ID()+".timeout", finding.Warn, "这项检查超时了，结果可能不完整").
			WithFix("可以加 --timeout 20s 再试一次。"))
	}
	return s
}
