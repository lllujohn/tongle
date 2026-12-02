package engine

import (
	"context"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/sysexec"
)

type stubCheck struct {
	id string
	fn func(ctx context.Context) []finding.Finding
}

func (s stubCheck) ID() string    { return s.id }
func (s stubCheck) Title() string { return s.id }
func (s stubCheck) Run(ctx context.Context, _ *Env) []finding.Finding {
	return s.fn(ctx)
}

func testEnv() *Env {
	return &Env{Platform: &platform.Fake{}, Exec: sysexec.NewFake(), CheckTimeout: 200 * time.Millisecond}
}

func TestRunOrderPanicTimeout(t *testing.T) {
	checks := []Check{
		stubCheck{"a", func(context.Context) []finding.Finding {
			return []finding.Finding{finding.New("a.x", finding.OK, "ok")}
		}},
		stubCheck{"b", func(context.Context) []finding.Finding { panic("boom") }},
		stubCheck{"c", func(ctx context.Context) []finding.Finding {
			<-ctx.Done()
			return nil
		}},
	}
	r := Run(context.Background(), testEnv(), "test", checks)
	if len(r.Sections) != 3 || r.Sections[0].CheckID != "a" || r.Sections[2].CheckID != "c" {
		t.Fatalf("小节顺序不对：%+v", r.Sections)
	}
	if got := r.Sections[1].Findings[0].ID; got != "b.internal_error" {
		t.Errorf("panic 应转成 internal_error，得到 %s", got)
	}
	if got := r.Sections[2].Findings[0].ID; got != "c.timeout" {
		t.Errorf("超时应输出 timeout，得到 %s", got)
	}
	if r.Worst() != finding.Fail {
		t.Errorf("Worst() = %v，期望 fail", r.Worst())
	}
	if r.Summary.OK != 1 || r.Summary.Fail != 1 || r.Summary.Warn != 1 {
		t.Errorf("Summary 统计错误：%+v", r.Summary)
	}
}
