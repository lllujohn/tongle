// Package report 把 engine.Report 渲染成给人看的中文文本或给程序用的 JSON。
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
)

// TextOptions 控制文本输出。
type TextOptions struct {
	ASCII    bool // 用 [OK] [!] 代替 emoji（老式 Windows 控制台显示不了 emoji）
	Verbose  bool // 显示每条结论的依据
	Redacted bool // 在标题注明“已脱敏”
}

func icon(s finding.Severity, ascii bool) string {
	if ascii {
		return [...]string{"[OK]", "[i] ", "[! ]", "[X] ", "[- ]"}[s]
	}
	return [...]string{"✅", "ℹ️ ", "⚠️ ", "❌", "⏭️ "}[s]
}

var osNames = map[string]string{"darwin": "macOS", "windows": "Windows", "linux": "Linux"}

// WriteText 输出中文大白话报告。
func WriteText(w io.Writer, r engine.Report, o TextOptions) error {
	var b strings.Builder
	osName := osNames[r.OS]
	if osName == "" {
		osName = r.OS
	}
	fmt.Fprintf(&b, "通了 tongle %s · %s %s · %s", r.Version, osName, r.Arch, r.StartedAt.Format("2006-01-02 15:04"))
	if o.Redacted {
		b.WriteString(" ·（已隐藏 IP/MAC）")
	}
	b.WriteString("\n")

	for _, s := range r.Sections {
		fmt.Fprintf(&b, "\n【%s】\n", s.Title)
		if len(s.Findings) == 0 {
			b.WriteString("  （没有结果）\n")
		}
		for _, f := range s.Findings {
			fmt.Fprintf(&b, "  %s %s\n", icon(f.Severity, o.ASCII), f.Title)
			if f.Detail != "" {
				writeIndented(&b, f.Detail, "     ")
			}
			if len(f.Fix) > 0 {
				b.WriteString("     怎么办：\n")
				for i, step := range f.Fix {
					writeIndented(&b, fmt.Sprintf("%d. %s", i+1, step), "       ")
				}
			}
			if o.Verbose && len(f.Evidence) > 0 {
				b.WriteString("     依据：\n")
				for _, e := range f.Evidence {
					writeIndented(&b, e.Key+" = "+e.Value, "       ")
				}
			}
		}
	}

	b.WriteString("\n" + strings.Repeat("─", 40) + "\n")
	sum := r.Summary
	parts := []string{}
	if sum.Fail > 0 {
		parts = append(parts, fmt.Sprintf("%s %d 个问题", icon(finding.Fail, o.ASCII), sum.Fail))
	}
	if sum.Warn > 0 {
		parts = append(parts, fmt.Sprintf("%s %d 个提醒", icon(finding.Warn, o.ASCII), sum.Warn))
	}
	parts = append(parts, fmt.Sprintf("%s %d 项正常", icon(finding.OK, o.ASCII), sum.OK))
	fmt.Fprintf(&b, "结论：%s\n", strings.Join(parts, " · "))
	if !o.Redacted {
		b.WriteString("提示：加 --redact 可以隐藏 IP 和 MAC，再把报告发到网上求助。\n")
	}
	if !o.Verbose {
		b.WriteString("提示：加 -v 可以看到每条结论的判断依据。\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeIndented(b *strings.Builder, text, prefix string) {
	for _, line := range strings.Split(strings.TrimRight(text, "\n"), "\n") {
		b.WriteString(prefix + line + "\n")
	}
}

// WriteJSON 输出机器可读的报告（格式见 engine.Report，带 schema_version）。
func WriteJSON(w io.Writer, r engine.Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(r)
}
