package diff

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"
)

var osDisplayNames = map[string]string{
	"darwin":  "macOS",
	"windows": "Windows",
	"linux":   "Linux",
}

func arrow(ascii bool) string {
	if ascii {
		return "->"
	}
	return "→"
}

func verdictIcon(v Verdict, ascii bool) string {
	if ascii {
		switch v {
		case VerdictImproved:
			return "[OK]"
		case VerdictRegressed:
			return "[X]"
		case VerdictMixed:
			return "[!]"
		default:
			return "[-]"
		}
	}
	switch v {
	case VerdictImproved:
		return "✅"
	case VerdictRegressed:
		return "❌"
	case VerdictMixed:
		return "⚠️"
	default:
		return "➖"
	}
}

func verdictText(v Verdict) string {
	switch v {
	case VerdictImproved:
		return "有改善"
	case VerdictRegressed:
		return "有恶化"
	case VerdictMixed:
		return "有改善也有恶化"
	case VerdictUnchanged:
		return "无变化"
	default:
		return string(v)
	}
}

func sectionIcon(kind EntryKind, ascii bool) string {
	if ascii {
		switch kind {
		case EntryResolved:
			return "[OK]"
		case EntryRegressed:
			return "[!]"
		case EntryImprovedInfo:
			return "[+]"
		case EntryMetricChanged:
			return "[~]"
		default:
			return "[-]"
		}
	}
	switch kind {
	case EntryResolved:
		return "✅"
	case EntryRegressed:
		return "⚠️"
	case EntryImprovedInfo:
		return "📈"
	case EntryMetricChanged:
		return "📊"
	default:
		return "ℹ️"
	}
}

func sectionHeading(kind EntryKind) string {
	switch kind {
	case EntryResolved:
		return "已修复"
	case EntryRegressed:
		return "新增或恶化"
	case EntryImprovedInfo:
		return "新增通路"
	case EntryMetricChanged:
		return "关键指标变化"
	default:
		return string(kind)
	}
}

// WriteText 输出面向终端阅读的中文对比摘要。ascii 为 true 时用纯 ASCII 标记代替 emoji。
func WriteText(w io.Writer, res Result, ascii bool) error {
	var b strings.Builder
	arr := arrow(ascii)

	fmt.Fprintf(&b, "通了 tongle 对比报告 · 改前 %s 改后\n", arr)
	if meta := formatMeta(res.BeforeVersion, res.BeforeOS, res.BeforeTime); meta != "" {
		fmt.Fprintf(&b, "改前：%s\n", meta)
	}
	if meta := formatMeta(res.AfterVersion, res.AfterOS, res.AfterTime); meta != "" {
		fmt.Fprintf(&b, "改后：%s\n", meta)
	}

	sum := res.Summary
	fmt.Fprintf(&b, "总体结论：%s %s（fail %d%s%d · warn %d%s%d · ok %d%s%d）\n",
		verdictIcon(res.Verdict, ascii),
		verdictText(res.Verdict),
		sum.BeforeFail, arr, sum.AfterFail,
		sum.BeforeWarn, arr, sum.AfterWarn,
		sum.BeforeOK, arr, sum.AfterOK,
	)

	groups := []struct {
		kind    EntryKind
		entries []Entry
	}{
		{EntryResolved, res.Resolved},
		{EntryRegressed, res.Regressed},
		{EntryImprovedInfo, res.ImprovedInfo},
		{EntryMetricChanged, res.MetricChanged},
	}

	hasAny := false
	for _, g := range groups {
		if len(g.entries) == 0 {
			continue
		}
		hasAny = true
		fmt.Fprintf(&b, "\n%s %s（%d）\n", sectionIcon(g.kind, ascii), sectionHeading(g.kind), len(g.entries))
		for _, e := range g.entries {
			label := formatEntryID(e)
			sevChange := formatSeverityChange(e, arr)
			title := formatTitleChange(e, arr)
			fmt.Fprintf(&b, "  - %s  [%s]", label, sevChange)
			if title != "" {
				fmt.Fprintf(&b, "  %s", flattenLines(title))
			}
			b.WriteByte('\n')
			if len(e.Metrics) > 0 {
				fmt.Fprintf(&b, "    指标：%s\n", formatMetrics(e.Metrics, arr))
			}
		}
	}

	if !hasAny {
		b.WriteString("\n没有发现级别或关键指标变化。\n")
	}

	sep := strings.Repeat("─", 40)
	if ascii {
		sep = strings.Repeat("-", 40)
	}
	fmt.Fprintf(&b, "\n%s\n", sep)
	fmt.Fprintf(&b, "统计：已修复 %d · 新增或恶化 %d · 新增通路 %d · 关键指标变化 %d · 未变化 %d\n",
		sum.Resolved, sum.Regressed, sum.ImprovedInfo, sum.MetricChanged, sum.Unchanged)

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteMarkdown 输出适合粘贴到 GitHub Issue / PR 的 Markdown 对比报告。
func WriteMarkdown(w io.Writer, res Result) error {
	var b strings.Builder
	sum := res.Summary

	b.WriteString("## 通了 tongle 对比报告（改前 → 改后）\n\n")
	fmt.Fprintf(&b, "- **总体结论**：%s %s\n", verdictIcon(res.Verdict, false), verdictText(res.Verdict))
	if meta := formatMeta(res.BeforeVersion, res.BeforeOS, res.BeforeTime); meta != "" {
		fmt.Fprintf(&b, "- **改前**：%s\n", escapeMDCell(meta))
	}
	if meta := formatMeta(res.AfterVersion, res.AfterOS, res.AfterTime); meta != "" {
		fmt.Fprintf(&b, "- **改后**：%s\n", escapeMDCell(meta))
	}
	fmt.Fprintf(&b, "- **变更统计**：已修复 %d · 新增或恶化 %d · 新增通路 %d · 关键指标变化 %d · 未变化 %d\n",
		sum.Resolved, sum.Regressed, sum.ImprovedInfo, sum.MetricChanged, sum.Unchanged)

	b.WriteString("\n| 级别 | 改前 | 改后 | 变化 |\n")
	b.WriteString("| --- | ---: | ---: | ---: |\n")
	writeCountRow(&b, "fail", sum.BeforeFail, sum.AfterFail)
	writeCountRow(&b, "warn", sum.BeforeWarn, sum.AfterWarn)
	writeCountRow(&b, "ok", sum.BeforeOK, sum.AfterOK)
	writeCountRow(&b, "info", sum.BeforeInfo, sum.AfterInfo)
	writeCountRow(&b, "skip", sum.BeforeSkip, sum.AfterSkip)

	groups := []struct {
		kind    EntryKind
		entries []Entry
	}{
		{EntryResolved, res.Resolved},
		{EntryRegressed, res.Regressed},
		{EntryImprovedInfo, res.ImprovedInfo},
		{EntryMetricChanged, res.MetricChanged},
	}

	hasAny := false
	for _, g := range groups {
		if len(g.entries) == 0 {
			continue
		}
		hasAny = true
		fmt.Fprintf(&b, "\n### %s %s（%d）\n\n", sectionIcon(g.kind, false), sectionHeading(g.kind), len(g.entries))
		b.WriteString("| 检查项 | 规则 ID | 区分标识 | 级别变化 | 结论 | 指标变化 |\n")
		b.WriteString("| --- | --- | --- | --- | --- | --- |\n")
		for _, e := range g.entries {
			checkCol := e.CheckID
			if e.SectionTitle != "" {
				checkCol = e.SectionTitle
			}
			discCol := e.Discriminator
			if discCol == "" {
				discCol = "-"
			}
			metricCol := formatMetrics(e.Metrics, "→")
			if metricCol == "" {
				metricCol = "-"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n",
				escapeMDCell(checkCol),
				escapeMDCell(e.FindingID),
				escapeMDCell(discCol),
				escapeMDCell(formatSeverityChange(e, "→")),
				escapeMDCell(formatTitleChange(e, "→")),
				escapeMDCell(metricCol),
			)
		}
	}

	if !hasAny {
		b.WriteString("\n没有发现级别或关键指标变化。\n")
	}

	_, err := io.WriteString(w, b.String())
	return err
}

// WriteJSON 输出缩进格式化的 JSON 对比结果（关闭 HTML 转义）。
func WriteJSON(w io.Writer, res Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(res)
}

func writeCountRow(b *strings.Builder, label string, before, after int) {
	delta := after - before
	deltaStr := fmt.Sprintf("%+d", delta)
	if delta == 0 {
		deltaStr = "0"
	}
	fmt.Fprintf(b, "| %s | %d | %d | %s |\n", label, before, after, deltaStr)
}

func formatMeta(ver, osName string, t time.Time) string {
	var parts []string
	if ver != "" {
		parts = append(parts, ver)
	}
	if osName != "" {
		if d := osDisplayNames[osName]; d != "" {
			parts = append(parts, d)
		} else {
			parts = append(parts, osName)
		}
	}
	if !t.IsZero() {
		parts = append(parts, t.Format("2006-01-02 15:04"))
	}
	return strings.Join(parts, " · ")
}

func formatEntryID(e Entry) string {
	var parts []string
	if e.SectionTitle != "" {
		parts = append(parts, e.SectionTitle)
	} else if e.CheckID != "" {
		parts = append(parts, e.CheckID)
	}
	id := e.FindingID
	if e.Discriminator != "" {
		id += " (" + e.Discriminator + ")"
	}
	parts = append(parts, id)
	return strings.Join(parts, " · ")
}

func formatSeverityChange(e Entry, arr string) string {
	switch {
	case e.HasBefore && e.HasAfter:
		if e.BeforeSeverity == e.AfterSeverity {
			return e.AfterSeverity.String()
		}
		return fmt.Sprintf("%s %s %s", e.BeforeSeverity, arr, e.AfterSeverity)
	case e.HasBefore:
		return fmt.Sprintf("%s %s 已消失", e.BeforeSeverity, arr)
	case e.HasAfter:
		return fmt.Sprintf("新增 %s %s", arr, e.AfterSeverity)
	default:
		return "-"
	}
}

func formatTitleChange(e Entry, arr string) string {
	switch {
	case e.HasBefore && e.HasAfter:
		if e.BeforeTitle == "" {
			return e.AfterTitle
		}
		if e.AfterTitle == "" || e.BeforeTitle == e.AfterTitle {
			return e.BeforeTitle
		}
		return fmt.Sprintf("%s %s %s", e.BeforeTitle, arr, e.AfterTitle)
	case e.HasAfter:
		return e.AfterTitle
	default:
		return e.BeforeTitle
	}
}

func formatMetrics(metrics []MetricDelta, arr string) string {
	if len(metrics) == 0 {
		return ""
	}
	parts := make([]string, 0, len(metrics))
	for _, m := range metrics {
		bv := m.Before
		if bv == "" {
			bv = "-"
		}
		av := m.After
		if av == "" {
			av = "-"
		}
		parts = append(parts, fmt.Sprintf("%s %s %s %s", m.Key, bv, arr, av))
	}
	return strings.Join(parts, ", ")
}

func flattenLines(s string) string {
	r := strings.NewReplacer("\r\n", " ", "\n", " ", "\r", " ")
	return r.Replace(s)
}

var mdCellEscaper = strings.NewReplacer(
	"\r\n", "<br>",
	"\n", "<br>",
	"\r", "<br>",
	"|", "\\|",
)

func escapeMDCell(s string) string {
	return mdCellEscaper.Replace(s)
}
