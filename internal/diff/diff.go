// Package diff 比较两次 tongle 诊断报告（改前与改后）的差异。
package diff

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
)

// Verdict 表示两次报告对比的总体结论。
type Verdict string

const (
	VerdictImproved  Verdict = "improved"
	VerdictRegressed Verdict = "regressed"
	VerdictMixed     Verdict = "mixed"
	VerdictUnchanged Verdict = "unchanged"
)

// EntryKind 表示单条差异的分类。
type EntryKind string

const (
	EntryResolved      EntryKind = "resolved"
	EntryRegressed     EntryKind = "regressed"
	EntryImprovedInfo  EntryKind = "improved_info"
	EntryMetricChanged EntryKind = "metric_changed"
)

// discriminatorKeys 定义提取区分标识的优先级顺序。
var discriminatorKeys = []string{
	"peer",
	"port",
	"mesh",
	"subnet",
	"target",
	"mesh_iface",
}

// metricKeys 定义参与对比的关键指标 Evidence 键（顺序固定以保证输出稳定）。
var metricKeys = []string{
	"rtt_ms",
	"path_mtu",
	"loss_pct",
	"jitter_ms",
	"recommended_mbps",
	"direct_addr",
	"sunshine_packet_size",
}

// MetricDelta 记录单个关键指标在改前与改后的取值变化。
type MetricDelta struct {
	Key    string `json:"key"`
	Before string `json:"before"`
	After  string `json:"after"`
}

// Entry 表示一条按 (check_id, finding_id, discriminator) 对齐后的差异记录。
// BeforeSeverity 仅在 HasBefore 为 true 时有效；AfterSeverity 仅在 HasAfter 为 true 时有效。
type Entry struct {
	Kind           EntryKind        `json:"kind"`
	CheckID        string           `json:"check_id"`
	SectionTitle   string           `json:"section_title,omitempty"`
	FindingID      string           `json:"finding_id"`
	Discriminator  string           `json:"discriminator,omitempty"`
	HasBefore      bool             `json:"has_before"`
	BeforeSeverity finding.Severity `json:"before_severity"`
	HasAfter       bool             `json:"has_after"`
	AfterSeverity  finding.Severity `json:"after_severity"`
	BeforeTitle    string           `json:"before_title,omitempty"`
	AfterTitle     string           `json:"after_title,omitempty"`
	Metrics        []MetricDelta    `json:"metrics,omitempty"`
}

// Summary 汇总差异条数以及改前、改后各级别结论数量。
type Summary struct {
	Resolved      int `json:"resolved"`
	Regressed     int `json:"regressed"`
	ImprovedInfo  int `json:"improved_info"`
	MetricChanged int `json:"metric_changed"`
	Unchanged     int `json:"unchanged"`

	BeforeOK   int `json:"before_ok"`
	BeforeWarn int `json:"before_warn"`
	BeforeFail int `json:"before_fail"`
	BeforeInfo int `json:"before_info"`
	BeforeSkip int `json:"before_skip"`

	AfterOK   int `json:"after_ok"`
	AfterWarn int `json:"after_warn"`
	AfterFail int `json:"after_fail"`
	AfterInfo int `json:"after_info"`
	AfterSkip int `json:"after_skip"`
}

// Result 是两次报告对比后的完整结果。
type Result struct {
	Verdict       Verdict   `json:"verdict"`
	BeforeTime    time.Time `json:"before_time"`
	AfterTime     time.Time `json:"after_time"`
	BeforeOS      string    `json:"before_os"`
	AfterOS       string    `json:"after_os"`
	BeforeVersion string    `json:"before_version"`
	AfterVersion  string    `json:"after_version"`
	Summary       Summary   `json:"summary"`
	Resolved      []Entry   `json:"resolved"`
	Regressed     []Entry   `json:"regressed"`
	ImprovedInfo  []Entry   `json:"improved_info"`
	MetricChanged []Entry   `json:"metric_changed"`
}

type itemKey struct {
	checkID   string
	findingID string
	disc      string
}

type indexedFinding struct {
	checkID      string
	sectionTitle string
	finding      finding.Finding
	disc         string
}

// Compare 比较改前 (before) 与改后 (after) 两份诊断报告。
//
// 对齐键为 (section.CheckID, finding.ID, discriminator)。同一报告内若发生键碰撞，
// 会按出现顺序依次追加 #2、#3... 以保证结果确定。
//
// 仅在 before 中出现的 OK/Info/Skip 结论、仅在 after 中出现的 Info/Skip 结论，
// 以及 Fail/Warn 降为 Skip/Info 或 OK 变为 Info/Skip 的情况均计入 Unchanged，
// 不当作已修复或恶化处理。
func Compare(before, after engine.Report) Result {
	res := Result{
		BeforeTime:    before.StartedAt,
		AfterTime:     after.StartedAt,
		BeforeOS:      before.OS,
		AfterOS:       after.OS,
		BeforeVersion: before.Version,
		AfterVersion:  after.Version,
		Resolved:      []Entry{},
		Regressed:     []Entry{},
		ImprovedInfo:  []Entry{},
		MetricChanged: []Entry{},
	}

	beforeIdx := indexReport(before, &res.Summary, true)
	afterIdx := indexReport(after, &res.Summary, false)

	keys := make([]itemKey, 0, len(beforeIdx)+len(afterIdx))
	for k := range beforeIdx {
		keys = append(keys, k)
	}
	for k := range afterIdx {
		if _, ok := beforeIdx[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Slice(keys, func(i, j int) bool {
		return lessKey(keys[i], keys[j])
	})

	for _, k := range keys {
		bItem, inBefore := beforeIdx[k]
		aItem, inAfter := afterIdx[k]

		switch {
		case inBefore && inAfter:
			sectionTitle := aItem.sectionTitle
			if sectionTitle == "" {
				sectionTitle = bItem.sectionTitle
			}
			metrics := diffMetrics(bItem.finding.Evidence, aItem.finding.Evidence)
			entry := Entry{
				CheckID:        k.checkID,
				SectionTitle:   sectionTitle,
				FindingID:      k.findingID,
				Discriminator:  k.disc,
				HasBefore:      true,
				BeforeSeverity: bItem.finding.Severity,
				HasAfter:       true,
				AfterSeverity:  aItem.finding.Severity,
				BeforeTitle:    bItem.finding.Title,
				AfterTitle:     aItem.finding.Title,
				Metrics:        metrics,
			}
			kind, changed := classifyBoth(bItem.finding.Severity, aItem.finding.Severity, len(metrics) > 0)
			if !changed {
				res.Summary.Unchanged++
				continue
			}
			entry.Kind = kind
			appendEntry(&res, entry)

		case inBefore:
			if bItem.finding.Severity == finding.Fail || bItem.finding.Severity == finding.Warn {
				res.Resolved = append(res.Resolved, Entry{
					Kind:           EntryResolved,
					CheckID:        k.checkID,
					SectionTitle:   bItem.sectionTitle,
					FindingID:      k.findingID,
					Discriminator:  k.disc,
					HasBefore:      true,
					BeforeSeverity: bItem.finding.Severity,
					HasAfter:       false,
					AfterSeverity:  finding.Skip,
					BeforeTitle:    bItem.finding.Title,
				})
			} else {
				res.Summary.Unchanged++
			}

		case inAfter:
			switch aItem.finding.Severity {
			case finding.Fail, finding.Warn:
				res.Regressed = append(res.Regressed, Entry{
					Kind:           EntryRegressed,
					CheckID:        k.checkID,
					SectionTitle:   aItem.sectionTitle,
					FindingID:      k.findingID,
					Discriminator:  k.disc,
					HasBefore:      false,
					BeforeSeverity: finding.Skip,
					HasAfter:       true,
					AfterSeverity:  aItem.finding.Severity,
					AfterTitle:     aItem.finding.Title,
				})
			case finding.OK:
				res.ImprovedInfo = append(res.ImprovedInfo, Entry{
					Kind:           EntryImprovedInfo,
					CheckID:        k.checkID,
					SectionTitle:   aItem.sectionTitle,
					FindingID:      k.findingID,
					Discriminator:  k.disc,
					HasBefore:      false,
					BeforeSeverity: finding.Skip,
					HasAfter:       true,
					AfterSeverity:  aItem.finding.Severity,
					AfterTitle:     aItem.finding.Title,
				})
			default:
				res.Summary.Unchanged++
			}
		}
	}

	sortEntries(res.Resolved)
	sortEntries(res.Regressed)
	sortEntries(res.ImprovedInfo)
	sortEntries(res.MetricChanged)

	res.Summary.Resolved = len(res.Resolved)
	res.Summary.Regressed = len(res.Regressed)
	res.Summary.ImprovedInfo = len(res.ImprovedInfo)
	res.Summary.MetricChanged = len(res.MetricChanged)

	res.Verdict = computeVerdict(res.Summary)
	return res
}

func indexReport(r engine.Report, sum *Summary, isBefore bool) map[itemKey]indexedFinding {
	items := make(map[itemKey]indexedFinding)
	for _, sec := range r.Sections {
		for _, f := range sec.Findings {
			countSeverity(sum, f.Severity, isBefore)
			base := extractDiscriminator(f.Evidence)
			disc := base
			k := itemKey{checkID: sec.CheckID, findingID: f.ID, disc: disc}
			if _, exists := items[k]; exists {
				for n := 2; ; n++ {
					if base == "" {
						disc = fmt.Sprintf("#%d", n)
					} else {
						disc = fmt.Sprintf("%s#%d", base, n)
					}
					k.disc = disc
					if _, exists := items[k]; !exists {
						break
					}
				}
			}
			items[k] = indexedFinding{
				checkID:      sec.CheckID,
				sectionTitle: sec.Title,
				finding:      f,
				disc:         disc,
			}
		}
	}
	return items
}

func countSeverity(sum *Summary, sev finding.Severity, isBefore bool) {
	if isBefore {
		switch sev {
		case finding.OK:
			sum.BeforeOK++
		case finding.Warn:
			sum.BeforeWarn++
		case finding.Fail:
			sum.BeforeFail++
		case finding.Info:
			sum.BeforeInfo++
		case finding.Skip:
			sum.BeforeSkip++
		}
		return
	}
	switch sev {
	case finding.OK:
		sum.AfterOK++
	case finding.Warn:
		sum.AfterWarn++
	case finding.Fail:
		sum.AfterFail++
	case finding.Info:
		sum.AfterInfo++
	case finding.Skip:
		sum.AfterSkip++
	}
}

func extractDiscriminator(ev []finding.Evidence) string {
	for _, key := range discriminatorKeys {
		for _, e := range ev {
			if e.Key == key {
				v := strings.TrimSpace(e.Value)
				if v != "" {
					return key + "=" + v
				}
			}
		}
	}
	return ""
}

func diffMetrics(beforeEv, afterEv []finding.Evidence) []MetricDelta {
	var deltas []MetricDelta
	for _, key := range metricKeys {
		bv := lookupEvidence(beforeEv, key)
		av := lookupEvidence(afterEv, key)
		if bv != av {
			deltas = append(deltas, MetricDelta{
				Key:    key,
				Before: bv,
				After:  av,
			})
		}
	}
	return deltas
}

func lookupEvidence(ev []finding.Evidence, key string) string {
	for _, e := range ev {
		if e.Key == key {
			if v := strings.TrimSpace(e.Value); v != "" {
				return v
			}
		}
	}
	return ""
}

func classifyBoth(before, after finding.Severity, hasMetricDelta bool) (EntryKind, bool) {
	switch {
	case (before == finding.Fail || before == finding.Warn) && after == finding.OK:
		return EntryResolved, true
	case before == finding.Fail && after == finding.Warn:
		return EntryResolved, true
	case (before == finding.OK || before == finding.Info || before == finding.Skip) && (after == finding.Warn || after == finding.Fail):
		return EntryRegressed, true
	case before == finding.Warn && after == finding.Fail:
		return EntryRegressed, true
	case (before == finding.Info || before == finding.Skip) && after == finding.OK:
		return EntryImprovedInfo, true
	case before == after && hasMetricDelta:
		return EntryMetricChanged, true
	default:
		return "", false
	}
}

func appendEntry(res *Result, e Entry) {
	switch e.Kind {
	case EntryResolved:
		res.Resolved = append(res.Resolved, e)
	case EntryRegressed:
		res.Regressed = append(res.Regressed, e)
	case EntryImprovedInfo:
		res.ImprovedInfo = append(res.ImprovedInfo, e)
	case EntryMetricChanged:
		res.MetricChanged = append(res.MetricChanged, e)
	}
}

// computeVerdict 根据分类计数计算总体结论。
// 仅存在指标漂移（MetricChanged > 0 且无修复/新增通路/恶化）时仍返回 VerdictUnchanged。
func computeVerdict(sum Summary) Verdict {
	positive := sum.Resolved + sum.ImprovedInfo
	switch {
	case sum.Regressed > 0 && positive > 0:
		return VerdictMixed
	case sum.Regressed > 0:
		return VerdictRegressed
	case positive > 0:
		return VerdictImproved
	default:
		return VerdictUnchanged
	}
}

func lessKey(a, b itemKey) bool {
	if a.checkID != b.checkID {
		return a.checkID < b.checkID
	}
	if a.findingID != b.findingID {
		return a.findingID < b.findingID
	}
	return a.disc < b.disc
}

func sortEntries(entries []Entry) {
	sort.Slice(entries, func(i, j int) bool {
		return lessKey(
			itemKey{checkID: entries[i].CheckID, findingID: entries[i].FindingID, disc: entries[i].Discriminator},
			itemKey{checkID: entries[j].CheckID, findingID: entries[j].FindingID, disc: entries[j].Discriminator},
		)
	})
}
