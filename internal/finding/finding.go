// Package finding 定义"一条体检结论"的数据结构。
//
// 所有检查项、渲染器与 JSON 输出均依赖本包定义的类型，字段含义对外保持向后兼容。
package finding

import (
	"fmt"
	"strings"
)

// Severity 是结论的严重程度。数值越大越严重（Skip 除外，它不参与排序）。
type Severity int

const (
	OK   Severity = iota // 正常
	Info                 // 提示信息，不需要处理
	Warn                 // 提醒：能用，但有隐患或体验会变差
	Fail                 // 问题：会导致连不上，需要处理
	Skip                 // 跳过：条件不满足或功能未实现
)

var sevNames = [...]string{"ok", "info", "warn", "fail", "skip"}

func (s Severity) String() string {
	if s < 0 || int(s) >= len(sevNames) {
		return fmt.Sprintf("severity(%d)", int(s))
	}
	return sevNames[s]
}

// MarshalText 让 JSON 输出为 "ok"/"warn" 等字符串，而不是数字。
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	for i, n := range sevNames {
		if n == string(b) {
			*s = Severity(i)
			return nil
		}
	}
	return fmt.Errorf("未知的 severity: %q", b)
}

// Rank 用于比较"谁更严重"。Skip 视为最轻。
func (s Severity) Rank() int {
	if s == Skip {
		return -1
	}
	return int(s)
}

// Evidence 是一条原始依据（命令输出里的关键字段）。只在 --verbose 或 JSON 中展示。
// 值里可以包含 IP/MAC，脱敏由 redact 包在输出阶段统一处理。
type Evidence struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Finding 是一条体检结论。写作规范见 docs/STYLE.md。
type Finding struct {
	// ID 是稳定标识，格式 "<检查ID>.<主题>"，例如 "peer.proxy_arp"。
	// 必须在 docs/RULES.md 中登记。Wiki 和 Issue 会按 ID 引用，发布后不得改名。
	ID       string     `json:"id"`
	Severity Severity   `json:"severity"`
	Title    string     `json:"title"`              // 一句话结论，结论先行
	Detail   string     `json:"detail,omitempty"`   // 大白话解释"这意味着什么"
	Fix      []string   `json:"fix,omitempty"`      // 怎么办：可执行步骤。Warn/Fail 必填
	Evidence []Evidence `json:"evidence,omitempty"` // 判断依据
}

// New 创建一条结论。
func New(id string, sev Severity, title string) Finding {
	return Finding{ID: id, Severity: sev, Title: title}
}

// WithDetail 设置说明（支持多行）。
func (f Finding) WithDetail(format string, a ...any) Finding {
	f.Detail = strings.TrimSpace(fmt.Sprintf(format, a...))
	return f
}

// WithFix 追加处理步骤。
func (f Finding) WithFix(steps ...string) Finding {
	f.Fix = append(append([]string(nil), f.Fix...), steps...)
	return f
}

// WithEvidence 追加一条依据。
func (f Finding) WithEvidence(key, value string) Finding {
	f.Evidence = append(append([]Evidence(nil), f.Evidence...), Evidence{Key: key, Value: value})
	return f
}

// NotImplemented 生成功能尚未实现时的占位结论。
func NotImplemented(checkID, what, note string) Finding {
	if note != "" {
		return New(checkID+".not_implemented", Skip, what+"：尚未实现").
			WithDetail("当前平台或版本暂未实现该项检查（%s）。", note)
	}
	return New(checkID+".not_implemented", Skip, what+"：尚未实现").
		WithDetail("当前平台或版本暂未实现该项检查。")
}
