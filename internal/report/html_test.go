package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
)

func TestWriteHTMLStandaloneAndXSSSafe(t *testing.T) {
	rep := engine.Report{
		SchemaVersion: engine.SchemaVersion,
		Tool:          "tongle",
		Version:       "v0.1.0",
		OS:            "darwin",
		Arch:          "arm64",
		Command:       "diagnose",
		StartedAt:     time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC),
		Sections: []engine.Section{
			{
				CheckID:   "peer",
				Title:     "设备隔离检测",
				ElapsedMS: 42,
				Findings: []finding.Finding{
					finding.New("peer.proxy_arp", finding.Fail, `网关代答</script><img src=x onerror=alert(1)>`).
						WithDetail("详情包含 /*__TONGLE_SCRIPT__*/ 占位符字面量 & <tag>").
						WithEvidence("target_mac", "40:73:4d:xx:xx:xx"),
				},
			},
		},
		Summary: engine.Summary{Fail: 1},
	}

	var buf bytes.Buffer
	if err := WriteHTML(&buf, rep, HTMLOptions{Redacted: true}); err != nil {
		t.Fatalf("WriteHTML 失败：%v", err)
	}
	html := buf.String()

	if !strings.HasPrefix(html, "<!DOCTYPE html>") {
		t.Error("输出的 HTML 缺少 DOCTYPE")
	}
	for _, marker := range []string{"/*__TONGLE_STYLE__*/", "/*__TONGLE_BOOTSTRAP__*/", "/*__TONGLE_HERO_LIGHT__*/", "/*__TONGLE_HERO_DARK__*/"} {
		if strings.Contains(html, marker) {
			t.Errorf("HTML 中残留未替换占位符 %q", marker)
		}
	}
	if !strings.Contains(html, "data:image/webp;base64,") {
		t.Error("HTML 缺少内嵌 WebP 主视觉图")
	}
	// 恶意 </script> 必须被转义为 \u003c/script\u003e
	if strings.Contains(html, "网关代答</script>") {
		t.Fatal("未对嵌入脚本的 </script> 进行安全转义，存在 XSS 风险")
	}
	if !strings.Contains(html, `\u003c/script\u003e`) {
		t.Error("期望在 bootstrap JSON 中看到安全转义后的 \\u003c/script\\u003e")
	}
	if !strings.Contains(html, `"mode":"static"`) || !strings.Contains(html, `"redacted":true`) {
		t.Error("缺少 static bootstrap 字段")
	}
}

func TestWriteLiveHTMLAndInvalidJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteLiveHTML(&buf, LiveUIOptions{
		Token:         "deadbeef0123",
		Version:       "v0.1.0",
		OS:            "windows",
		Arch:          "amd64",
		DefaultRedact: true,
	}); err != nil {
		t.Fatalf("WriteLiveHTML 失败：%v", err)
	}
	html := buf.String()
	if !strings.Contains(html, `"mode":"live"`) || !strings.Contains(html, `"token":"deadbeef0123"`) {
		t.Error("Live HTML 缺少 mode 或 token")
	}

	var bad bytes.Buffer
	if err := WriteHTMLFromJSON(&bad, []byte(`{not-json`), HTMLOptions{}); err == nil {
		t.Error("非法 JSON 应返回错误")
	}
}
