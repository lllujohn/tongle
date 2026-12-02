package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
)

func sample() engine.Report {
	return engine.Report{
		SchemaVersion: engine.SchemaVersion, Tool: "tongle", Version: "v0.0.0-test",
		OS: "darwin", Arch: "arm64", Command: "diagnose",
		StartedAt: time.Date(2026, 12, 2, 20, 30, 0, 0, time.Local),
		Sections: []engine.Section{{
			CheckID: "peer", Title: "设备隔离检测",
			Findings: []finding.Finding{
				finding.New("peer.proxy_arp", finding.Fail, "对方被网关隔离了").
					WithDetail("第一行\n第二行").
					WithFix("换到有线网", "或者用 Tailscale").
					WithEvidence("target_mac", "40:73:4d:1b:00:02"),
			},
		}},
		Summary: engine.Summary{Fail: 1},
	}
}

func TestWriteText(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteText(&buf, sample(), TextOptions{ASCII: true, Verbose: true}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"【设备隔离检测】", "[X]  对方被网关隔离了", "     第二行", "       2. 或者用 Tailscale", "target_mac = 40:73:4d:1b:00:02", "1 个问题"} {
		if !strings.Contains(out, want) {
			t.Errorf("输出缺少 %q：\n%s", want, out)
		}
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sample()); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(buf.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["schema_version"].(float64) != 1 {
		t.Error("缺少 schema_version")
	}
	if !strings.Contains(buf.String(), `"severity": "fail"`) {
		t.Errorf("severity 应序列化为字符串：%s", buf.String())
	}
}
