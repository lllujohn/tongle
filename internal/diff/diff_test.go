package diff

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
)

func makeReport(ts time.Time, osName, ver string, sections ...engine.Section) engine.Report {
	return engine.Report{
		SchemaVersion: engine.SchemaVersion,
		Tool:          "tongle",
		Version:       ver,
		OS:            osName,
		Arch:          "arm64",
		Command:       "diagnose",
		StartedAt:     ts,
		Sections:      sections,
	}
}

func TestCompareProxyTUNHijackResolved(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(10 * time.Minute)

	before := makeReport(t0, "darwin", "v0.1.0", engine.Section{
		CheckID: "proxy",
		Title:   "代理冲突检测",
		Findings: []finding.Finding{
			finding.New("proxy.tun_hijack", finding.Fail, "代理 TUN 劫持了 Tailscale 网段").
				WithEvidence("target", "100.64.0.0/10"),
		},
	})
	after := makeReport(t1, "darwin", "v0.1.0", engine.Section{
		CheckID: "proxy",
		Title:   "代理冲突检测",
		Findings: []finding.Finding{
			finding.New("proxy.ts_route_ok", finding.OK, "Tailscale 网段已走直连网卡").
				WithEvidence("target", "100.64.0.0/10"),
		},
	})

	res := Compare(before, after)
	if res.Verdict != VerdictImproved {
		t.Fatalf("verdict = %q, want %q", res.Verdict, VerdictImproved)
	}
	if len(res.Resolved) != 1 {
		t.Fatalf("resolved len = %d, want 1", len(res.Resolved))
	}
	got := res.Resolved[0]
	if got.FindingID != "proxy.tun_hijack" || !got.HasBefore || got.HasAfter {
		t.Fatalf("unexpected resolved entry: %+v", got)
	}
	if got.BeforeSeverity != finding.Fail || got.Discriminator != "target=100.64.0.0/10" {
		t.Fatalf("unexpected resolved fields: %+v", got)
	}
	if len(res.ImprovedInfo) != 1 || res.ImprovedInfo[0].FindingID != "proxy.ts_route_ok" || res.ImprovedInfo[0].HasBefore || !res.ImprovedInfo[0].HasAfter {
		t.Fatalf("unexpected improved_info: %+v", res.ImprovedInfo)
	}
	if res.Summary.BeforeFail != 1 || res.Summary.AfterFail != 0 || res.Summary.AfterOK != 1 {
		t.Fatalf("unexpected summary: %+v", res.Summary)
	}
}

func TestComparePeerRelayToDirectMultiPeer(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 11, 0, 0, 0, time.UTC)
	t1 := t0.Add(5 * time.Minute)

	before := makeReport(t0, "darwin", "v0.2.0", engine.Section{
		CheckID: "ts",
		Title:   "组网连通性",
		Findings: []finding.Finding{
			finding.New("ts.peer_path", finding.Warn, "到 win 走 DERP 中继").
				WithEvidence("peer", "win").
				WithEvidence("rtt_ms", "85"),
			finding.New("ts.peer_path", finding.OK, "到 mac 已直连").
				WithEvidence("peer", "mac").
				WithEvidence("rtt_ms", "15"),
		},
	})
	after := makeReport(t1, "darwin", "v0.2.0", engine.Section{
		CheckID: "ts",
		Title:   "组网连通性",
		Findings: []finding.Finding{
			finding.New("ts.peer_path", finding.OK, "到 mac 已直连").
				WithEvidence("peer", "mac").
				WithEvidence("rtt_ms", "15"),
			finding.New("ts.peer_path", finding.OK, "到 win 已直连").
				WithEvidence("peer", "win").
				WithEvidence("rtt_ms", "12").
				WithEvidence("direct_addr", "203.0.113.10:41641"),
		},
	})

	res := Compare(before, after)
	if res.Verdict != VerdictImproved {
		t.Fatalf("verdict = %q, want %q", res.Verdict, VerdictImproved)
	}
	if len(res.Resolved) != 1 {
		t.Fatalf("resolved len = %d, want 1", len(res.Resolved))
	}
	r := res.Resolved[0]
	if r.Discriminator != "peer=win" || r.BeforeSeverity != finding.Warn || r.AfterSeverity != finding.OK {
		t.Fatalf("unexpected entry: %+v", r)
	}
	if len(r.Metrics) != 2 {
		t.Fatalf("metrics = %+v, want rtt_ms and direct_addr", r.Metrics)
	}
	if r.Metrics[0] != (MetricDelta{Key: "rtt_ms", Before: "85", After: "12"}) {
		t.Errorf("metrics[0] = %+v", r.Metrics[0])
	}
	if r.Metrics[1] != (MetricDelta{Key: "direct_addr", Before: "", After: "203.0.113.10:41641"}) {
		t.Errorf("metrics[1] = %+v", r.Metrics[1])
	}
	if res.Summary.Unchanged != 1 {
		t.Errorf("unchanged = %d, want 1 (peer=mac)", res.Summary.Unchanged)
	}
}

func TestCompareDuplicateCollisionSuffix(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	before := makeReport(t0, "linux", "v0.2.0", engine.Section{
		CheckID: "ts",
		Title:   "组网连通性",
		Findings: []finding.Finding{
			finding.New("ts.dup", finding.OK, "第一条").WithEvidence("peer", "mac"),
			finding.New("ts.dup", finding.OK, "第二条").WithEvidence("peer", "mac"),
			finding.New("ts.dup", finding.Warn, "第三条").WithEvidence("peer", "mac"),
		},
	})
	after := makeReport(t0.Add(time.Minute), "linux", "v0.2.0", engine.Section{
		CheckID: "ts",
		Title:   "组网连通性",
		Findings: []finding.Finding{
			finding.New("ts.dup", finding.OK, "第一条").WithEvidence("peer", "mac"),
			finding.New("ts.dup", finding.Fail, "第二条恶化").WithEvidence("peer", "mac"),
			finding.New("ts.dup", finding.OK, "第三条修复").WithEvidence("peer", "mac"),
		},
	})

	res := Compare(before, after)
	if res.Verdict != VerdictMixed {
		t.Fatalf("verdict = %q, want %q", res.Verdict, VerdictMixed)
	}
	if len(res.Regressed) != 1 || res.Regressed[0].Discriminator != "peer=mac#2" {
		t.Fatalf("regressed = %+v", res.Regressed)
	}
	if len(res.Resolved) != 1 || res.Resolved[0].Discriminator != "peer=mac#3" {
		t.Fatalf("resolved = %+v", res.Resolved)
	}
	if res.Summary.Unchanged != 1 {
		t.Fatalf("unchanged = %d, want 1", res.Summary.Unchanged)
	}
}

func TestCompareRegression(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 13, 0, 0, 0, time.UTC)
	before := makeReport(t0, "windows", "v0.2.0", engine.Section{
		CheckID: "stream",
		Title:   "串流检测",
		Findings: []finding.Finding{
			finding.New("stream.sunshine", finding.OK, "Sunshine 端口正常").WithEvidence("port", "47989"),
			finding.New("stream.hint", finding.Info, "防火墙提示"),
			finding.New("stream.old_warn", finding.Warn, "带宽偏低"),
		},
	})
	after := makeReport(t0.Add(time.Minute), "windows", "v0.2.0", engine.Section{
		CheckID: "stream",
		Title:   "串流检测",
		Findings: []finding.Finding{
			finding.New("stream.sunshine", finding.Fail, "Sunshine 端口不可达").WithEvidence("port", "47989"),
			finding.New("stream.hint", finding.Warn, "防火墙阻断风险"),
			finding.New("stream.old_warn", finding.Fail, "带宽严重不足"),
			finding.New("stream.new_warn", finding.Warn, "新增丢包告警").WithEvidence("mesh", "tailscale"),
		},
	})

	res := Compare(before, after)
	if res.Verdict != VerdictRegressed {
		t.Fatalf("verdict = %q, want %q", res.Verdict, VerdictRegressed)
	}
	if len(res.Regressed) != 4 {
		t.Fatalf("regressed len = %d, want 4: %+v", len(res.Regressed), res.Regressed)
	}
	if res.Regressed[0].FindingID != "stream.hint" || res.Regressed[1].FindingID != "stream.new_warn" ||
		res.Regressed[2].FindingID != "stream.old_warn" || res.Regressed[3].FindingID != "stream.sunshine" {
		t.Fatalf("regressed not sorted deterministically: %+v", res.Regressed)
	}
	if res.Regressed[1].HasBefore || !res.Regressed[1].HasAfter || res.Regressed[1].Discriminator != "mesh=tailscale" {
		t.Fatalf("unexpected new_warn: %+v", res.Regressed[1])
	}
}

func TestCompareMetricChanged(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 14, 0, 0, 0, time.UTC)
	before := makeReport(t0, "darwin", "v0.2.0", engine.Section{
		CheckID: "path",
		Title:   "链路质量",
		Findings: []finding.Finding{
			finding.New("path.quality", finding.OK, "链路质量正常").
				WithEvidence("subnet", "100.64.0.0/10").
				WithEvidence("rtt_ms", "20").
				WithEvidence("path_mtu", "1280").
				WithEvidence("loss_pct", "0.0").
				WithEvidence("jitter_ms", "2").
				WithEvidence("recommended_mbps", "40").
				WithEvidence("sunshine_packet_size", "1024").
				WithEvidence("note", "old-ignored-note"),
			finding.New("path.other", finding.OK, "无关字段变化").
				WithEvidence("mesh_iface", "utun4").
				WithEvidence("note", "before"),
		},
	})
	after := makeReport(t0.Add(time.Minute), "darwin", "v0.2.0", engine.Section{
		CheckID: "path",
		Title:   "链路质量",
		Findings: []finding.Finding{
			finding.New("path.quality", finding.OK, "链路质量正常").
				WithEvidence("subnet", "100.64.0.0/10").
				WithEvidence("rtt_ms", "45").
				WithEvidence("path_mtu", "1420").
				WithEvidence("loss_pct", "1.5").
				WithEvidence("jitter_ms", "2").
				WithEvidence("recommended_mbps", "40").
				WithEvidence("sunshine_packet_size", "1024").
				WithEvidence("note", "new-ignored-note"),
			finding.New("path.other", finding.OK, "无关字段变化").
				WithEvidence("mesh_iface", "utun4").
				WithEvidence("note", "after"),
		},
	})

	res := Compare(before, after)
	if res.Verdict != VerdictUnchanged {
		t.Fatalf("verdict = %q, want %q", res.Verdict, VerdictUnchanged)
	}
	if len(res.MetricChanged) != 1 {
		t.Fatalf("metric_changed len = %d, want 1: %+v", len(res.MetricChanged), res.MetricChanged)
	}
	mc := res.MetricChanged[0]
	if mc.Discriminator != "subnet=100.64.0.0/10" {
		t.Fatalf("discriminator = %q, want subnet=100.64.0.0/10", mc.Discriminator)
	}
	want := []MetricDelta{
		{Key: "rtt_ms", Before: "20", After: "45"},
		{Key: "path_mtu", Before: "1280", After: "1420"},
		{Key: "loss_pct", Before: "0.0", After: "1.5"},
	}
	if len(mc.Metrics) != len(want) {
		t.Fatalf("metrics = %+v, want %+v", mc.Metrics, want)
	}
	for i := range want {
		if mc.Metrics[i] != want[i] {
			t.Errorf("metrics[%d] = %+v, want %+v", i, mc.Metrics[i], want[i])
		}
	}
	if res.Summary.Unchanged != 1 {
		t.Fatalf("unchanged = %d, want 1", res.Summary.Unchanged)
	}
}

func TestCompareEdgeClassifications(t *testing.T) {
	t0 := time.Date(2026, 12, 20, 15, 0, 0, 0, time.UTC)
	before := makeReport(t0, "darwin", "v0.2.0", engine.Section{
		CheckID: "misc",
		Title:   "其他",
		Findings: []finding.Finding{
			finding.New("misc.fail_to_warn", finding.Fail, "严重"),
			finding.New("misc.info_to_ok", finding.Info, "提示"),
			finding.New("misc.skip_to_ok", finding.Skip, "跳过"),
			finding.New("misc.fail_to_skip", finding.Fail, "未完成"),
			finding.New("misc.gone_ok", finding.OK, "正常项消失"),
		},
	})
	after := makeReport(t0.Add(time.Minute), "darwin", "v0.2.0", engine.Section{
		CheckID: "misc",
		Title:   "其他",
		Findings: []finding.Finding{
			finding.New("misc.fail_to_warn", finding.Warn, "变轻"),
			finding.New("misc.info_to_ok", finding.OK, "已正常"),
			finding.New("misc.skip_to_ok", finding.OK, "已正常"),
			finding.New("misc.fail_to_skip", finding.Skip, "跳过"),
			finding.New("misc.new_info", finding.Info, "新提示"),
		},
	})

	res := Compare(before, after)
	if res.Verdict != VerdictImproved {
		t.Fatalf("verdict = %q, want %q", res.Verdict, VerdictImproved)
	}
	if len(res.Resolved) != 1 || res.Resolved[0].FindingID != "misc.fail_to_warn" {
		t.Fatalf("resolved = %+v", res.Resolved)
	}
	if len(res.ImprovedInfo) != 2 || res.ImprovedInfo[0].FindingID != "misc.info_to_ok" || res.ImprovedInfo[1].FindingID != "misc.skip_to_ok" {
		t.Fatalf("improved_info = %+v", res.ImprovedInfo)
	}
	if res.Summary.Unchanged != 3 {
		t.Fatalf("unchanged = %d, want 3 (fail_to_skip, gone_ok, new_info)", res.Summary.Unchanged)
	}
}

func sampleDiffResult() Result {
	t0 := time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(15 * time.Minute)
	before := makeReport(t0, "darwin", "v0.2.0", engine.Section{
		CheckID: "proxy",
		Title:   "代理冲突|检测",
		Findings: []finding.Finding{
			finding.New("proxy.tun_hijack", finding.Fail, "发现 A|B\n第二行"),
			finding.New("ts.peer_path", finding.Warn, "走中继").
				WithEvidence("peer", "win").
				WithEvidence("rtt_ms", "80"),
			finding.New("path.quality", finding.OK, "质量").
				WithEvidence("rtt_ms", "12").
				WithEvidence("path_mtu", "1280"),
		},
	})
	after := makeReport(t1, "darwin", "v0.2.1", engine.Section{
		CheckID: "proxy",
		Title:   "代理冲突|检测",
		Findings: []finding.Finding{
			finding.New("ts.peer_path", finding.OK, "直连 <udp>").
				WithEvidence("peer", "win").
				WithEvidence("rtt_ms", "14"),
			finding.New("proxy.new_warn", finding.Warn, "新增告警 | 换行\n详情"),
			finding.New("proxy.new_ok", finding.OK, "新增通路 & 正常"),
			finding.New("path.quality", finding.OK, "质量").
				WithEvidence("rtt_ms", "25").
				WithEvidence("path_mtu", "1420"),
		},
	})
	return Compare(before, after)
}

func TestWriteTextEmojiAndASCII(t *testing.T) {
	res := sampleDiffResult()

	var emojiBuf bytes.Buffer
	if err := WriteText(&emojiBuf, res, false); err != nil {
		t.Fatal(err)
	}
	emojiOut := emojiBuf.String()
	for _, want := range []string{"改前 → 改后", "✅ 已修复", "⚠️ 新增或恶化", "📈 新增通路", "📊 关键指标变化", "rtt_ms 80 → 14", "path_mtu 1280 → 1420"} {
		if !strings.Contains(emojiOut, want) {
			t.Errorf("emoji output missing %q:\n%s", want, emojiOut)
		}
	}

	var asciiBuf bytes.Buffer
	if err := WriteText(&asciiBuf, res, true); err != nil {
		t.Fatal(err)
	}
	asciiOut := asciiBuf.String()
	for _, want := range []string{"改前 -> 改后", "[OK] 已修复", "[!] 新增或恶化", "[+] 新增通路", "[~] 关键指标变化", "rtt_ms 80 -> 14"} {
		if !strings.Contains(asciiOut, want) {
			t.Errorf("ascii output missing %q:\n%s", want, asciiOut)
		}
	}
	for _, forbidden := range []string{"✅", "⚠️", "📈", "📊", "❌", "→"} {
		if strings.Contains(asciiOut, forbidden) {
			t.Errorf("ascii output should not contain %q:\n%s", forbidden, asciiOut)
		}
	}
}

func TestWriteMarkdownEscaping(t *testing.T) {
	res := sampleDiffResult()
	var buf bytes.Buffer
	if err := WriteMarkdown(&buf, res); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"## 通了 tongle 对比报告（改前 → 改后）",
		"### ✅ 已修复",
		"### ⚠️ 新增或恶化",
		"### 📈 新增通路",
		"### 📊 关键指标变化",
		`代理冲突\|检测`,
		`发现 A\|B<br>第二行`,
		`新增告警 \| 换行<br>详情`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("markdown output missing %q:\n%s", want, out)
		}
	}
}

func TestWriteJSONRoundtrip(t *testing.T) {
	res := sampleDiffResult()
	var buf bytes.Buffer
	if err := WriteJSON(&buf, res); err != nil {
		t.Fatal(err)
	}
	raw := buf.String()
	if !strings.Contains(raw, `"verdict": "mixed"`) {
		t.Errorf("expected snake_case verdict field in JSON:\n%s", raw)
	}
	if !strings.Contains(raw, `<udp>`) || !strings.Contains(raw, `&`) {
		t.Errorf("expected SetEscapeHTML(false) in JSON:\n%s", raw)
	}
	if strings.Contains(raw, `\u003c`) || strings.Contains(raw, `\u0026`) {
		t.Errorf("JSON unexpectedly escaped HTML chars:\n%s", raw)
	}

	var decoded Result
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal failed: %v\n%s", err, raw)
	}
	if decoded.Verdict != res.Verdict || decoded.Summary != res.Summary {
		t.Fatalf("roundtrip mismatch: got %+v, want %+v", decoded, res)
	}
	if len(decoded.Resolved) != len(res.Resolved) || len(decoded.Regressed) != len(res.Regressed) ||
		len(decoded.ImprovedInfo) != len(res.ImprovedInfo) || len(decoded.MetricChanged) != len(res.MetricChanged) {
		t.Fatalf("roundtrip slice length mismatch: got %+v", decoded)
	}

	empty := Compare(engine.Report{}, engine.Report{})
	var emptyBuf bytes.Buffer
	if err := WriteJSON(&emptyBuf, empty); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"resolved": []`, `"regressed": []`, `"improved_info": []`, `"metric_changed": []`} {
		if !strings.Contains(emptyBuf.String(), want) {
			t.Errorf("empty JSON should serialize %s, got:\n%s", want, emptyBuf.String())
		}
	}
}
