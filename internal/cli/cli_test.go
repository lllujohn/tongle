package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lllujohn/tongle/internal/checks/peer"
	"github.com/lllujohn/tongle/internal/checks/proxy"
	"github.com/lllujohn/tongle/internal/checks/tailscale"
	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/finding"
	"github.com/lllujohn/tongle/internal/platform"
	"github.com/lllujohn/tongle/internal/probe"
	"github.com/lllujohn/tongle/internal/redact"
	"github.com/lllujohn/tongle/internal/sysexec"
)

type fakeCheck struct {
	id       string
	title    string
	findings []finding.Finding
}

func (f fakeCheck) ID() string    { return f.id }
func (f fakeCheck) Title() string { return f.title }
func (f fakeCheck) Run(context.Context, *engine.Env) []finding.Finding {
	return f.findings
}

func testDeps(stdout, stderr *bytes.Buffer, diagFindings, peerFindings []finding.Finding) runtimeDeps {
	return runtimeDeps{
		stdout: stdout,
		stderr: stderr,
		newEnv: func(timeout time.Duration) *engine.Env {
			return &engine.Env{
				Platform:     &platform.Fake{},
				Exec:         sysexec.NewFake(),
				CheckTimeout: timeout,
			}
		},
		diagnoseChecks: func([]string) []engine.Check {
			return []engine.Check{
				fakeCheck{id: "netinfo", title: "网络基础", findings: diagFindings},
			}
		},
		peerCheck: func(peer.Config) engine.Check {
			return fakeCheck{id: "peer", title: "设备隔离检测", findings: peerFindings}
		},
		proxyCheck: func(proxy.Config) engine.Check {
			return fakeCheck{id: "proxy", title: "代理冲突", findings: []finding.Finding{finding.New("proxy.no_tun", finding.OK, "正常")}}
		},
		tsCheck: func(tailscale.Config) engine.Check {
			return fakeCheck{id: "tailscale", title: "Tailscale 连接", findings: []finding.Finding{finding.New("tailscale.not_installed", finding.Skip, "未安装")}}
		},
		firewallCheck: func() engine.Check {
			return fakeCheck{id: "firewall", title: "本机防火墙与入站策略", findings: []finding.Finding{finding.New("firewall.inbound_ok", finding.OK, "策略正常")}}
		},
		meshCheck: func() engine.Check {
			return fakeCheck{id: "mesh", title: "异地组网 (EasyTier / ZeroTier)", findings: []finding.Finding{finding.New("mesh.not_detected", finding.Skip, "未检测到")}}
		},
		streamCheck: func() engine.Check {
			return fakeCheck{id: "stream", title: "远控与串流宿主", findings: []finding.Finding{finding.New("stream.client_mode", finding.Info, "本机当前未开启远控宿主服务")}}
		},
		redactBytes: func(b []byte, extraHosts []string) []byte {
			return redact.New().WithTrustedHostnames(extraHosts...).Bytes(b)
		},
	}
}

func TestVersionAndExitCodes(t *testing.T) {
	var out, errBuf bytes.Buffer
	code := execute([]string{"version"}, testDeps(&out, &errBuf, nil, nil))
	if code != ExitOK || !strings.Contains(out.String(), "tongle ") {
		t.Fatalf("version 输出异常：code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// Warn 不算 Fail，退出码应为 ExitOK (0)
	out.Reset()
	errBuf.Reset()
	warnOnly := []finding.Finding{finding.New("netinfo.warn", finding.Warn, "仅提醒").WithFix("建议")}
	code = execute([]string{"diagnose"}, testDeps(&out, &errBuf, warnOnly, nil))
	if code != ExitOK {
		t.Fatalf("仅 Warn 时退出码应为 %d，得到 %d", ExitOK, code)
	}

	// 含 Fail 时退出码为 ExitProblem (1)
	out.Reset()
	errBuf.Reset()
	withFail := []finding.Finding{finding.New("peer.proxy_arp", finding.Fail, "被网关拦截").WithEvidence("mac", "40:73:4d:1b:00:02")}
	code = execute([]string{"peer", "10.20.3.88"}, testDeps(&out, &errBuf, nil, withFail))
	if code != ExitProblem {
		t.Fatalf("含 Fail 时退出码应为 %d，得到 %d", ExitProblem, code)
	}

	// 未知子命令返回 ExitError (2)
	out.Reset()
	errBuf.Reset()
	code = execute([]string{"unknown-cmd"}, testDeps(&out, &errBuf, nil, nil))
	if code != ExitError {
		t.Fatalf("未知命令退出码应为 %d，得到 %d", ExitError, code)
	}
}

func TestJSONRedactAndOutputFile(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "report.json")
	var out, errBuf bytes.Buffer

	findings := []finding.Finding{
		finding.New("netinfo.online", finding.OK, "已联网：网关 10.20.0.1").
			WithEvidence("mac", "40:73:4d:1b:00:02"),
	}
	code := execute([]string{"diagnose", "--json", "--redact", "-o", outPath}, testDeps(&out, &errBuf, findings, nil))
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s", code, errBuf.String())
	}

	// stdout 必须是纯 JSON（保存提示不能打到 stdout）
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("stdout 不是合法 JSON：%v\n%s", err, out.String())
	}
	if strings.Contains(out.String(), "10.20.0.1") || strings.Contains(out.String(), "40:73:4d:1b:00:02") {
		t.Fatalf("--redact 未生效：%s", out.String())
	}
	if !strings.Contains(errBuf.String(), "已保存报告到："+outPath) {
		t.Fatalf("stderr 应提示保存路径：%q", errBuf.String())
	}

	fileBytes, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fileBytes, out.Bytes()) {
		t.Fatal("写入文件的内容与 stdout 不一致")
	}
}

func TestPeerFriendlyErrors(t *testing.T) {
	cases := []struct {
		arg  string
		want string
	}{
		{"10.20.3.88:3389", "--ports 3389"},
		{"http://10.20.3.88:3389", "--ports"},
		{"my-pc", "局域网 IP 地址"},
	}
	for _, tc := range cases {
		var out, errBuf bytes.Buffer
		code := execute([]string{"peer", tc.arg}, testDeps(&out, &errBuf, nil, nil))
		if code != ExitError {
			t.Errorf("peer %q 退出码应为 ExitError(2)，得到 %d", tc.arg, code)
		}
		if !strings.Contains(errBuf.String(), tc.want) {
			t.Errorf("peer %q 错误提示应包含 %q，实际：%q", tc.arg, tc.want, errBuf.String())
		}
	}
}

func TestPeerProfilePassthroughAndValidation(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	var got peer.Config
	deps.peerCheck = func(cfg peer.Config) engine.Check {
		got = cfg
		return fakeCheck{id: "peer", title: "设备隔离检测"}
	}

	code := execute([]string{"peer", "10.20.3.88", "--profile", "moonlight"}, deps)
	if code != ExitOK {
		t.Fatalf("合法 --profile 退出码应为 %d，得到 %d（stderr=%s）", ExitOK, code, errBuf.String())
	}
	if got.Profile != "moonlight" {
		t.Errorf("peer.Config.Profile 应透传 %q，实际 %q", "moonlight", got.Profile)
	}
	if got.Target.String() != "10.20.3.88" {
		t.Errorf("peer.Config.Target 应为 10.20.3.88，实际 %s", got.Target)
	}

	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	code = execute([]string{"peer", "10.20.3.88", "--profile", "invalid"}, deps)
	if code != ExitError {
		t.Fatalf("非法 --profile 退出码应为 ExitError(%d)，得到 %d", ExitError, code)
	}
	if !strings.Contains(errBuf.String(), "未知的预设") {
		t.Errorf("非法 --profile 应提示可选预设，实际 stderr：%q", errBuf.String())
	}
}

func TestStreamCommand(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	code := execute([]string{"stream"}, deps)
	if code != ExitOK {
		t.Fatalf("stream 退出码应为 %d，得到 %d（stderr=%s）", ExitOK, code, errBuf.String())
	}
	if !strings.Contains(out.String(), "远控与串流宿主") {
		t.Errorf("stream 报告应包含检查项标题，实际输出：%q", out.String())
	}

	// 测试构造的 runtimeDeps 未注入 streamCheck 时必须安全回退到 stream.New()，不能 panic。
	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	deps.streamCheck = nil
	code = execute([]string{"stream"}, deps)
	if code != ExitOK {
		t.Fatalf("streamCheck 为 nil 时回退执行失败：code=%d stderr=%s", code, errBuf.String())
	}
}

func TestRedactTailscaleDeviceNames(t *testing.T) {
	findings := []finding.Finding{
		finding.New("tailscale.self", finding.Info, "本机 johns-macbook-pro（100.101.1.2）").
			WithEvidence("self_name", "johns-macbook-pro"),
		finding.New("tailscale.peer_direct", finding.OK, "desktop-463i93p (windows)：IPv6 直连").
			WithEvidence("peer", "desktop-463i93p"),
		finding.New("tailscale.peer_idle", finding.Info, "1 台在线设备暂无流量").
			WithDetail("空闲设备：johns-ipad (iOS)、bob (macOS)").
			WithEvidence("idle_peer", "johns-ipad").
			WithEvidence("idle_peer", "bob"),
		finding.New("tailscale.peer_offline", finding.Info, "离线设备 1 台：iphone-15-pro-max (iOS)").
			WithEvidence("offline_peer", "iphone-15-pro-max"),
	}

	for _, jsonFlag := range []bool{false, true} {
		var out, errBuf bytes.Buffer
		args := []string{"diagnose", "--redact", "-v"}
		if jsonFlag {
			args = append(args, "--json")
		}
		code := execute(args, testDeps(&out, &errBuf, findings, nil))
		if code != ExitOK {
			t.Fatalf("json=%v code=%d stderr=%s", jsonFlag, code, errBuf.String())
		}
		text := out.String()
		for _, leaked := range []string{"johns-macbook-pro", "desktop-463i93p", "johns-ipad", "iphone-15-pro-max", "bob"} {
			if strings.Contains(text, leaked) {
				t.Errorf("json=%v --redact 泄露了设备名 %q：\n%s", jsonFlag, leaked, text)
			}
		}
		if jsonFlag {
			var rep engine.Report
			if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
				t.Fatalf("脱敏后 JSON 非法：%v\n%s", err, text)
			}
		}
	}
}

func TestHTMLReportExportAndRedaction(t *testing.T) {
	findings := []finding.Finding{
		finding.New("tailscale.self", finding.Info, "本机 johns-macbook-pro（100.101.1.2）").
			WithEvidence("self_name", "johns-macbook-pro"),
		finding.New("tailscale.peer_idle", finding.Info, "1 台在线设备暂无流量").
			WithDetail("空闲设备：bob (macOS)").
			WithEvidence("idle_peer", "bob"),
	}
	htmlPath := filepath.Join(t.TempDir(), "tongle-report.html")
	var out, errBuf bytes.Buffer
	code := execute([]string{"diagnose", "--json", "--redact", "--html", htmlPath}, testDeps(&out, &errBuf, findings, nil))
	if code != ExitOK {
		t.Fatalf("退出码 = %d，stderr = %s", code, errBuf.String())
	}
	// stdout 必须是纯净合法 JSON，不被 stderr 提示污染
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("stdout JSON 非法：%v\n%s", err, out.String())
	}
	if !strings.Contains(errBuf.String(), "已生成可视化报告：") {
		t.Errorf("stderr 应提示已生成可视化报告，实际：%q", errBuf.String())
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatalf("读取生成的 HTML 失败：%v", err)
	}
	htmlStr := string(rawHTML)
	if !strings.HasPrefix(htmlStr, "<!DOCTYPE html>") || !strings.Contains(htmlStr, `"mode":"static"`) || !strings.Contains(htmlStr, `"redacted":true`) {
		t.Error("生成的 HTML 报告格式异常")
	}
	for _, leaked := range []string{"johns-macbook-pro", "100.101.1.2", `"bob"`} {
		if strings.Contains(htmlStr, leaked) {
			t.Errorf("HTML 脱敏报告泄露了敏感内容 %q", leaked)
		}
	}
}

func TestResolveLaunchArgs(t *testing.T) {
	// Windows 资源管理器双击无参启动 -> 自动打开一体化 Web UI
	got, autoUI := resolveLaunchArgs(nil, true)
	if !autoUI || len(got) != 1 || got[0] != "ui" {
		t.Fatalf("双击无参应自动进入 ui：got=%v autoUI=%v", got, autoUI)
	}

	// Windows 资源管理器带参启动 -> 尊重原参数
	got, autoUI = resolveLaunchArgs([]string{"version"}, true)
	if autoUI || len(got) != 1 || got[0] != "version" {
		t.Fatalf("双击带参应保留原参数：got=%v autoUI=%v", got, autoUI)
	}

	// 终端无参调用 -> 保持 CLI diagnose 默认行为
	got, autoUI = resolveLaunchArgs(nil, false)
	if autoUI || len(got) != 0 {
		t.Fatalf("终端无参不应自动进入 ui：got=%v autoUI=%v", got, autoUI)
	}
}

func TestFirewallAndMeshCommands(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	code := execute([]string{"firewall"}, deps)
	if code != ExitOK || !strings.Contains(out.String(), "本机防火墙与入站策略") {
		t.Fatalf("firewall 输出异常：code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	deps.firewallCheck = nil
	if code = execute([]string{"firewall"}, deps); code != ExitOK {
		t.Fatalf("firewallCheck 为 nil 时回退失败：code=%d err=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	code = execute([]string{"mesh"}, deps)
	if code != ExitOK || !strings.Contains(out.String(), "异地组网") {
		t.Fatalf("mesh 输出异常：code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	deps.meshCheck = nil
	if code = execute([]string{"mesh"}, deps); code != ExitOK {
		t.Fatalf("meshCheck 为 nil 时回退失败：code=%d err=%s", code, errBuf.String())
	}
}

func TestRedactMeshPeerAndNWID(t *testing.T) {
	findings := []finding.Finding{
		finding.New("mesh.easytier_direct", finding.OK, "EasyTier 节点 labbox：直连").
			WithEvidence("mesh_peer", "labbox"),
		finding.New("mesh.zerotier_network_unauth", finding.Warn, "ZeroTier 网络 nwid=8056c2e21c000001 未授权").
			WithEvidence("nwid", "8056c2e21c000001"),
	}
	var out, errBuf bytes.Buffer
	code := execute([]string{"diagnose", "--json", "--redact"}, testDeps(&out, &errBuf, findings, nil))
	if code != ExitOK {
		t.Fatalf("code=%d stderr=%s", code, errBuf.String())
	}
	text := out.String()
	if strings.Contains(text, "labbox") || strings.Contains(text, "8056c2e21c000001") {
		t.Fatalf("--redact 泄露了 mesh_peer 或 nwid：%s", text)
	}
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("脱敏后 JSON 非法：%v\n%s", err, text)
	}
	if got := rep.Sections[0].Findings[0].Evidence[0].Value; got != "<主机名>" {
		t.Fatalf("mesh_peer 应脱敏为 <主机名>，实际 %q", got)
	}
	if got := rep.Sections[0].Findings[1].Evidence[0].Value; got != "<网络ID>" {
		t.Fatalf("nwid 应脱敏为 <网络ID> 而非 <主机名>，实际 %q", got)
	}
}

func TestBenchValidationAndLoopbackE2E(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	if code := execute([]string{"bench", "not-a-valid-code"}, deps); code != ExitError {
		t.Fatalf("非法配对码退出码应为 %d，得到 %d（stderr=%s）", ExitError, code, errBuf.String())
	}

	ln, err := probe.Listen(context.Background(), probe.ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    10 * time.Second,
		Once:   true,
	})
	if err != nil {
		t.Fatalf("启动回环探针失败：%v", err)
	}
	defer func() { _ = ln.Close() }()

	codeStr := ln.PrimaryCode()
	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	code := execute([]string{"bench", codeStr, "--duration", "200ms", "--json"}, deps)
	if code != ExitOK {
		t.Fatalf("bench 回环实测失败：code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("bench 输出不是合法 JSON：%v\n%s", err, out.String())
	}
	if len(rep.Sections) != 1 || rep.Sections[0].CheckID != "probe" {
		t.Fatalf("bench 报告 section 异常：%+v", rep.Sections)
	}
	foundPresc := false
	for _, f := range rep.Sections[0].Findings {
		if f.ID == "probe.stream_prescription" {
			foundPresc = true
		}
	}
	if !foundPresc {
		t.Fatalf("bench 报告缺少 probe.stream_prescription：%+v", rep.Sections[0].Findings)
	}
}

func TestFixPreviewReadOnly(t *testing.T) {
	for _, args := range [][]string{{"fix", "preview", "--json"}, {"fix", "--json"}} {
		var out, errBuf bytes.Buffer
		deps := testDeps(&out, &errBuf, nil, nil)
		code := execute(args, deps)
		if code != ExitOK {
			t.Fatalf("%v 退出码应为 %d，得到 %d（stderr=%s）", args, ExitOK, code, errBuf.String())
		}
		var payload struct {
			OS       string `json:"os"`
			ReadOnly bool   `json:"read_only"`
			Plans    []any  `json:"plans"`
		}
		if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
			t.Fatalf("%v JSON 解析失败：%v\n%s", args, err, out.String())
		}
		if !payload.ReadOnly || payload.OS == "" || payload.Plans == nil {
			t.Fatalf("%v 预览响应字段异常：%+v", args, payload)
		}
	}

	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	if code := execute([]string{"fix", "apply", "nonexistent-action"}, deps); code != ExitError {
		t.Fatalf("不存在的 action-id 应返回 ExitError(%d)，得到 %d", ExitError, code)
	}
}

func TestDiffCommandFormats(t *testing.T) {
	dir := t.TempDir()
	before := engine.Report{
		SchemaVersion: engine.SchemaVersion,
		Tool:          "tongle",
		OS:            "darwin",
		Command:       "diagnose",
		Sections: []engine.Section{{
			CheckID: "proxy",
			Title:   "代理冲突",
			Findings: []finding.Finding{
				finding.New("proxy.ts_route_hijacked", finding.Fail, "100.101.2.3 被代理接管"),
			},
		}},
	}
	after := engine.Report{
		SchemaVersion: engine.SchemaVersion,
		Tool:          "tongle",
		OS:            "darwin",
		Command:       "diagnose",
		Sections: []engine.Section{{
			CheckID: "proxy",
			Title:   "代理冲突",
			Findings: []finding.Finding{
				finding.New("proxy.ts_route_ok", finding.OK, "Tailscale 流量正常"),
			},
		}},
	}
	beforePath := filepath.Join(dir, "before.json")
	afterPath := filepath.Join(dir, "after.json")
	bBytes, _ := json.Marshal(before)
	aBytes, _ := json.Marshal(after)
	if err := os.WriteFile(beforePath, bBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(afterPath, aBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	// text
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	if code := execute([]string{"diff", beforePath, afterPath}, deps); code != ExitOK || !strings.Contains(out.String(), "对比报告") {
		t.Fatalf("diff text 异常：code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// markdown
	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	if code := execute([]string{"diff", beforePath, afterPath, "--md"}, deps); code != ExitOK || !strings.Contains(out.String(), "## 通了 tongle 对比报告") {
		t.Fatalf("diff --md 异常：code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}

	// json + redact + -o
	outPath := filepath.Join(dir, "diff.json")
	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	if code := execute([]string{"diff", beforePath, afterPath, "--json", "--redact", "-o", outPath}, deps); code != ExitOK {
		t.Fatalf("diff --json 异常：code=%d err=%q", code, errBuf.String())
	}
	if strings.Contains(out.String(), "100.101.2.3") {
		t.Fatalf("diff --redact 未隐藏 IP：%s", out.String())
	}
	if !json.Valid(out.Bytes()) {
		t.Fatalf("diff --json 输出非法：%s", out.String())
	}
	saved, err := os.ReadFile(outPath)
	if err != nil || !bytes.Equal(saved, out.Bytes()) {
		t.Fatalf("diff -o 写入文件不一致：err=%v", err)
	}
}

func TestBenchDirectionValidationAndDownlink(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	if code := execute([]string{"bench", "127.0.0.1:48921#a1b2c3d4e5f6", "--direction", "bogus"}, deps); code != ExitError {
		t.Fatalf("非法 --direction 退出码应为 %d，得到 %d", ExitError, code)
	}
	if !strings.Contains(errBuf.String(), "downlink") || !strings.Contains(errBuf.String(), "uplink") {
		t.Fatalf("非法 --direction 错误提示应说明可选值，实际：%q", errBuf.String())
	}

	ln, err := probe.Listen(context.Background(), probe.ListenConfig{
		BindIP: "127.0.0.1",
		Port:   0,
		TTL:    10 * time.Second,
		Once:   true,
	})
	if err != nil {
		t.Fatalf("启动回环探针失败：%v", err)
	}
	defer func() { _ = ln.Close() }()

	out.Reset()
	errBuf.Reset()
	deps = testDeps(&out, &errBuf, nil, nil)
	code := execute([]string{"bench", ln.PrimaryCode(), "--duration", "200ms", "--json"}, deps)
	if code != ExitOK {
		t.Fatalf("bench 默认 downlink 回环实测失败：code=%d stderr=%s out=%s", code, errBuf.String(), out.String())
	}
	var rep engine.Report
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("bench 输出不是合法 JSON：%v\n%s", err, out.String())
	}
	gotDir := ""
	for _, f := range rep.Sections[0].Findings {
		if f.ID == "probe.stream_prescription" {
			for _, ev := range f.Evidence {
				if ev.Key == "direction" {
					gotDir = ev.Value
				}
			}
		}
	}
	if gotDir != "downlink" {
		t.Fatalf("bench 默认方向应为 downlink，实际 %q", gotDir)
	}
}

func TestTailscaleNetcheckPassthrough(t *testing.T) {
	var out, errBuf bytes.Buffer
	deps := testDeps(&out, &errBuf, nil, nil)
	var got tailscale.Config
	deps.tsCheck = func(cfg tailscale.Config) engine.Check {
		got = cfg
		return fakeCheck{id: "tailscale", title: "Tailscale 连接", findings: []finding.Finding{finding.New("tailscale.derp_radar", finding.OK, "雷达正常")}}
	}
	if code := execute([]string{"tailscale", "--netcheck"}, deps); code != ExitOK {
		t.Fatalf("tailscale --netcheck 退出码应为 %d，得到 %d（stderr=%s）", ExitOK, code, errBuf.String())
	}
	if !got.Netcheck {
		t.Fatalf("tailscale --netcheck 未透传 Netcheck=true：%+v", got)
	}
}

func TestProxyCheckPrintOverride(t *testing.T) {
	makeDeps := func(stdout, stderr *bytes.Buffer) runtimeDeps {
		deps := testDeps(stdout, stderr, nil, nil)
		deps.newEnv = func(timeout time.Duration) *engine.Env {
			return &engine.Env{
				Platform: &platform.Fake{
					Ifaces: []platform.Interface{
						{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.101.2.3/32"), netip.MustParsePrefix("fd7a:115c:a1e0::2/128")}},
						{Name: "easytier0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.144.144.2/24"), netip.MustParsePrefix("fe80::1/64")}},
					},
				},
				Exec:         sysexec.NewFake(),
				CheckTimeout: timeout,
			}
		}
		return deps
	}

	// clash-verge YAML (default), verify --redact does not corrupt CIDRs and -o saves output.
	dir := t.TempDir()
	outPath := filepath.Join(dir, "tongle-clash-override.yaml")
	var out, errBuf bytes.Buffer
	code := execute([]string{"proxy-check", "--print-override", "--redact", "-o", outPath}, makeDeps(&out, &errBuf))
	if code != ExitOK {
		t.Fatalf("proxy-check --print-override 失败：code=%d stderr=%s", code, errBuf.String())
	}
	yamlText := out.String()
	for _, want := range []string{"route-exclude-address:", "100.64.0.0/10", "fd7a:115c:a1e0::/48", "10.144.144.0/24", "fake-ip-filter:", "PROCESS-NAME,"} {
		if !strings.Contains(yamlText, want) {
			t.Errorf("Clash Verge YAML 缺少 %q：\n%s", want, yamlText)
		}
	}
	if strings.Contains(yamlText, "fe80::") {
		t.Errorf("不应包含链路本地前缀 fe80::：\n%s", yamlText)
	}
	saved, err := os.ReadFile(outPath)
	if err != nil || !bytes.Equal(saved, out.Bytes()) {
		t.Fatalf("-o 输出文件与 stdout 不一致：err=%v", err)
	}

	// clash-script JS
	out.Reset()
	errBuf.Reset()
	if code := execute([]string{"proxy-check", "--print-override", "--override-format", "clash-script"}, makeDeps(&out, &errBuf)); code != ExitOK {
		t.Fatalf("proxy-check --print-override --override-format clash-script 失败：code=%d stderr=%s", code, errBuf.String())
	}
	scriptText := out.String()
	for _, want := range []string{"function main(config, profileName)", "10.144.144.0/24", "new Set("} {
		if !strings.Contains(scriptText, want) {
			t.Errorf("Clash Script.js 缺少 %q：\n%s", want, scriptText)
		}
	}

	// sing-box JSON
	out.Reset()
	errBuf.Reset()
	code = execute([]string{"proxy-check", "--print-override", "--override-format", "sing-box"}, makeDeps(&out, &errBuf))
	if code != ExitOK {
		t.Fatalf("proxy-check sing-box 失败：code=%d stderr=%s", code, errBuf.String())
	}
	var doc struct {
		Inbounds []struct {
			Type                string   `json:"type"`
			RouteExcludeAddress []string `json:"route_exclude_address"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatalf("sing-box 覆写输出不是合法 JSON：%v\n%s", err, out.String())
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0].Type != "tun" {
		t.Fatalf("sing-box inbounds 异常：%+v", doc.Inbounds)
	}
	foundMesh := false
	for _, p := range doc.Inbounds[0].RouteExcludeAddress {
		if p == "10.144.144.0/24" {
			foundMesh = true
		}
	}
	if !foundMesh {
		t.Fatalf("sing-box route_exclude_address 缺少 10.144.144.0/24：%v", doc.Inbounds[0].RouteExcludeAddress)
	}

	// invalid format
	out.Reset()
	errBuf.Reset()
	if code = execute([]string{"proxy-check", "--print-override", "--override-format", "invalid"}, makeDeps(&out, &errBuf)); code != ExitError {
		t.Fatalf("非法 --override-format 退出码应为 %d，得到 %d", ExitError, code)
	}
}
