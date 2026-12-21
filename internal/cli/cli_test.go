package cli

import (
	"bytes"
	"context"
	"encoding/json"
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
