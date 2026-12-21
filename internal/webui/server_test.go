package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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

type stubCheck struct {
	id       string
	title    string
	findings []finding.Finding
}

func (s stubCheck) ID() string    { return s.id }
func (s stubCheck) Title() string { return s.title }
func (s stubCheck) Run(context.Context, *engine.Env) []finding.Finding {
	return s.findings
}

func newTestServer(t *testing.T) *Server {
	t.Helper()
	deps := Deps{
		NewEnv: func(timeout time.Duration) *engine.Env {
			return &engine.Env{
				Platform:     &platform.Fake{},
				Exec:         sysexec.NewFake(),
				CheckTimeout: timeout,
			}
		},
		DiagnoseChecks: func([]string) []engine.Check {
			return []engine.Check{
				stubCheck{
					id:    "tailscale",
					title: "Tailscale 连接",
					findings: []finding.Finding{
						finding.New("tailscale.self", finding.Info, "本机 johns-mbp（100.101.1.2）").
							WithEvidence("self_name", "johns-mbp"),
					},
				},
			}
		},
		PeerCheck: func(cfg peer.Config) engine.Check {
			return stubCheck{
				id:    "peer",
				title: "设备隔离检测",
				findings: []finding.Finding{
					finding.New("peer.proxy_arp", finding.Fail, "这个网络由网关代答 ARP（设备隔离），局域网没法直连").
						WithEvidence("target_ip", cfg.Target.String()),
				},
			}
		},
		ProxyCheck: func(proxy.Config) engine.Check {
			return stubCheck{id: "proxy", title: "代理冲突"}
		},
		TSCheck: func(cfg tailscale.Config) engine.Check {
			title := "Tailscale 静态检测"
			if cfg.Ping {
				title = "Tailscale Ping 实测"
			}
			return stubCheck{
				id:       "tailscale",
				title:    "Tailscale 连接",
				findings: []finding.Finding{finding.New("tailscale.peer_direct", finding.OK, title)},
			}
		},
		RedactBytes: func(b []byte, extra []string) []byte {
			return redact.New().WithTrustedHostnames(extra...).Bytes(b)
		},
		CollectHostnames: func(rep engine.Report) []string {
			var hosts []string
			for _, sec := range rep.Sections {
				for _, f := range sec.Findings {
					for _, ev := range f.Evidence {
						if ev.Key == "self_name" || ev.Key == "peer" {
							hosts = append(hosts, ev.Value)
						}
					}
				}
			}
			return hosts
		},
		Timeout: 5 * time.Second,
	}
	srv, err := NewServer(deps)
	if err != nil {
		t.Fatalf("NewServer 失败：%v", err)
	}
	return srv
}

func TestWebUISecurityGuards(t *testing.T) {
	srv := newTestServer(t)
	h := srv.Handler()

	// 1. 拒绝非回环 Host（防 DNS Rebinding）
	req := httptest.NewRequest(http.MethodGet, "http://evil.example.com/", nil)
	req.Host = "evil.example.com"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非回环 Host 应返回 403，实际 %d", rec.Code)
	}

	// 2. GET /api/diagnose 必须返回 405
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/diagnose", nil)
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/diagnose 应返回 405，实际 %d", rec.Code)
	}

	// 3. 缺少或错误 Token 必须返回 403
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/diagnose", bytes.NewBufferString(`{}`))
	req.Header.Set("X-Tongle-Token", "wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("错误 Token 应返回 403，实际 %d", rec.Code)
	}

	// 4. 跨站 Origin 必须返回 403
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/diagnose", bytes.NewBufferString(`{}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	req.Header.Set("Origin", "https://attacker.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("跨站 Origin 应返回 403，实际 %d", rec.Code)
	}
}

func TestWebUIIndexAndAPIs(t *testing.T) {
	srv := newTestServer(t)
	h := srv.Handler()

	// GET /
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / 状态码 = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), srv.Token()) || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("首页缺少安全头或会话令牌")
	}

	// POST /api/diagnose（默认脱敏）
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/diagnose", bytes.NewBufferString(`{"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/diagnose 状态码 = %d，响应：%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "johns-mbp") || strings.Contains(body, "100.101.1.2") {
		t.Fatalf("脱敏模式下泄露了设备名或 IP：%s", body)
	}
	var rep engine.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("返回的 Report JSON 非法：%v", err)
	}

	// POST /api/peer 非法参数拦截
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/peer", bytes.NewBufferString(`{"target":"10.0.0.1:3389"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("带端口的 target 应返回 400，实际 %d", rec.Code)
	}

	// POST /api/peer 正常调用
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/peer", bytes.NewBufferString(`{"target":"10.20.1.88","ports":[3389],"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "10.20.1.88") {
		t.Fatalf("/api/peer 响应异常（code=%d）：%s", rec.Code, rec.Body.String())
	}

	// POST /api/peer 串流协议预设（合法）
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/peer", bytes.NewBufferString(`{"target":"10.20.1.88","profile":"moonlight","redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("合法 profile 应返回 200，实际 %d：%s", rec.Code, rec.Body.String())
	}

	// POST /api/peer 非法串流协议预设
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/peer", bytes.NewBufferString(`{"target":"10.20.1.88","profile":"bad_profile","redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "未知的预设") {
		t.Fatalf("非法 profile 应返回 400 并提示可选预设，实际 %d：%s", rec.Code, rec.Body.String())
	}

	// POST /api/tailscale --ping
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tailscale", bytes.NewBufferString(`{"ping":true,"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Ping 实测") {
		t.Fatalf("/api/tailscale 响应异常（code=%d）：%s", rec.Code, rec.Body.String())
	}

	// POST /api/export-html
	exportPayload := map[string]any{"report": json.RawMessage(body), "redacted": true}
	rawExport, _ := json.Marshal(exportPayload)
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/export-html", bytes.NewReader(rawExport))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"mode":"static"`) {
		t.Fatalf("/api/export-html 响应异常（code=%d）", rec.Code)
	}
}
