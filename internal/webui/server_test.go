package webui

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
						finding.New("tailscale.self", finding.Info, "本机 campus-mac（100.101.1.2）").
							WithEvidence("self_name", "campus-mac"),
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
	if strings.Contains(body, "campus-mac") || strings.Contains(body, "100.101.1.2") {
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

func TestWebUINewEndpointsAuthAndMesh(t *testing.T) {
	srv := newTestServer(t)
	srv.deps.MeshCheck = func() engine.Check {
		return stubCheck{
			id:       "mesh",
			title:    "异地组网 (EasyTier / ZeroTier)",
			findings: []finding.Finding{finding.New("mesh.easytier_direct", finding.OK, "节点直连").WithEvidence("peer", "box-a")},
		}
	}
	h := srv.Handler()

	for _, path := range []string{"/api/mesh", "/api/probe/listen", "/api/probe/bench", "/api/proxy/override", "/api/fix/preview"} {
		// 缺少 token -> 403
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, bytes.NewBufferString(`{}`))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s 缺少 token 应返回 403，实际 %d", path, rec.Code)
		}

		// 错误 token -> 403
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+path, bytes.NewBufferString(`{}`))
		req.Header.Set("X-Tongle-Token", "bad-token")
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s 错误 token 应返回 403，实际 %d", path, rec.Code)
		}

		// GET -> 405
		req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+path, nil)
		req.Header.Set("X-Tongle-Token", srv.Token())
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s 应返回 405，实际 %d", path, rec.Code)
		}
	}

	// POST /api/mesh 正常返回报告 JSON
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/mesh", bytes.NewBufferString(`{"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/mesh 状态码 = %d，响应：%s", rec.Code, rec.Body.String())
	}
	var rep engine.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("/api/mesh 返回非 JSON：%v", err)
	}
	if len(rep.Sections) != 1 || rep.Sections[0].CheckID != "mesh" {
		t.Fatalf("/api/mesh section 异常：%+v", rep.Sections)
	}
}

func TestWebUIProbeListenAndBenchLoopbackE2E(t *testing.T) {
	// 1. 先验证组网候选地址的 display_code 脱敏而 copy_code 保留真实可拨号值。
	meshSrv := newTestServer(t)
	meshSrv.deps.NewEnv = func(timeout time.Duration) *engine.Env {
		return &engine.Env{
			Platform: &platform.Fake{
				Ifaces: []platform.Interface{
					{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.101.2.3/32")}},
				},
			},
			Exec:         sysexec.NewFake(),
			CheckTimeout: timeout,
		}
	}
	defer func() { _ = meshSrv.Shutdown(context.Background()) }()
	mh := meshSrv.Handler()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/listen", bytes.NewBufferString(`{"action":"start","ttl_sec":30,"redact":true}`))
	req.Header.Set("X-Tongle-Token", meshSrv.Token())
	rec := httptest.NewRecorder()
	mh.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mesh /api/probe/listen start 状态码 = %d：%s", rec.Code, rec.Body.String())
	}
	var meshResp probeListenResp
	if err := json.Unmarshal(rec.Body.Bytes(), &meshResp); err != nil {
		t.Fatalf("解析 listen 响应失败：%v", err)
	}
	if !meshResp.Active || len(meshResp.Candidates) != 1 {
		t.Fatalf("mesh listen 响应异常：%+v", meshResp)
	}
	mc := meshResp.Candidates[0]
	if mc.IPDisplay != "100.x.x.x" || !strings.Contains(mc.DisplayCode, "100.x.x.x:") || !strings.Contains(mc.DisplayCode, "#<口令>") {
		t.Fatalf("display_code / ip_display 未正确脱敏：%+v", mc)
	}
	if !strings.HasPrefix(mc.CopyCode, "100.101.2.3:") || strings.Contains(mc.CopyCode, "<口令>") {
		t.Fatalf("copy_code 应保留真实地址与口令：%+v", mc)
	}

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/listen", bytes.NewBufferString(`{"action":"stop"}`))
	req.Header.Set("X-Tongle-Token", meshSrv.Token())
	rec = httptest.NewRecorder()
	mh.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("mesh stop 状态码 = %d", rec.Code)
	}

	// 2. 回环端到端：start -> status -> bench(copy_code) -> stop。
	srv := newTestServer(t)
	srv.probeBindIP = "127.0.0.1"
	defer func() { _ = srv.Shutdown(context.Background()) }()
	h := srv.Handler()

	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/listen", bytes.NewBufferString(`{"action":"start","ttl_sec":30,"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("start 状态码 = %d：%s", rec.Code, rec.Body.String())
	}
	var startResp probeListenResp
	if err := json.Unmarshal(rec.Body.Bytes(), &startResp); err != nil {
		t.Fatalf("解析 start 响应失败：%v", err)
	}
	if !startResp.Active || len(startResp.Candidates) != 1 {
		t.Fatalf("start 响应异常：%+v", startResp)
	}
	cand := startResp.Candidates[0]
	if !strings.Contains(cand.DisplayCode, "#<口令>") {
		t.Fatalf("redact=true 时 display_code 应隐藏口令：%q", cand.DisplayCode)
	}
	tokenPart := cand.CopyCode[strings.IndexByte(cand.CopyCode, '#')+1:]

	// status
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/listen", bytes.NewBufferString(`{"action":"status","redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active":true`) {
		t.Fatalf("status 响应异常（code=%d）：%s", rec.Code, rec.Body.String())
	}

	// bench with real copy_code (explicit downlink)
	benchBody, _ := json.Marshal(map[string]any{
		"pairing":      cand.CopyCode,
		"direction":    "downlink",
		"duration_ms":  200,
		"bitrate_mbps": 10,
		"redact":       true,
	})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/bench", bytes.NewReader(benchBody))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/probe/bench 状态码 = %d：%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), tokenPart) {
		t.Fatalf("/api/probe/bench 脱敏模式下泄露了口令：%s", rec.Body.String())
	}
	var benchRep engine.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &benchRep); err != nil {
		t.Fatalf("/api/probe/bench JSON 非法：%v", err)
	}
	if len(benchRep.Sections) != 1 || benchRep.Sections[0].CheckID != "probe" {
		t.Fatalf("/api/probe/bench section 异常：%+v", benchRep.Sections)
	}
	foundPresc := false
	gotDir := ""
	for _, f := range benchRep.Sections[0].Findings {
		if f.ID == "probe.stream_prescription" {
			foundPresc = true
			for _, ev := range f.Evidence {
				if ev.Key == "direction" {
					gotDir = ev.Value
				}
			}
		}
	}
	if !foundPresc {
		t.Fatalf("/api/probe/bench 缺少 probe.stream_prescription：%+v", benchRep.Sections[0].Findings)
	}
	if gotDir != "downlink" {
		t.Fatalf("/api/probe/bench direction 应为 downlink，实际 %q", gotDir)
	}

	// invalid direction -> 400
	badDirBody, _ := json.Marshal(map[string]any{
		"pairing":   cand.CopyCode,
		"direction": "sideways",
	})
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/bench", bytes.NewReader(badDirBody))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 direction 应返回 400，实际 %d：%s", rec.Code, rec.Body.String())
	}

	// bad pairing code -> 400
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/bench", bytes.NewBufferString(`{"pairing":"bad-code"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法配对码应返回 400，实际 %d", rec.Code)
	}

	// stop
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/probe/listen", bytes.NewBufferString(`{"action":"stop"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"active":false`) {
		t.Fatalf("stop 响应异常（code=%d）：%s", rec.Code, rec.Body.String())
	}
}

func TestWebUIFixPreviewReadOnlyAndNoApply(t *testing.T) {
	srv := newTestServer(t)
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/fix/preview", bytes.NewBufferString(`{"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/fix/preview 状态码 = %d：%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		OS       string `json:"os"`
		ReadOnly bool   `json:"read_only"`
		Plans    []any  `json:"plans"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("/api/fix/preview JSON 非法：%v", err)
	}
	if !payload.ReadOnly || payload.OS == "" || payload.Plans == nil {
		t.Fatalf("/api/fix/preview 字段异常：%+v", payload)
	}

	// Web UI 永久只读：apply / restore 必须 404（即便携带合法令牌）
	for _, forbiddenPath := range []string{"/api/fix/apply", "/api/fix/restore"} {
		req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080"+forbiddenPath, bytes.NewBufferString(`{"id":"x"}`))
		req.Header.Set("X-Tongle-Token", srv.Token())
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST %s 必须返回 404，实际 %d", forbiddenPath, rec.Code)
		}
	}
}

func TestWebUITailscaleNetcheckAndProxyOverride(t *testing.T) {
	srv := newTestServer(t)
	var gotTS tailscale.Config
	srv.deps.TSCheck = func(cfg tailscale.Config) engine.Check {
		gotTS = cfg
		return stubCheck{
			id:       "tailscale",
			title:    "Tailscale 连接",
			findings: []finding.Finding{finding.New("tailscale.derp_radar", finding.OK, "DERP 雷达正常")},
		}
	}
	srv.deps.NewEnv = func(timeout time.Duration) *engine.Env {
		return &engine.Env{
			Platform: &platform.Fake{
				Ifaces: []platform.Interface{
					{Name: "utun4", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("100.101.2.3/32")}},
					{Name: "easytier0", Up: true, Kind: platform.KindTunnel, Addrs: []netip.Prefix{netip.MustParsePrefix("10.144.144.2/24"), netip.MustParsePrefix("fe80::1/64")}},
				},
			},
			Exec:         sysexec.NewFake(),
			CheckTimeout: timeout,
		}
	}
	h := srv.Handler()

	// /api/tailscale passes netcheck=true
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/tailscale", bytes.NewBufferString(`{"netcheck":true,"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !gotTS.Netcheck {
		t.Fatalf("/api/tailscale netcheck 异常：code=%d cfg=%+v body=%s", rec.Code, gotTS, rec.Body.String())
	}

	// /api/proxy/override missing token -> 403
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/proxy/override", bytes.NewBufferString(`{"format":"clash-verge"}`))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("无 token 请求 /api/proxy/override 应返回 403，实际 %d", rec.Code)
	}

	// /api/proxy/override invalid format -> 400
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/proxy/override", bytes.NewBufferString(`{"format":"bad"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 format 应返回 400，实际 %d：%s", rec.Code, rec.Body.String())
	}

	// /api/proxy/override clash-verge -> 200 YAML
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/proxy/override", bytes.NewBufferString(`{"format":"clash-verge"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("clash-verge 应返回 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	var clashResp proxyOverrideResp
	if err := json.Unmarshal(rec.Body.Bytes(), &clashResp); err != nil {
		t.Fatalf("解析 clash-verge 响应失败：%v", err)
	}
	if clashResp.Filename != "tongle-clash-verge-override.yaml" || clashResp.Format != "clash-verge" {
		t.Fatalf("clash-verge 元数据异常：%+v", clashResp)
	}
	if !strings.Contains(clashResp.Content, "route-exclude-address:") || !strings.Contains(clashResp.Content, "10.144.144.0/24") {
		t.Fatalf("clash-verge YAML 内容异常：\n%s", clashResp.Content)
	}
	if strings.Contains(clashResp.Content, "fe80::") {
		t.Fatalf("不应包含链路本地前缀：\n%s", clashResp.Content)
	}

	// /api/proxy/override sing-box -> 200 JSON
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/proxy/override", bytes.NewBufferString(`{"format":"sing-box"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("sing-box 应返回 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	var sbResp proxyOverrideResp
	if err := json.Unmarshal(rec.Body.Bytes(), &sbResp); err != nil {
		t.Fatalf("解析 sing-box 响应失败：%v", err)
	}
	if sbResp.Filename != "tongle-sing-box-override.json" || sbResp.Format != "sing-box" {
		t.Fatalf("sing-box 元数据异常：%+v", sbResp)
	}
	var doc struct {
		Inbounds []struct {
			RouteExcludeAddress []string `json:"route_exclude_address"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal([]byte(sbResp.Content), &doc); err != nil {
		t.Fatalf("sing-box content 不是合法 JSON：%v\n%s", err, sbResp.Content)
	}
	foundMesh := false
	for _, p := range doc.Inbounds[0].RouteExcludeAddress {
		if p == "10.144.144.0/24" {
			foundMesh = true
		}
	}
	if !foundMesh {
		t.Fatalf("sing-box 缺少 10.144.144.0/24：%v", doc.Inbounds[0].RouteExcludeAddress)
	}

	// /api/proxy/override clash-script -> 200 JS
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/proxy/override", bytes.NewBufferString(`{"format":"clash-script"}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("clash-script 应返回 200，实际 %d：%s", rec.Code, rec.Body.String())
	}
	var jsResp proxyOverrideResp
	if err := json.Unmarshal(rec.Body.Bytes(), &jsResp); err != nil {
		t.Fatalf("解析 clash-script 响应失败：%v", err)
	}
	if jsResp.Filename != "tongle-clash-verge-script.js" || jsResp.Format != "clash-script" {
		t.Fatalf("clash-script 元数据异常：%+v", jsResp)
	}
	if !strings.Contains(jsResp.Content, "function main(config, profileName)") || !strings.Contains(jsResp.Content, "10.144.144.0/24") {
		t.Fatalf("clash-script 内容异常：\n%s", jsResp.Content)
	}
}

func TestWebUIReportViewInstantAndPreservesMergedSections(t *testing.T) {
	srv := newTestServer(t)
	diagnoseCalls := 0
	srv.deps.DiagnoseChecks = func([]string) []engine.Check {
		diagnoseCalls++
		return []engine.Check{
			stubCheck{
				id:    "tailscale",
				title: "Tailscale 连接",
				findings: []finding.Finding{
					finding.New("tailscale.self", finding.Info, "本机 campus-mac（100.101.1.2）").
						WithEvidence("self_name", "campus-mac"),
				},
			},
		}
	}
	h := srv.Handler()

	// 1. 无令牌 -> 403
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/report/view", bytes.NewBufferString(`{"redact":true}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("/api/report/view 无令牌应返回 403，实际 %d", rec.Code)
	}

	// 2. 首次完整诊断（脱敏）-> diagnoseCalls == 1
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/diagnose", bytes.NewBufferString(`{"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || diagnoseCalls != 1 {
		t.Fatalf("/api/diagnose 异常：code=%d calls=%d", rec.Code, diagnoseCalls)
	}
	if strings.Contains(rec.Body.String(), "campus-mac") || strings.Contains(rec.Body.String(), "100.101.1.2") {
		t.Fatalf("脱敏响应泄露了敏感信息：%s", rec.Body.String())
	}

	// 3. 合并一次 /api/peer 探测结果
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/peer", bytes.NewBufferString(`{"target":"10.20.1.88","ports":[3389],"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/peer 异常：code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 4. 切到原值（redact: false）-> 不重跑 DiagnoseChecks，且保留 peer 章节与真实 IP
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/report/view", bytes.NewBufferString(`{"redact":false}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/api/report/view 原值失败：code=%d body=%s", rec.Code, rec.Body.String())
	}
	if diagnoseCalls != 1 {
		t.Fatalf("切换原值不应重跑 DiagnoseChecks：calls=%d", diagnoseCalls)
	}
	rawBody := rec.Body.String()
	if !strings.Contains(rawBody, "campus-mac") || !strings.Contains(rawBody, "100.101.1.2") || !strings.Contains(rawBody, "10.20.1.88") {
		t.Fatalf("原值响应缺少真实信息或丢失了已合并的 peer 章节：%s", rawBody)
	}

	// 5. 切回脱敏（redact: true）-> 仍不重跑 DiagnoseChecks，且重新脱敏并保留 peer 章节
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/report/view", bytes.NewBufferString(`{"redact":true}`))
	req.Header.Set("X-Tongle-Token", srv.Token())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || diagnoseCalls != 1 {
		t.Fatalf("/api/report/view 脱敏失败：code=%d calls=%d", rec.Code, diagnoseCalls)
	}
	maskedBody := rec.Body.String()
	if strings.Contains(maskedBody, "campus-mac") || strings.Contains(maskedBody, "100.101.1.2") || strings.Contains(maskedBody, "10.20.1.88") {
		t.Fatalf("脱敏响应泄露了真实信息：%s", maskedBody)
	}
	if !strings.Contains(maskedBody, `"check_id": "peer"`) {
		t.Fatalf("脱敏响应丢失了已合并的 peer 章节：%s", maskedBody)
	}
}
