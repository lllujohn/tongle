// Package webui 提供仅监听本机回环（127.0.0.1）的只读可视化体检界面。
package webui

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/checks/peer"
	"github.com/lllujohn/tongle/internal/checks/proxy"
	"github.com/lllujohn/tongle/internal/checks/tailscale"
	"github.com/lllujohn/tongle/internal/engine"
	"github.com/lllujohn/tongle/internal/redact"
	"github.com/lllujohn/tongle/internal/report"
	"github.com/lllujohn/tongle/internal/version"
)

// Deps 注入检查项工厂、环境与脱敏函数，便于单测隔离系统调用。
type Deps struct {
	NewEnv           func(timeout time.Duration) *engine.Env
	DiagnoseChecks   func(stunServers []string) []engine.Check
	PeerCheck        func(cfg peer.Config) engine.Check
	ProxyCheck       func(cfg proxy.Config) engine.Check
	TSCheck          func(cfg tailscale.Config) engine.Check
	RedactBytes      func(b []byte, extraHosts []string) []byte
	CollectHostnames func(rep engine.Report) []string
	Timeout          time.Duration
}

// Server 是仅绑定本机回环的只读诊断 Web UI 服务。
type Server struct {
	deps  Deps
	token string
	port  int
	mux   *http.ServeMux
	srv   *http.Server
}

// NewServer 创建 Web UI 服务实例，并生成一次性随机令牌。
func NewServer(deps Deps) (*Server, error) {
	tok, err := randomHex(32)
	if err != nil {
		return nil, fmt.Errorf("生成安全令牌失败：%w", err)
	}
	if deps.Timeout <= 0 {
		deps.Timeout = 10 * time.Second
	}
	s := &Server{
		deps:  deps,
		token: tok,
		mux:   http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

// Token 返回本次会话的一次性安全令牌（主要用于单测）。
func (s *Server) Token() string { return s.token }

// Handler 返回带安全响应头和 Host 校验的 HTTP Handler。
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		setSecurityHeaders(w)
		if !isLoopbackHost(r.Host) {
			writeJSONError(w, http.StatusForbidden, "仅允许通过本机回环地址（127.0.0.1 / localhost）访问")
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

// Start 在 127.0.0.1:<port> 启动监听（port=0 自动分配空闲端口），返回实际访问 URL 与退出通知通道。
func (s *Server) Start(port int) (string, <-chan error, error) {
	if port < 0 || port > 65535 {
		return "", nil, fmt.Errorf("无效端口号：%d（需在 0–65535 之间）", port)
	}
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", nil, fmt.Errorf("监听本机回环端口失败：%w", err)
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		_ = ln.Close()
		return "", nil, errors.New("无法确定监听端口")
	}
	s.port = tcpAddr.Port
	s.srv = &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	done := make(chan error, 1)
	go func() {
		err := s.srv.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		done <- err
	}()
	return fmt.Sprintf("http://127.0.0.1:%d/", s.port), done, nil
}

// Shutdown 优雅关闭服务。
func (s *Server) Shutdown(ctx context.Context) error {
	if s.srv == nil {
		return nil
	}
	return s.srv.Shutdown(ctx)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("/", s.handleIndex)
	s.mux.HandleFunc("/api/diagnose", s.withAPIAuth(s.handleDiagnose))
	s.mux.HandleFunc("/api/peer", s.withAPIAuth(s.handlePeer))
	s.mux.HandleFunc("/api/tailscale", s.withAPIAuth(s.handleTailscale))
	s.mux.HandleFunc("/api/export-html", s.withAPIAuth(s.handleExportHTML))
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeJSONError(w, http.StatusMethodNotAllowed, "仅支持 GET 请求")
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	_ = report.WriteLiveHTML(w, report.LiveUIOptions{
		Token:         s.token,
		Version:       version.Version,
		Commit:        version.Commit,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		DefaultRedact: true,
	})
}

func (s *Server) withAPIAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "API 仅接受 POST 请求")
			return
		}
		tok := r.Header.Get("X-Tongle-Token")
		if len(tok) != len(s.token) || subtle.ConstantTimeCompare([]byte(tok), []byte(s.token)) != 1 {
			writeJSONError(w, http.StatusForbidden, "无效的安全令牌，请刷新页面后重试")
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" && !s.isAllowedOrigin(origin) {
			writeJSONError(w, http.StatusForbidden, "拒绝跨站请求来源")
			return
		}
		next(w, r)
	}
}

type diagnoseReq struct {
	Redact *bool    `json:"redact"`
	STUN   []string `json:"stun"`
}

func (s *Server) handleDiagnose(w http.ResponseWriter, r *http.Request) {
	var req diagnoseReq
	if err := decodeJSONBody(w, r, 64<<10, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	wantRedact := true
	if req.Redact != nil {
		wantRedact = *req.Redact
	}
	if len(req.STUN) > 8 {
		writeJSONError(w, http.StatusBadRequest, "自定义 STUN 服务器数量不能超过 8 个")
		return
	}
	env := s.deps.NewEnv(s.deps.Timeout)
	rep := engine.Run(r.Context(), env, "diagnose", s.deps.DiagnoseChecks(req.STUN))
	s.writeReportJSON(w, rep, wantRedact)
}

type peerReq struct {
	Target  string `json:"target"`
	Ports   []int  `json:"ports"`
	Profile string `json:"profile"`
	Redact  *bool  `json:"redact"`
}

func (s *Server) handlePeer(w http.ResponseWriter, r *http.Request) {
	var req peerReq
	if err := decodeJSONBody(w, r, 64<<10, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ip, err := parsePeerIP(req.Target)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Ports) > 16 {
		writeJSONError(w, http.StatusBadRequest, "单次探测端口数不能超过 16 个")
		return
	}
	for _, p := range req.Ports {
		if p < 1 || p > 65535 {
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("端口 %d 超出有效范围（1–65535）", p))
			return
		}
	}
	profile := strings.TrimSpace(req.Profile)
	if profile != "" {
		if _, _, err := peer.ResolveProfilePorts(profile); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	wantRedact := true
	if req.Redact != nil {
		wantRedact = *req.Redact
	}
	env := s.deps.NewEnv(s.deps.Timeout)
	rep := engine.Run(r.Context(), env, "peer", []engine.Check{
		s.deps.PeerCheck(peer.Config{Target: ip, Ports: req.Ports, Profile: profile}),
	})
	s.writeReportJSON(w, rep, wantRedact)
}

type tailscaleReq struct {
	Ping   bool  `json:"ping"`
	Redact *bool `json:"redact"`
}

func (s *Server) handleTailscale(w http.ResponseWriter, r *http.Request) {
	var req tailscaleReq
	if err := decodeJSONBody(w, r, 64<<10, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	wantRedact := true
	if req.Redact != nil {
		wantRedact = *req.Redact
	}
	env := s.deps.NewEnv(s.deps.Timeout)
	rep := engine.Run(r.Context(), env, "tailscale", []engine.Check{
		s.deps.TSCheck(tailscale.Config{Ping: req.Ping}),
	})
	s.writeReportJSON(w, rep, wantRedact)
}

type exportHTMLReq struct {
	Report   json.RawMessage `json:"report"`
	Redacted bool            `json:"redacted"`
}

func (s *Server) handleExportHTML(w http.ResponseWriter, r *http.Request) {
	var req exportHTMLReq
	if err := decodeJSONBody(w, r, 2<<20, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(bytes.TrimSpace(req.Report)) == 0 || !json.Valid(req.Report) {
		writeJSONError(w, http.StatusBadRequest, "缺少合法的报告 JSON")
		return
	}
	var out bytes.Buffer
	if err := report.WriteHTMLFromJSON(&out, req.Report, report.HTMLOptions{Redacted: req.Redacted}); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	filename := "tongle-report.html"
	if req.Redacted {
		filename = "tongle-report-redacted.html"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out.Bytes())
}

func (s *Server) writeReportJSON(w http.ResponseWriter, rep engine.Report, wantRedact bool) {
	var buf bytes.Buffer
	if err := report.WriteJSON(&buf, rep); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "序列化报告失败")
		return
	}
	out := buf.Bytes()
	if wantRedact {
		var extraHosts []string
		if s.deps.CollectHostnames != nil {
			extraHosts = s.deps.CollectHostnames(rep)
		}
		if s.deps.RedactBytes != nil {
			out = s.deps.RedactBytes(out, extraHosts)
		} else {
			out = (&redact.Redactor{}).WithTrustedHostnames(extraHosts...).Bytes(out)
		}
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

func (s *Server) isAllowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "http" {
		return false
	}
	host := u.Hostname()
	if host != "127.0.0.1" && host != "localhost" {
		return false
	}
	if s.port > 0 && u.Port() != strconv.Itoa(s.port) {
		return false
	}
	return true
}

func isLoopbackHost(rawHost string) bool {
	if rawHost == "" {
		return false
	}
	h := rawHost
	if host, _, err := net.SplitHostPort(rawHost); err == nil {
		h = host
	}
	h = strings.Trim(strings.ToLower(h), "[]")
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, maxBytes int64, dst any) error {
	limited := http.MaxBytesReader(w, r.Body, maxBytes)
	defer limited.Close()
	body, err := io.ReadAll(limited)
	if err != nil {
		return errors.New("读取请求体失败或体积超限")
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return nil
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return errors.New("请求 JSON 格式无效")
	}
	return nil
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func parsePeerIP(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, errors.New("请输入对方设备的局域网 IP 地址")
	}
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return netip.Addr{}, errors.New("请只输入 IP 地址，不要带 http://；端口请填在右侧端口栏")
	}
	if ip, err := netip.ParseAddr(s); err == nil {
		return ip.Unmap(), nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.Addr{}, fmt.Errorf("请只输入 IP 地址（%s），端口 %d 请填在右侧端口栏", ap.Addr().Unmap(), ap.Port())
	}
	return netip.Addr{}, fmt.Errorf("%q 不是有效的 IP 地址（示例：10.0.126.157 或 192.168.1.23）", s)
}

func randomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// OpenBrowser 用系统默认浏览器打开本机回环 Web UI 地址。
func OpenBrowser(targetURL string) error {
	if !strings.HasPrefix(targetURL, "http://127.0.0.1:") {
		return fmt.Errorf("仅允许打开本机回环地址：%q", targetURL)
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", targetURL).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
	default:
		return exec.Command("xdg-open", targetURL).Start()
	}
}
