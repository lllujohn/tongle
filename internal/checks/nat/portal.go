package nat

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/lllujohn/tongle/internal/platform"
)

const (
	captivePortalTimeout  = 1500 * time.Millisecond
	captivePortalMaxBytes = 16 * 1024
)

var captivePortalURLs = []string{
	"http://connect.rom.miui.com/generate_204",
	"http://connectivitycheck.platform.hicloud.com/generate_204",
}

// PortalResult 记录只读 Captive Portal 探测结果。
type PortalResult struct {
	Detected     bool
	RedirectHost string
	StatusCode   int
	ProbeURL     string
}

func defaultCheckPortal(ctx context.Context, phys *platform.Interface) PortalResult {
	return checkPortalURLs(ctx, phys, captivePortalURLs, captivePortalTimeout)
}

func checkPortalURLs(ctx context.Context, phys *platform.Interface, urls []string, timeout time.Duration) PortalResult {
	dialer := &net.Dialer{Timeout: timeout}
	if phys != nil {
		if ip, ok := firstPhysicalIPv4(*phys); ok {
			dialer.LocalAddr = &net.TCPAddr{IP: ip.AsSlice()}
		}
	}

	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext:       dialer.DialContext,
		},
	}

	for _, probeURL := range urls {
		if ctx.Err() != nil {
			break
		}
		res, done := probePortalOnce(ctx, client, probeURL)
		if done {
			return res
		}
	}
	return PortalResult{}
}

func probePortalOnce(ctx context.Context, client *http.Client, probeURL string) (PortalResult, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return PortalResult{}, false
	}
	resp, err := client.Do(req)
	if err != nil {
		return PortalResult{}, false
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, captivePortalMaxBytes))

	switch resp.StatusCode {
	case http.StatusNoContent:
		return PortalResult{
			Detected:   false,
			StatusCode: resp.StatusCode,
			ProbeURL:   probeURL,
		}, true
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
			return PortalResult{
				Detected:     true,
				RedirectHost: sanitizePortalHost(loc, probeURL),
				StatusCode:   resp.StatusCode,
				ProbeURL:     probeURL,
			}, true
		}
	case http.StatusOK:
		low := strings.ToLower(string(body))
		if strings.Contains(low, "<html") ||
			strings.Contains(low, "portal") ||
			strings.Contains(low, "login") ||
			strings.Contains(low, `<meta http-equiv="refresh"`) {
			return PortalResult{
				Detected:   true,
				StatusCode: resp.StatusCode,
				ProbeURL:   probeURL,
			}, true
		}
	}
	return PortalResult{}, false
}

// sanitizePortalHost 仅保留 scheme://host，剥离 userinfo、路径、查询参数和锚点，防止泄露认证 token 或 MAC。
func sanitizePortalHost(location, probeURL string) string {
	location = strings.TrimSpace(location)
	if location == "" {
		return ""
	}
	u, err := url.Parse(location)
	if err != nil {
		return ""
	}
	if (u.Scheme == "" || u.Host == "") && probeURL != "" {
		if base, berr := url.Parse(probeURL); berr == nil {
			u = base.ResolveReference(u)
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" {
		return ""
	}
	return scheme + "://" + u.Host
}
