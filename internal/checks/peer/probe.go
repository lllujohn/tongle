package peer

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"
)

// PortState 是 TCP 端口探测的状态。
type PortState string

const (
	PortOpen    PortState = "open"    // 握手成功，服务开着
	PortClosed  PortState = "closed"  // 收到 RST（connection refused），说明包确实到达了对方
	PortTimeout PortState = "timeout" // 超时或不可达
)

// PortResult 是单个端口的探测结果。
type PortResult struct {
	Port  int
	State PortState
	RTT   time.Duration
}

func defaultPokeUDP(ctx context.Context, ip netip.Addr, wait time.Duration) {
	if !ip.IsValid() {
		return
	}
	ip = ip.Unmap()
	raddr := &net.UDPAddr{IP: ip.AsSlice(), Port: 9}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err == nil {
		_, _ = conn.Write([]byte{0})
		_ = conn.Close()
	}
	if wait <= 0 {
		return
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func defaultProbeTCPPorts(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) []PortResult {
	if !ip.IsValid() || len(ports) == 0 {
		return nil
	}
	ip = ip.Unmap()
	results := make([]PortResult, len(ports))
	var wg sync.WaitGroup
	for i, port := range ports {
		wg.Add(1)
		go func(idx, p int) {
			defer wg.Done()
			addr := net.JoinHostPort(ip.String(), fmt.Sprintf("%d", p))
			start := time.Now()
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(ctx, "tcp", addr)
			rtt := time.Since(start)
			if err == nil {
				_ = conn.Close()
				results[idx] = PortResult{Port: p, State: PortOpen, RTT: rtt}
				return
			}
			if isConnRefused(err) {
				results[idx] = PortResult{Port: p, State: PortClosed, RTT: rtt}
				return
			}
			results[idx] = PortResult{Port: p, State: PortTimeout, RTT: rtt}
		}(i, port)
	}
	wg.Wait()
	return results
}

func isConnRefused(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return true
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && uintptr(errno) == 10061 { // Windows WSAECONNREFUSED
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "refused")
}

func portLabel(port int) string {
	switch port {
	case 3389:
		return "3389 (远程桌面/RDP)"
	case 22:
		return "22 (SSH)"
	case 445:
		return "445 (文件共享/SMB)"
	case 5900:
		return "5900 (屏幕共享/VNC)"
	case 47984:
		return "47984 (Sunshine HTTPS 配对)"
	case 47989:
		return "47989 (Sunshine HTTP 发现)"
	case 47990:
		return "47990 (Sunshine Web 控制台)"
	case 48010:
		return "48010 (Moonlight RTSP 串流握手)"
	case 21115:
		return "21115 (RustDesk NAT 测试)"
	case 21116:
		return "21116 (RustDesk ID 注册/心跳)"
	case 21117:
		return "21117 (RustDesk 中继服务)"
	case 21118:
		return "21118 (RustDesk Web 客户端)"
	case 21119:
		return "21119 (RustDesk 中继 Web)"
	case 27036:
		return "27036 (Steam Remote Play)"
	default:
		return fmt.Sprintf("%d", port)
	}
}
