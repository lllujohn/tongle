//go:build darwin

package nat

import (
	"net"
	"syscall"

	"github.com/lllujohn/tongle/internal/platform"
)

const ipBoundIF = 25 // IP_BOUND_IF on Darwin (sys/socket.h / netinet/in.h)

// bindUDPToInterface 将 IPv4 UDP socket 绑定到指定物理网卡，以绕开代理 TUN 的拆分路由。
func bindUDPToInterface(conn *net.UDPConn, iface platform.Interface) bool {
	if conn == nil || iface.Index <= 0 {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBoundIF, iface.Index)
	})
	return ctrlErr == nil && sockErr == nil
}
