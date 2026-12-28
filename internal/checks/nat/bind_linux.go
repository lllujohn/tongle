//go:build linux

package nat

import (
	"net"
	"syscall"

	"github.com/lllujohn/tongle/internal/platform"
)

// bindUDPToInterface 将 IPv4 UDP socket 绑定到指定物理网卡，以绕开代理 TUN 的拆分路由。
// 无 CAP_NET_RAW / root 权限时 SO_BINDTODEVICE 会返回 EPERM，此时必须诚实返回 false。
func bindUDPToInterface(conn *net.UDPConn, iface platform.Interface) bool {
	if conn == nil || iface.Name == "" {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, syscall.SO_BINDTODEVICE, iface.Name)
	})
	return ctrlErr == nil && sockErr == nil
}
