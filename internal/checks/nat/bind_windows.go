//go:build windows

package nat

import (
	"math/bits"
	"net"
	"syscall"

	"github.com/lllujohn/tongle/internal/platform"
)

const ipUnicastIF = 31 // IP_UNICAST_IF on Windows (ws2ipdef.h)

// bindUDPToInterface 将 IPv4 UDP socket 绑定到指定物理网卡，以绕开代理 TUN 的拆分路由。
// Windows 的 IP_UNICAST_IF 要求网络字节序的 DWORD 网卡序号。
func bindUDPToInterface(conn *net.UDPConn, iface platform.Interface) bool {
	if conn == nil || iface.Index <= 0 {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	beIdx := int(bits.ReverseBytes32(uint32(iface.Index)))
	var sockErr error
	ctrlErr := raw.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, ipUnicastIF, beIdx)
	})
	return ctrlErr == nil && sockErr == nil
}
