//go:build darwin

package probe

import (
	"errors"
	"net"
	"syscall"
)

const (
	ipDontFrag   = 28 // IP_DONTFRAG
	ipv6DontFrag = 62 // IPV6_DONTFRAG
)

func setDontFragment(conn *net.UDPConn, isIPv6 bool) bool {
	if conn == nil {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		if isIPv6 {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6DontFrag, 1)
		} else {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipDontFrag, 1)
		}
	}); err != nil {
		return false
	}
	return sockErr == nil
}

func isMsgTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
