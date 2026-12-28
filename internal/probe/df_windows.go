//go:build windows

package probe

import (
	"errors"
	"net"
	"syscall"
)

const (
	winIPProtoIPv6  = 41 // IPPROTO_IPV6
	winIPDontFrag   = 14 // IP_DONTFRAGMENT
	winIPv6DontFrag = 14 // IPV6_DONTFRAGMENT
	winWSAEMsgSize  = syscall.Errno(10040)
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
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), winIPProtoIPv6, winIPv6DontFrag, 1)
		} else {
			sockErr = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_IP, winIPDontFrag, 1)
		}
	}); err != nil {
		return false
	}
	return sockErr == nil
}

func isMsgTooLong(err error) bool {
	return errors.Is(err, winWSAEMsgSize)
}
