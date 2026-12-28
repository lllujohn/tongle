//go:build linux

package probe

import (
	"errors"
	"net"
	"syscall"
)

const (
	ipMTUDiscover   = 10 // IP_MTU_DISCOVER
	ipPMTUDiscDo    = 2  // IP_PMTUDISC_DO
	ipv6MTUDiscover = 23 // IPV6_MTU_DISCOVER
	ipv6PMTUDiscDo  = 2  // IPV6_PMTUDISC_DO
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
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IPV6, ipv6MTUDiscover, ipv6PMTUDiscDo)
		} else {
			sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, ipMTUDiscover, ipPMTUDiscDo)
		}
	}); err != nil {
		return false
	}
	return sockErr == nil
}

func isMsgTooLong(err error) bool {
	return errors.Is(err, syscall.EMSGSIZE)
}
