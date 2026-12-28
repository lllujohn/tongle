//go:build !linux && !darwin && !windows

package probe

import "net"

func setDontFragment(_ *net.UDPConn, _ bool) bool {
	return false
}

func isMsgTooLong(_ error) bool {
	return false
}
