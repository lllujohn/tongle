//go:build !darwin && !windows && !linux

package nat

import (
	"net"

	"github.com/lllujohn/tongle/internal/platform"
)

func bindUDPToInterface(*net.UDPConn, platform.Interface) bool {
	return false
}
