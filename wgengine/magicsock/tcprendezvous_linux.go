// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// Both the reflector connection and peer connection must opt into reusing
// the same local TCP port across different remote endpoints.
func setTCPRendezvousReuse(c syscall.RawConn) error {
	var sockErr error
	if err := c.Control(func(fd uintptr) {
		sockErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	}); err != nil {
		return err
	}
	return sockErr
}
