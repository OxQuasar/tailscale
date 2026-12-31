// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build !linux

package magicsock

import (
	"errors"
	"syscall"
)

func setTCPRendezvousReuse(syscall.RawConn) error {
	return errors.New("TCP rendezvous requires Linux")
}
