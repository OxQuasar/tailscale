// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package stunserver

import (
	"context"
	"net"
	"time"

	"tailscale.com/net/stun"
)

// ServeTCP serves one STUN Binding request per IPv4 connection until ctx is
// canceled. It owns ln. It reflects only the connected client's TCP endpoint.
func ServeTCP(ctx context.Context, ln net.Listener) error {
	defer ln.Close()
	defer context.AfterFunc(ctx, func() { ln.Close() })()
	slots := make(chan struct{}, 64)
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer c.Close()
				defer context.AfterFunc(ctx, func() { c.Close() })()
				if c.SetDeadline(time.Now().Add(3*time.Second)) != nil {
					return
				}
				a, ok := c.RemoteAddr().(*net.TCPAddr)
				if !ok || !a.AddrPort().Addr().Is4() {
					return
				}
				var buf [512]byte
				p, err := stun.ReadStreamPacket(c, buf[:])
				if err != nil {
					return
				}
				id, err := stun.ParseBindingRequest(p)
				if err == nil {
					c.Write(stun.Response(id, a.AddrPort()))
				}
			}()
		default:
			c.Close()
		}
	}
}
