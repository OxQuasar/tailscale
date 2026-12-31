// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_debug && !ts_omit_nattraversal

package magicsock

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/stunserver"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

func TestTCPRendezvousWireGuard(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	m, stopDERP := runDERPAndStun(t, t.Logf, localhostListener{}, loopback)
	t.Cleanup(stopDERP)
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	reflectorDone := make(chan error, 1)
	go func() { reflectorDone <- stunserver.ServeTCP(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-reflectorDone; err != nil {
			t.Error(err)
		}
	})
	m.Regions[1].Nodes[0].TCPSTUNPort = ln.Addr().(*net.TCPAddr).AddrPort().Port()
	client := newMagicStack(t, t.Logf, localhostListener{}, m)
	server := newMagicStack(t, t.Logf, localhostListener{}, m)
	t.Cleanup(client.Close)
	t.Cleanup(server.Close)
	var drop atomic.Bool
	connections := make(chan net.Conn)
	for _, s := range []*magicStack{client, server} {
		if !s.conn.TCPRendezvousAvailable() {
			t.Fatal("rendezvous receiver not available at startup")
		}
		s.conn.directTCP.auto.allowLoopback = true
		s.conn.directTCP.auto.testPunch = func(ctx context.Context, local, peer netip.AddrPort) (net.Conn, error) {
			if !local.Addr().IsLoopback() || local.Port() == 0 || !peer.Addr().IsLoopback() || peer.Port() == 0 {
				return nil, fmt.Errorf("unexpected rendezvous endpoints: %v, %v", local, peer)
			}
			if drop.Load() {
				return nil, errors.New("simulated NAT unreachable")
			}
			// Kernel simultaneous open is timing-dependent on loopback. Replace
			// only the punched socket; use genuine STUN, sealed DERP messages,
			// both ephemeral TLS identities, mode negotiation, and WireGuard.
			if s == server {
				select {
				case c := <-connections:
					return c, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			a, b := net.Pipe()
			select {
			case connections <- b:
				return a, nil
			case <-ctx.Done():
				a.Close()
				b.Close()
				return nil, ctx.Err()
			}
		}
	}
	t.Cleanup(meshStacks(t.Logf, func(idx int, nm *netmap.NetworkMap) {
		for i, n := range nm.Peers {
			x := n.AsStruct()
			x.StableID = tailcfg.StableNodeID(fmt.Sprintf("n%d", x.ID))
			if idx == 0 {
				x.AllowedIPs = append(x.AllowedIPs, netip.PrefixFrom(netip.IPv4Unspecified(), 0))
			}
			nm.Peers[i] = x.View()
		}
	}, client, server))
	_ = client.IP()
	_ = server.IP()
	server.conn.SetTCPRendezvous("", "", "n1")
	client.conn.SetTCPRendezvous("n2", "tcp", "")
	connected := func() bool {
		return client.conn.DebugDirectTCPStatus().Connected && server.conn.DebugDirectTCPStatus().Connected
	}
	waitRendezvous(t, client, server, connected)
	passDirectTCPPing(t, client, server)
	passDirectTCPPing(t, server, client)
	if st := client.conn.DebugDirectTCPStatus(); st.TxFrames == 0 || st.RxFrames == 0 || st.Mode != "tcp" || st.Pending {
		t.Fatalf("unexpected active transport: %+v", st)
	}

	drop.Store(true)
	server.conn.directTCP.run.Load().session.Load().cancel()
	waitRendezvous(t, client, server, func() bool {
		return !client.conn.DebugDirectTCPStatus().Connected && !server.conn.DebugDirectTCPStatus().Connected
	})
	for _, s := range []*magicStack{client, server} {
		r := s.conn.directTCP.run.Load()
		if s.conn.directTCPRunForPeer(r.peer) != r {
			t.Fatal("disconnect unpinned the pair")
		}
	}
	drop.Store(false)
	waitRendezvous(t, client, server, connected)
	passDirectTCPPing(t, client, server)

	client.conn.SetTCPRendezvous("n2", "auto", "")
	waitRendezvous(t, client, server, func() bool {
		a, b := client.conn.DebugDirectTCPStatus(), server.conn.DebugDirectTCPStatus()
		return !a.Enabled && b.Enabled && b.Mode == "normal" && !b.Connected
	})
	trustDirectTCPTestUDP(t, client, server)
	trustDirectTCPTestUDP(t, server, client)
	passDirectTCPPing(t, client, server)
}

func waitRendezvous(t *testing.T, a, b *magicStack, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(16 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if cond() {
			return
		}
	}
	t.Fatalf("rendezvous timed out: dialer %+v; listener %+v", a.conn.DebugDirectTCPStatus(), b.conn.DebugDirectTCPStatus())
}

func TestTCPRendezvousExitReplacement(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(fmt.Sprintf("old-peer-missing-%t", missing), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := newConn(t.Logf)
				c.connCtx, c.connCtxCancel = context.WithCancel(t.Context())
				defer c.connCtxCancel()
				tr := newTCPRendezvousTransport()
				c.directTCP = tr
				c.privateKey = key.NewNode()
				c.self = (&tailcfg.Node{ID: 100}).View()
				c.peersByID = make(map[tailcfg.NodeID]tailcfg.NodeView)
				peer := func(id tailcfg.NodeID, stable tailcfg.StableNodeID, exit, publish bool) (*endpoint, key.DiscoPublic) {
					pub, discoPub := key.NewNode().Public(), key.NewDisco().Public()
					n := &tailcfg.Node{ID: id, StableID: stable, Key: pub, DiscoKey: discoPub}
					if exit {
						n.AllowedIPs = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}
					}
					ep := &endpoint{c: c, nodeID: id, stableID: stable, publicKey: pub}
					if publish {
						c.peersByID[id] = n.View()
						c.peerMap.byNodeKey[pub] = &peerInfo{ep: ep}
					}
					return ep, discoPub
				}
				old, dk := peer(1, "old", false, !missing) // removed exit approval
				peer(2, "replacement", true, true)
				ctx, cancel := context.WithCancel(c.connCtx)
				defer cancel()
				r := &directTCPRun{peer: old, ctx: ctx, cancel: cancel, request: directTCPRequired,
					confirmed: make(chan struct{}), relayRendezvous: &tcpRendezvousRun{stableID: "old", discoKey: dk}}
				r.mode.Store(uint32(directTCPRequired))
				tr.run.Store(r)
				c.SetTCPRendezvous("replacement", "tcp", "")
				if !missing {
					r := tr.run.Load()
					if r == nil || r.peer != old || r.request != directTCPNormal || r.ctx.Err() != nil {
						t.Fatal("did not attempt rollback for the old peer after it stopped advertising an exit")
					}
					deadline := r.relayRendezvous.retireBy
					time.Sleep(tcpRendezvousRetire / 2)
					c.SetTCPRendezvous("replacement", "tcp", "")
					if got := tr.run.Load().relayRendezvous.retireBy; !got.Equal(deadline) {
						t.Fatalf("refresh extended exit retirement from %v to %v", deadline, got)
					}
					time.Sleep(time.Until(deadline))
					synctest.Wait()
				}
				if r := tr.run.Load(); r == nil || r.relayRendezvous.stableID != "replacement" || r.request != directTCPRequired {
					t.Fatal("a retired exit blocked the selected replacement")
				}
				c.ResetTCPRendezvous()
			})
		})
	}
}

func TestTCPRendezvousProfileReset(t *testing.T) {
	c := &Conn{directTCP: newTCPRendezvousTransport()}
	tr := c.directTCP
	old := &endpoint{nodeID: 1, stableID: "a", publicKey: key.NewNode().Public()}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := &directTCPRun{peer: old, ctx: ctx, cancel: cancel, relayRendezvous: &tcpRendezvousRun{stableID: "a"}}
	r.mode.Store(uint32(directTCPRequired))
	tr.run.Store(r)
	tr.auto.selected, tr.auto.transport, tr.auto.accept = "a", "tcp", "old-consent"
	if c.directTCPRunForPeer(old) != r {
		t.Fatal("real peer is not pinned")
	}
	other := &endpoint{nodeID: 1, stableID: "a", publicKey: key.NewNode().Public()}
	if c.directTCPRunForPeer(other) != nil {
		t.Fatal("unrelated peer reused the old profile's pin")
	}
	c.ResetTCPRendezvous()
	if tr.run.Load() != nil || ctx.Err() == nil || tr.auto.selected != "" || tr.auto.accept != "" || tr.auto.transport != "" {
		t.Fatal("profile-local state survived reset")
	}
}

func TestTCPRendezvousLiteralReflectors(t *testing.T) {
	m := &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{1: {Nodes: []*tailcfg.DERPNode{
		{HostName: "reflector.invalid", TCPSTUNPort: 3478},
		{IPv4: "10.0.0.1", TCPSTUNPort: 3478},
		{IPv4: "2001:db8::1", TCPSTUNPort: 3478},
		{IPv4: "192.0.2.1", TCPSTUNPort: 3478},
		{IPv4: "192.0.2.1", TCPSTUNPort: 3478},
		{IPv4: "192.0.2.2", TCPSTUNPort: 443},
	}}}}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:3478"), netip.MustParseAddrPort("192.0.2.2:443")}
	if got := tcpRendezvousReflectors(m, false); !slices.Equal(got, want) {
		t.Fatalf("reflectors = %v; want %v", got, want)
	}
}

func TestTCPRendezvousSocketReuse(t *testing.T) {
	a := newMagicStack(t, t.Logf, localhostListener{}, nil)
	t.Cleanup(a.Close)
	reflector, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- stunserver.ServeTCP(ctx, reflector) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	local, mapped, err := a.conn.reflectTCPRendezvous(t.Context(), reflector.Addr().(*net.TCPAddr).AddrPort(), true)
	if err != nil || local != mapped || !local.IsValid() {
		t.Fatalf("reflected TCP tuple = %v/%v: %v", local, mapped, err)
	}
	peer, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	actual := make(chan netip.AddrPort, 1)
	go func() {
		defer close(actual)
		conn, err := peer.AcceptTCP()
		if err == nil {
			defer conn.Close()
			actual <- conn.RemoteAddr().(*net.TCPAddr).AddrPort()
			io.WriteString(conn, "ok")
		}
	}()
	c, err := a.conn.dialTCPRendezvous(t.Context(), local, peer.Addr().(*net.TCPAddr).AddrPort())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetReadDeadline(time.Now().Add(time.Second))
	if p, err := io.ReadAll(c); err != nil || string(p) != "ok" {
		t.Fatalf("peer read = %q, %v", p, err)
	}
	if got := <-actual; got != local {
		t.Fatalf("peer observed source %s; want STUN source %s", got, local)
	}
}

func TestTCPRendezvousEphemeralTLS(t *testing.T) {
	client, clientPin, err := tcpRendezvousCertificate()
	if err != nil {
		t.Fatal(err)
	}
	server, serverPin, err := tcpRendezvousCertificate()
	if err != nil {
		t.Fatal(err)
	}
	if clientPin == serverPin {
		t.Fatal("ephemeral identities are not distinct")
	}
	for _, tt := range []struct {
		name       string
		toServer   [32]byte
		toClient   [32]byte
		force      string
		wantClient bool
		wantServer bool
	}{
		{"matching pins", clientPin, serverPin, "", true, true},
		{"wrong server pin", clientPin, clientPin, "", false, false},
		{"wrong client pin", serverPin, serverPin, "", true, false}, // TLS 1.3 client only learns the server rejected it on subsequent I/O.
		{"fixed mode ALPN", clientPin, serverPin, directTCPProtocol, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a, b := net.Pipe()
			defer a.Close()
			defer b.Close()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			clientCfg := tcpRendezvousTLS(client, tt.toClient, false)
			if tt.force != "" {
				clientCfg.NextProtos = []string{tt.force}
			}
			done := make(chan error, 1)
			go func() {
				defer b.Close()
				done <- tls.Server(b, tcpRendezvousTLS(server, tt.toServer, true)).HandshakeContext(ctx)
			}()
			c := tls.Client(a, clientCfg)
			err := c.HandshakeContext(ctx)
			a.Close()
			serverErr := <-done
			if tt.wantClient && err != nil || !tt.wantClient && err == nil || tt.wantServer != (serverErr == nil) {
				t.Fatalf("client error = %v; server error = %v", err, serverErr)
			}
		})
	}
}
