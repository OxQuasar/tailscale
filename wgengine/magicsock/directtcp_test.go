// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_debug

package magicsock

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/envknob"
	"tailscale.com/net/packet"
	"tailscale.com/tailcfg"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

func TestDirectTCPFrames(t *testing.T) {
	a := bytes.Repeat([]byte{1}, device.MessageTransportSize)
	b := bytes.Repeat([]byte{2}, 4096)
	var wire []byte
	for _, p := range [][]byte{a, b} {
		wire = binary.BigEndian.AppendUint16(wire, uint16(len(p)))
		wire = append(wire, p...)
	}
	for name, r := range map[string]io.Reader{
		"fragmented": iotest.OneByteReader(bytes.NewReader(wire)),
		"coalesced":  bytes.NewReader(wire),
	} {
		t.Run(name, func(t *testing.T) {
			for _, want := range [][]byte{a, b} {
				got, err := readDirectTCPFrame(r)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("frame len %d, err %v; want match len %d", len(got), err, len(want))
				}
			}
			if _, err := readDirectTCPFrame(r); err != io.EOF {
				t.Fatalf("after last frame: %v, want EOF", err)
			}
		})
	}
	for _, v := range [][]byte{{0, 0}, {0, device.MessageTransportSize - 1}, {0}, wire[:len(a)]} {
		if _, err := readDirectTCPFrame(bytes.NewReader(v)); err == nil {
			t.Errorf("accepted malformed frame %x", v)
		}
	}
}

func makeDirectTCPCert(t *testing.T, usage x509.ExtKeyUsage) (certFile, keyFile string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		DNSNames: []string{directTCPServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
	}
	cert, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for _, item := range []struct {
		path, typ string
		data      []byte
	}{
		{certFile, "CERTIFICATE", cert}, {keyFile, "PRIVATE KEY", pk},
	} {
		if err := os.WriteFile(item.path, pem.EncodeToMemory(&pem.Block{Type: item.typ, Bytes: item.data}), 0600); err != nil {
			t.Fatal(err)
		}
	}
	return certFile, keyFile
}

func directTCPTestConfigs(t *testing.T, addr netip.AddrPort) (dial, listen directTCPConfig) {
	t.Helper()
	clientCert, clientKey := makeDirectTCPCert(t, x509.ExtKeyUsageClientAuth)
	serverCert, serverKey := makeDirectTCPCert(t, x509.ExtKeyUsageServerAuth)
	return directTCPConfig{Peer: "n2", Role: "dial", Address: addr, CertFile: clientCert, KeyFile: clientKey, PeerCert: serverCert},
		directTCPConfig{Peer: "n1", Role: "listen", Address: addr, CertFile: serverCert, KeyFile: serverKey, PeerCert: clientCert}
}

func TestDirectTCPTLS(t *testing.T) {
	dial, listen := directTCPTestConfigs(t, netip.MustParseAddrPort("127.0.0.1:1"))
	wrongClient, _ := makeDirectTCPCert(t, x509.ExtKeyUsageClientAuth)
	wrongServer, _ := makeDirectTCPCert(t, x509.ExtKeyUsageServerAuth)
	for _, tc := range []struct {
		name, wrongPeer string
		serverRejects   bool
	}{
		{name: "authenticated"},
		{name: "wrong listener", wrongPeer: wrongServer},
		{name: "wrong dialer", wrongPeer: wrongClient, serverRejects: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial, listen := dial, listen
			if tc.serverRejects {
				listen.PeerCert = tc.wrongPeer
			} else if tc.wrongPeer != "" {
				dial.PeerCert = tc.wrongPeer
			}
			d, err := newDirectTCP(dial)
			if err != nil {
				t.Fatal(err)
			}
			l, err := newDirectTCP(listen)
			if err != nil {
				t.Fatal(err)
			}
			ln, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			client, err := (&net.Dialer{}).DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			server, err := ln.Accept()
			if err != nil {
				t.Fatal(err)
			}
			c := tls.Client(client, d.tls)
			s := tls.Server(server, l.tls)
			serverErr := make(chan error, 1)
			go func() {
				defer server.Close()
				serverErr <- s.HandshakeContext(ctx)
			}()
			clientErr := c.HandshakeContext(ctx)
			if err := <-serverErr; errors.Is(err, context.DeadlineExceeded) || (err != nil) != (tc.wrongPeer != "") {
				t.Errorf("server TLS result %v for %s", err, tc.name)
			}
			if (tc.wrongPeer == "" && clientErr != nil) || (tc.wrongPeer != "" && !tc.serverRejects && clientErr == nil) {
				t.Errorf("client TLS result %v for %s", clientErr, tc.name)
			}
		})
	}
}

func TestDirectTCPModeUnacknowledged(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply []byte
	}{
		{name: "lost reply"},
		{name: "wrong mode", reply: []byte{byte(directTCPRequired)}},
		{name: "unknown mode", reply: []byte{255}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			done := make(chan error, 1)
			go func() {
				defer server.Close()
				var b [1]byte
				_, err := io.ReadFull(server, b[:])
				if err == nil && b[0] != byte(directTCPNormal) {
					err = fmt.Errorf("got mode request %d, want normal", b[0])
				}
				if err == nil && len(tc.reply) != 0 {
					_, err = server.Write(tc.reply)
				}
				done <- err
			}()
			r := &directTCPRun{ctx: t.Context(), request: directTCPNormal}
			r.mode.Store(uint32(directTCPRequired))
			if _, err := r.negotiateMode(client, false); err == nil {
				t.Fatal("accepted unacknowledged normal mode")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if got := r.selectedMode(); got != directTCPRequired {
				t.Fatalf("unacknowledged request changed selected mode to %v", got)
			}
		})
	}
}

func TestDirectTCPModeReplacesOpenSocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dialCfg, listenCfg := directTCPTestConfigs(t, ln.Addr().(*net.TCPAddr).AddrPort())
	dial, err := newDirectTCP(dialCfg)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	listener, err := newDirectTCP(listenCfg)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	r := &directTCPRun{ctx: ctx, cancel: cancel, done: make(chan struct{})}
	go listener.runConnections(r, ln, nil, t.Logf)
	t.Cleanup(r.stop)
	dialMode := func(mode directTCPMode) net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
		defer cancel()
		c, err := (&tls.Dialer{Config: dial.tls}).DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		req := &directTCPRun{ctx: ctx, request: mode}
		// Bound the test more tightly than the protocol deadline so the
		// prior blocking accept/read architecture fails promptly.
		stop := context.AfterFunc(ctx, func() { c.Close() })
		defer stop()
		if _, err := req.negotiateMode(c, false); err != nil {
			t.Fatalf("could not negotiate %s: %v", mode, err)
		}
		return c
	}
	old := dialMode(directTCPRequired)
	waitDirectTCP(t, func() bool { return r.session.Load() != nil })
	// Intentionally keep old open without sending data or a FIN. A fresh
	// control connection must not wait for the old socket's read/keepalive.
	dialMode(directTCPNormal)
	if r.selectedMode() != directTCPNormal || r.session.Load() != nil {
		t.Fatal("normal mode did not replace the existing TCP session")
	}
	if err := old.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("superseded data connection didn't close: %v", err)
	}
}

func TestDirectTCPWireGuard(t *testing.T) {
	// No DERP on any stack, and no UDP endpoints advertised between a and b.
	// The third stack still communicates over normal UDP.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr).AddrPort()
	ln.Close()
	dial, listen := directTCPTestConfigs(t, addr)
	const configEnv = "TS_DEBUG_DIRECT_TCP_CONFIG"
	t.Cleanup(func() { envknob.Setenv(configEnv, "") })
	newStack := func(cfg directTCPConfig) *magicStack {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.json")
		j, err := json.Marshal(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, j, 0600); err != nil {
			t.Fatal(err)
		}
		envknob.Setenv(configEnv, path)
		s := newMagicStack(t, t.Logf, localhostListener{}, nil)
		envknob.Setenv(configEnv, "")
		t.Cleanup(s.Close)
		return s
	}
	a, b := newStack(dial), newStack(listen)
	other := newMagicStack(t, t.Logf, localhostListener{}, nil)
	t.Cleanup(other.Close)
	cleanup := meshStacks(t.Logf, func(idx int, nm *netmap.NetworkMap) {
		for i, p := range nm.Peers {
			n := p.AsStruct()
			n.StableID = tailcfg.StableNodeID(fmt.Sprintf("n%d", n.ID))
			n.HomeDERP = 0
			if idx < 2 && n.ID <= 2 {
				n.Endpoints = nil
			}
			nm.Peers[i] = n.View()
		}
	}, a, b, other)
	t.Cleanup(cleanup)

	_ = a.IP()
	_ = b.IP()
	_ = other.IP() // wait until the initial mesh update has reached every stack
	if st := a.conn.DebugDirectTCPStatus(); st.Enabled || st.Connected || st.Peer != "n2" {
		t.Fatalf("direct TCP startup status = %+v", st)
	}
	if err := b.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if st := b.conn.DebugDirectTCPStatus(); !st.Enabled || st.Connected || st.Mode != "normal" {
		t.Fatalf("listener should be armed with normal routing: %+v", st)
	}
	if err := a.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	waitDirectTCP(t, func() bool { return a.conn.DebugDirectTCPStatus().Connected && b.conn.DebugDirectTCPStatus().Connected })
	passDirectTCPPing(t, a, b)
	passDirectTCPPing(t, b, a)
	before := a.conn.DebugDirectTCPStatus()
	if before.TxFrames == 0 || before.RxFrames == 0 {
		t.Fatalf("no TCP traffic counted: %+v", before)
	}
	// Use an already validated path to isolate unrelated peer routing from
	// the initial UDP discovery and WireGuard handshake retry timers.
	trustDirectTCPTestUDP(t, a, other)
	trustDirectTCPTestUDP(t, other, a)
	passDirectTCPPing(t, a, other)

	// Interrupt the data socket without issuing a mode change at either end.
	br := b.conn.directTCP.run.Load()
	br.session.Load().cancel()
	waitDirectTCP(t, func() bool {
		return !a.conn.DebugDirectTCPStatus().Connected && !b.conn.DebugDirectTCPStatus().Connected
	})
	for _, s := range []*magicStack{a, b} {
		r := s.conn.directTCP.run.Load()
		if s.conn.directTCPRunForPeer(r.peer) != r {
			t.Fatal("lost TCP-only selection on disconnect")
		}
	}
	waitDirectTCP(t, func() bool { return a.conn.DebugDirectTCPStatus().Connected && b.conn.DebugDirectTCPStatus().Connected })
	passDirectTCPPing(t, a, b)

	// One command from the dialer restores UDP for both peers. The listener
	// stays armed, including when it currently only accepts mode requests.
	if err := a.conn.DebugSetDirectTCP(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if st := b.conn.DebugDirectTCPStatus(); !st.Enabled || st.Connected || st.Mode != "normal" || b.conn.directTCP.run.Load() != br {
		t.Fatalf("listener should remain armed after acknowledged off: %+v", st)
	}
	trustDirectTCPTestUDP(t, a, b)
	trustDirectTCPTestUDP(t, b, a)
	passDirectTCPPing(t, a, b)
	passDirectTCPPing(t, b, a)
	if err := a.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}

	// With the listener unreachable, off must report that NORMAL wasn't
	// confirmed and keep the previous mode until the pending request succeeds.
	if err := b.conn.DebugSetDirectTCP(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	waitDirectTCP(t, func() bool { return !a.conn.DebugDirectTCPStatus().Connected })
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	err = a.conn.DebugSetDirectTCP(ctx, false)
	cancel()
	if err == nil || !strings.Contains(err.Error(), "not confirmed") {
		t.Fatalf("off with no reachable listener: %v", err)
	}
	if st := a.conn.DebugDirectTCPStatus(); st.Mode != "tcp" || st.RequestedMode != "normal" || !st.Pending || st.Connected {
		t.Fatalf("unacknowledged off status: %+v", st)
	}
	checkDirectTCPNoFallback(t, a.conn, a.conn.directTCP.run.Load().peer)
	if err := b.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	waitDirectTCP(t, func() bool {
		return !a.conn.DebugDirectTCPStatus().Enabled && b.conn.DebugDirectTCPStatus().Mode == "normal"
	})
	if err := a.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	passDirectTCPPing(t, a, b)
	// Closing and reopening the WireGuard bind must unblock its receive
	// goroutine without tearing down the authenticated TCP connection.
	if err := a.dev.BindUpdate(); err != nil {
		t.Fatal(err)
	}
	passDirectTCPPing(t, b, a)

	// Changing from a live map to a cached one revokes even an unchanged peer.
	cleanup()
	a.conn.mu.Lock()
	self, peers := a.conn.self, a.conn.peerSnapshotLocked()
	a.conn.mu.Unlock()
	a.conn.SetNetworkMapCached(self, peers)
	if st := a.conn.DebugDirectTCPStatus(); st.Connected || !st.Enabled || !st.Blocked {
		t.Fatalf("direct TCP cached map status = %+v", st)
	}
	if err := a.conn.DebugSetDirectTCP(t.Context(), true); err == nil {
		t.Fatal("enabled direct TCP with a cached network map")
	}
	a.conn.SetNetworkMap(self, peers)
	if err := a.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	waitDirectTCP(t, func() bool { return a.conn.DebugDirectTCPStatus().Connected && b.conn.DebugDirectTCPStatus().Connected })
	// Logout must close TCP and leave the selection blocked until explicit off.
	if err := a.conn.SetPrivateKey(key.NodePrivate{}); err != nil {
		t.Fatal(err)
	}
	if st := a.conn.DebugDirectTCPStatus(); st.Connected || !st.Enabled || !st.Blocked {
		t.Fatalf("direct TCP logout status = %+v", st)
	}
	if err := a.conn.DebugSetDirectTCP(t.Context(), false); err == nil {
		t.Fatal("confirmed off without a valid peer authorization")
	}
}

func trustDirectTCPTestUDP(t *testing.T, src, dst *magicStack) {
	t.Helper()
	addr := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), dst.conn.LocalPort())
	_ = src.IP()
	src.conn.mu.Lock()
	ep, ok := src.conn.peerMap.endpointForNodeKey(dst.Public())
	src.conn.mu.Unlock()
	if !ok {
		t.Fatal("missing unrelated UDP endpoint")
	}
	src.conn.addValidDiscoPathForTest(dst.Public(), addr)
	ep.mu.Lock()
	ep.setBestAddrLocked(addrQuality{epAddr: epAddr{ap: addr}})
	ep.trustBestAddrUntil = mono.Now().Add(time.Minute)
	ep.mu.Unlock()
}

func checkDirectTCPNoFallback(t *testing.T, c *Conn, ep *endpoint) {
	t.Helper()
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	ep.mu.Lock()
	prevAddr, prevTrust := ep.bestAddr, ep.trustBestAddrUntil
	ep.setBestAddrLocked(addrQuality{epAddr: epAddr{ap: sink.LocalAddr().(*net.UDPAddr).AddrPort()}})
	ep.trustBestAddrUntil = mono.Now().Add(time.Minute)
	ep.mu.Unlock()
	defer func() {
		ep.mu.Lock()
		ep.setBestAddrLocked(prevAddr)
		ep.trustBestAddrUntil = prevTrust
		ep.mu.Unlock()
	}()

	payload := bytes.Repeat([]byte{0x21}, device.MessageTransportSize)
	const offset = packet.GeneveFixedHeaderLength // required by the regular UDP path
	b := append(make([]byte, offset), payload...)
	// forceMirror exercises the handshake-retry transport decision, which
	// would otherwise use DERP as well as the available direct UDP path.
	if err := ep.send(0, [][]byte{b}, offset, true); !errors.Is(err, errDirectTCPDisconnected) {
		t.Fatalf("disconnected send = %v, want no fallback", err)
	}
	if err := c.Send([][]byte{b}, &lazyEndpoint{maybeEP: ep}, offset); !errors.Is(err, errDirectTCPDisconnected) {
		t.Fatalf("UDP cookie reply for TCP peer = %v, want dropped", err)
	}
	buf := make([]byte, 2048)
	if err := sink.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sink.ReadFromUDP(buf); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("reachable UDP alternative received a packet or failed: %v", err)
	}

}

func waitDirectTCP(t *testing.T, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatal("timed out waiting for direct TCP state")
}

func passDirectTCPPing(t *testing.T, src, dst *magicStack) {
	t.Helper()
	pkt := tuntest.Ping(dst.IP(), src.IP())
	select {
	case src.tun.Outbound <- pkt:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out sending test packet to TUN")
	}
	select {
	case got := <-dst.tun.Inbound:
		if !bytes.Equal(pkt, got) {
			t.Fatalf("test packet changed in transit: got %x, want %x", got, pkt)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("timed out receiving test packet")
	}
}
