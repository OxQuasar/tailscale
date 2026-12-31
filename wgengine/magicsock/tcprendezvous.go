// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync/atomic"
	"syscall"
	"time"

	"tailscale.com/disco"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// A fork distributor may bake a public IPv4:port reflector into the build
// with -ldflags -X. The default build uses operator-advertised reflectors only.
var tcpRendezvousDefaultReflector string

const (
	tcpRendezvousProtocol = "tailscale-direct-tcp/5"
	tcpRendezvousLead     = 4 * time.Second
	tcpRendezvousWindow   = 7 * time.Second
	tcpRendezvousRetire   = 12 * time.Second
)

// tcpRendezvous fields (except status) are protected by Conn.mu.
type tcpRendezvous struct {
	selected, accept tailcfg.StableNodeID // accept is empty when not advertising an exit or when shields are up
	restored         tailcfg.StableNodeID // peer confirmed normal during the current local intent
	transport        string
	status           atomic.Pointer[string]
	allowLoopback    bool // tests only, set before starting workers
	testPunch        func(context.Context, netip.AddrPort, netip.AddrPort) (net.Conn, error)
}

type tcpRendezvousRun struct {
	stableID tailcfg.StableNodeID
	discoKey key.DiscoPublic
	server   bool // TLS role, independent of the direction of the TCP SYN
	mailbox  chan disco.TCPRendezvous
	retireBy time.Time // a bounded normal-mode exchange after the selected exit changes
	status   atomic.Pointer[string]
}

func newTCPRendezvousTransport() *directTCP {
	if runtime.GOOS != "linux" || !buildfeatures.HasDebug || !buildfeatures.HasNATTraversal {
		return nil
	}
	return &directTCP{auto: new(tcpRendezvous)}
}

// TCPRendezvousAvailable reports whether prefs can activate the automatic TCP
// transport. Fixed-address configuration is intentionally not migrated.
func (c *Conn) TCPRendezvousAvailable() bool {
	return c.directTCP != nil && c.directTCP.auto != nil
}

// SetTCPRendezvous updates the fork's automatic transport preferences. The
// backend passes accept only while this node is advertising an exit route.
func (c *Conn) SetTCPRendezvous(selected tailcfg.StableNodeID, transport string, accept tailcfg.StableNodeID) {
	if !c.TCPRendezvousAvailable() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.directTCP.auto
	if a.selected != selected || a.transport != transport {
		a.restored = ""
	}
	a.selected, a.transport, a.accept = selected, transport, accept
	c.reconcileTCPRendezvousLocked()
}

// ResetTCPRendezvous drops state owned by the previous login profile. A new
// profile must never inherit its authorization, cleanup work, or TCP-only pin.
func (c *Conn) ResetTCPRendezvous() {
	if !c.TCPRendezvousAvailable() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.directTCP
	if old := t.run.Swap(nil); old != nil {
		old.cancel()
	}
	a := t.auto
	a.selected, a.accept, a.restored, a.transport = "", "", "", ""
	a.status.Store(nil)
}

func (c *Conn) reconcileTCPRendezvousLocked() {
	t := c.directTCP
	a := t.auto
	old := t.run.Load()
	id, server, request := a.accept, true, directTCPNormal
	var retireBy time.Time
	switch {
	case old != nil && !old.relayRendezvous.server && a.transport != "" &&
		(a.selected != old.relayRendezvous.stableID || a.transport == "auto"):
		// Even an unacknowledged request may have switched the exit. A
		// change of exit is explicit, so don't hold the new peer forever.
		id, server = old.relayRendezvous.stableID, false
		if a.selected != id {
			retireBy = old.relayRendezvous.retireBy
			if retireBy.IsZero() {
				retireBy = time.Now().Add(tcpRendezvousRetire)
			}
		}
	case a.transport == "tcp" && a.selected != "":
		id, server, request = a.selected, false, directTCPRequired
	case a.transport == "auto" && a.selected != "" && a.restored != a.selected && a.accept == "":
		// Explicit auto is persisted, so a restart retries a lost off ACK.
		id, server = a.selected, false
	}
	if id == "" {
		if old != nil {
			old.cancel()
			t.run.Store(nil)
		}
		if a.transport == "tcp" {
			msg := "select an exit node to request TCP"
			a.status.Store(&msg)
		} else {
			a.status.Store(nil)
		}
		return
	}
	var node tailcfg.NodeView
	for _, n := range c.peersByID {
		if n.StableID() == id {
			node = n
			break
		}
	}
	if old != nil && (old.relayRendezvous.stableID != id || old.relayRendezvous.server != server) {
		old.cancel()
		t.run.Store(nil)
		old = nil
	}
	peerValid := directTCPPeerValid(node) && !node.UnsignedPeerAPIOnly() && !node.DiscoKey().IsZero()
	var why string
	switch {
	case c.closed || c.privateKey.IsZero() || !c.self.Valid() || c.usingCachedNetmap.Load():
		why = "waiting for a live network map"
	case !c.directTCPPolicyAllowsLocked():
		why = "blocked by HTTPS/DERP-only policy"
	case !peerValid:
		why = "waiting for the configured peer"
	case !server && request == directTCPRequired && !node.AllowedIPs().ContainsFunc(func(p netip.Prefix) bool { return p.Bits() == 0 && p.Addr().Is4() }):
		why = "waiting for an authorized IPv4 exit route"
	}
	var ep *endpoint
	if why == "" {
		var ok bool
		ep, ok = c.peerMap.endpointForNodeKey(node.Key())
		if !ok || ep.nodeID != node.ID() {
			why = "waiting for the configured peer endpoint"
		}
	}
	if !retireBy.IsZero() && (why != "" || !time.Now().Before(retireBy)) {
		// Cleanup is no longer possible or its window has expired. Try the
		// explicitly selected replacement without retaining the old pin.
		old.cancel()
		t.run.Store(nil)
		c.reconcileTCPRendezvousLocked()
		return
	}
	if why != "" {
		a.status.Store(&why)
		if old != nil {
			old.cancel() // keep a still-selected peer pinned
			old.relayRendezvous.status.Store(&why)
		}
		return
	}
	if old != nil && old.ctx.Err() == nil && old.peer == ep && old.expiry.Equal(node.KeyExpiry()) &&
		old.relayRendezvous.discoKey == node.DiscoKey() && old.request == request && old.relayRendezvous.retireBy.Equal(retireBy) {
		return
	}
	var ctx context.Context
	var cancel context.CancelFunc
	deadline := node.KeyExpiry()
	if !retireBy.IsZero() && (deadline.IsZero() || retireBy.Before(deadline)) {
		deadline = retireBy
	}
	if deadline.IsZero() {
		ctx, cancel = context.WithCancel(c.connCtx)
	} else {
		ctx, cancel = context.WithDeadline(c.connCtx, deadline)
	}
	r := &directTCPRun{peer: ep, expiry: node.KeyExpiry(), ctx: ctx, cancel: cancel, done: make(chan struct{}),
		request: request, confirmed: make(chan struct{}), relayRendezvous: &tcpRendezvousRun{
			stableID: id, discoKey: node.DiscoKey(), server: server, mailbox: make(chan disco.TCPRendezvous, 1), retireBy: retireBy,
		}}
	if old != nil {
		old.modeMu.Lock()
		old.cancel()
		r.mode.Store(old.mode.Load())
		old.modeMu.Unlock()
	}
	a.status.Store(nil)
	t.run.Store(r)
	go c.runTCPRendezvous(t, r)
}

// receiveTCPRendezvousLocked is reached only after Disco authentication. Match
// both the DERP sender's node key and its live Disco key before scheduling I/O.
func (c *Conn) receiveTCPRendezvousLocked(m *disco.TCPRendezvous, sender key.NodePublic, dk key.DiscoPublic) {
	if !c.TCPRendezvousAvailable() || !c.directTCPPolicyAllowsLocked() {
		return
	}
	t := c.directTCP
	r := t.run.Load()
	if r == nil || r.ctx.Err() != nil || c.usingCachedNetmap.Load() || m.Attempt == [16]byte{} || m.CertSHA256 == [32]byte{} || !validTCPRendezvousEndpoint(m.Endpoint, t.auto.allowLoopback) {
		return
	}
	ar := r.relayRendezvous
	if r.peer.publicKey != sender || ar.discoKey != dk || m.Answer == ar.server {
		return
	}
	n := c.peersByID[r.peer.nodeID]
	if !directTCPPeerValid(n) || n.UnsignedPeerAPIOnly() || n.Key() != sender || n.DiscoKey() != dk {
		return
	}
	start := time.UnixMilli(m.StartUnixMilli)
	if d := time.Until(start); d < -time.Second || d > tcpRendezvousWindow {
		return
	}
	select {
	case ar.mailbox <- *m:
	default:
	}
}

func validTCPRendezvousEndpoint(ep netip.AddrPort, allowLoopback bool) bool {
	return ep.Port() >= 1024 && validTCPRendezvousIP(ep.Addr(), allowLoopback)
}

func validTCPRendezvousIP(ip netip.Addr, allowLoopback bool) bool {
	return ip.Is4() && (allowLoopback && ip.IsLoopback() ||
		ip.IsGlobalUnicast() && !ip.IsPrivate() && !tsaddr.CGNATRange().Contains(ip) && ip.As4()[0] != 0 && ip.As4()[0] < 224)
}

func tcpRendezvousReflectors(dm *tailcfg.DERPMap, allowLoopback bool) []netip.AddrPort {
	var reflectors []netip.AddrPort
	if ap, err := netip.ParseAddrPort(tcpRendezvousDefaultReflector); err == nil && ap.Port() != 0 && validTCPRendezvousIP(ap.Addr(), allowLoopback) {
		reflectors = append(reflectors, ap)
	}
	if dm == nil {
		return reflectors
	}
	for _, id := range dm.RegionIDs() {
		region := dm.Regions[id]
		if region == nil {
			continue
		}
		for _, n := range region.Nodes {
			if n == nil || n.TCPSTUNPort == 0 {
				continue
			}
			// Even the system resolver may depend on the selected exit.
			// Reflector lookup must work while that exit's TCP path is down.
			ip, err := netip.ParseAddr(n.IPv4)
			if err != nil || !validTCPRendezvousIP(ip, allowLoopback) {
				continue
			}
			ap := netip.AddrPortFrom(ip, n.TCPSTUNPort)
			if !slices.Contains(reflectors, ap) {
				reflectors = append(reflectors, ap)
			}
			if len(reflectors) >= 3 {
				return reflectors
			}
		}
	}
	return reflectors
}

func (c *Conn) sendTCPRendezvous(r *directTCPRun, m *disco.TCPRendezvous) error {
	c.mu.Lock()
	n := c.peersByID[r.peer.nodeID]
	ok := !c.closed && c.directTCP.run.Load() == r && r.ctx.Err() == nil && c.directTCPPolicyAllowsLocked() &&
		directTCPPeerValid(n) && n.Key() == r.peer.publicKey && n.DiscoKey() == r.relayRendezvous.discoKey && n.HomeDERP() != 0
	var dst epAddr
	if ok {
		dst.ap = netip.AddrPortFrom(tailcfg.DerpMagicIPAddr, uint16(n.HomeDERP()))
	}
	c.mu.Unlock()
	if !ok {
		return errors.New("TCP rendezvous requires a reachable peer DERP home")
	}
	sent, err := c.sendDiscoMessage(dst, r.peer.publicKey, r.relayRendezvous.discoKey, m, discoVerboseLog)
	if err == nil && !sent {
		err = errors.New("TCP rendezvous could not queue DERP signaling")
	}
	return err
}

func (c *Conn) runTCPRendezvous(t *directTCP, r *directTCPRun) {
	ar := r.relayRendezvous
	defer close(r.done)
	defer func() {
		if !ar.retireBy.IsZero() {
			c.finishTCPRendezvousNormal(t, r)
		}
	}()
	defer r.cancel()
	defer r.stopSession()
	for r.ctx.Err() == nil && t.run.Load() == r {
		var offer disco.TCPRendezvous
		if ar.server {
			select {
			case <-r.ctx.Done():
				return
			case offer = <-ar.mailbox:
			}
		}
		if err := c.tryTCPRendezvous(t, r, offer); err != nil && r.ctx.Err() == nil {
			msg := err.Error()
			ar.status.Store(&msg)
		}
		if !ar.server && r.request == directTCPNormal && r.isConfirmed() {
			c.finishTCPRendezvousNormal(t, r)
			return
		}
		if !waitTCPRendezvous(r.ctx, time.Second) {
			return
		}
	}
}

// finishTCPRendezvousNormal advances to the current preference after a
// normal-mode acknowledgement or the end of a superseded exit's cleanup.
func (c *Conn) finishTCPRendezvousNormal(t *directTCP, r *directTCPRun) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !t.run.CompareAndSwap(r, nil) || c.closed || c.connCtx.Err() != nil {
		return
	}
	if r.isConfirmed() {
		t.auto.restored = r.relayRendezvous.stableID
	}
	c.reconcileTCPRendezvousLocked()
}

func (c *Conn) tryTCPRendezvous(t *directTCP, r *directTCPRun, offer disco.TCPRendezvous) error {
	ar := r.relayRendezvous
	if ar.server && time.Until(time.UnixMilli(offer.StartUnixMilli)) < 250*time.Millisecond {
		return errors.New("TCP rendezvous offer expired")
	}
	local, public, err := c.findTCPRendezvousEndpoint(r.ctx, t.auto.allowLoopback)
	if err != nil {
		return fmt.Errorf("TCP STUN: %w", err)
	}
	cert, digest, err := tcpRendezvousCertificate()
	if err != nil {
		return err
	}
	mine := disco.TCPRendezvous{Answer: ar.server, Attempt: offer.Attempt, StartUnixMilli: offer.StartUnixMilli,
		Endpoint: public, CertSHA256: digest}
	if !ar.server {
		rand.Read(mine.Attempt[:])
		mine.StartUnixMilli = time.Now().Add(tcpRendezvousLead).UnixMilli()
	}
	start := time.UnixMilli(mine.StartUnixMilli)
	if time.Until(start) < 250*time.Millisecond {
		return errors.New("TCP rendezvous signaling window expired")
	}
	if err := c.sendTCPRendezvous(r, &mine); err != nil {
		return err
	}
	peer := offer
	if !ar.server {
		cutoff := time.NewTimer(time.Until(start) + 350*time.Millisecond)
		defer cutoff.Stop()
	waitAnswer:
		for {
			select {
			case <-r.ctx.Done():
				return r.ctx.Err()
			case <-cutoff.C:
				return errors.New("TCP rendezvous peer did not answer this attempt")
			case reply := <-ar.mailbox:
				if reply.Attempt == mine.Attempt && reply.StartUnixMilli == mine.StartUnixMilli {
					peer = reply
					break waitAnswer
				}
			}
		}
	}
	if !waitTCPRendezvous(r.ctx, time.Until(start)) {
		return r.ctx.Err()
	}
	raw, err := c.dialTCPRendezvous(r.ctx, local, peer.Endpoint)
	if err != nil {
		return fmt.Errorf("TCP simultaneous open: %w", err)
	}
	if !t.serveTLS(r, raw, ar.server, tcpRendezvousTLS(cert, peer.CertSHA256, ar.server), c.dlogf) {
		return errors.New("TCP rendezvous TLS or mode negotiation failed")
	}
	ar.status.Store(nil)
	return nil
}

func waitTCPRendezvous(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return ctx.Err() == nil
	}
}

func (c *Conn) dialTCPRendezvous(ctx context.Context, local, peer netip.AddrPort) (net.Conn, error) {
	if hook := c.directTCP.auto.testPunch; hook != nil {
		return hook(ctx, local, peer)
	}
	d, err := c.tcpRendezvousDialer(local)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, directTCPTimeout)
	defer cancel()
	for i := 0; i < 4; i++ {
		var conn net.Conn
		conn, err = d.DialContext(ctx, "tcp4", peer.String())
		if err == nil {
			return conn, nil
		}
		// An early SYN can be rejected before the other side starts. Try
		// the same tuple again within the same bounded rendezvous window.
		if ctx.Err() != nil || i == 3 || !waitTCPRendezvous(ctx, time.Duration(1<<i)*80*time.Millisecond) {
			break
		}
	}
	return nil, err
}

func (c *Conn) tcpRendezvousDialer(local netip.AddrPort) (netns.Dialer, error) {
	d := &net.Dialer{Timeout: directTCPTimeout, KeepAlive: directTCPKeepAlive,
		ControlContext: func(_ context.Context, _, _ string, c syscall.RawConn) error { return setTCPRendezvousReuse(c) }}
	if local.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(local)
	}
	d.SetMultipathTCP(false)
	ns := netns.FromDialer(c.logf, c.netMon, d)
	if netns.IsSOCKSDialer(ns) {
		return nil, errors.New("TCP rendezvous requires an unproxied underlay")
	}
	return ns, nil
}

func (c *Conn) findTCPRendezvousEndpoint(ctx context.Context, allowLoopback bool) (netip.AddrPort, netip.AddrPort, error) {
	addresses := tcpRendezvousReflectors(c.derpMapAtomic.Load(), allowLoopback)
	if len(addresses) == 0 {
		return netip.AddrPort{}, netip.AddrPort{}, errors.New("no TCP STUN reflector with a literal IPv4 address configured in the fork build or tailnet DERP map")
	}
	// Run independently bounded queries in parallel so a dead reflector
	// can't take up the responder's whole rendezvous window.
	type result struct {
		local, public netip.AddrPort
		err           error
	}
	results := make(chan result, len(addresses))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, addr := range addresses {
		go func() {
			local, public, err := c.reflectTCPRendezvous(ctx, addr, allowLoopback)
			results <- result{local, public, err}
		}()
	}
	var errs []error
	for range addresses {
		r := <-results
		if r.err == nil {
			return r.local, r.public, nil
		}
		errs = append(errs, r.err)
	}
	return netip.AddrPort{}, netip.AddrPort{}, errors.Join(errs...)
}

func (c *Conn) reflectTCPRendezvous(ctx context.Context, addr netip.AddrPort, allowLoopback bool) (local, public netip.AddrPort, err error) {
	d, err := c.tcpRendezvousDialer(netip.AddrPort{})
	if err != nil {
		return local, public, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp4", addr.String())
	if err != nil {
		return local, public, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	local = conn.LocalAddr().(*net.TCPAddr).AddrPort()
	tx := stun.NewTxID()
	if _, err = conn.Write(stun.Request(tx)); err != nil {
		return local, public, err
	}
	var buf [512]byte
	p, err := stun.ReadStreamPacket(conn, buf[:])
	if err != nil {
		return local, public, err
	}
	id, ap, err := stun.ParseResponse(p)
	if err != nil || id != tx || !validTCPRendezvousEndpoint(ap, allowLoopback) {
		return local, public, errors.New("reflector returned an invalid TCP endpoint")
	}
	return local, ap, nil
}

func tcpRendezvousCertificate() (tls.Certificate, [32]byte, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, [32]byte{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, sha256.Sum256(der), nil
}

func tcpRendezvousTLS(cert tls.Certificate, expected [32]byte, server bool) *tls.Config {
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13,
		NextProtos: []string{tcpRendezvousProtocol}, SessionTicketsDisabled: true,
		// There is no public CA/DNS name for a punched peer. Always verify
		// the exact ephemeral certificate pin from this peer's Disco attempt.
		InsecureSkipVerify: !server,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if cs.NegotiatedProtocol != tcpRendezvousProtocol || len(cs.PeerCertificates) != 1 || sha256.Sum256(cs.PeerCertificates[0].Raw) != expected {
				return errors.New("TCP rendezvous certificate pin or ALPN mismatch")
			}
			return nil
		},
	}
	if server {
		cfg.ClientAuth = tls.RequireAnyClientCert
	}
	return cfg
}
