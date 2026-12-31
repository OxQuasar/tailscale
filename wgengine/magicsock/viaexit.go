// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/neterror"
	"tailscale.com/net/packet"
	udprelay "tailscale.com/net/udprelay/endpoint"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/tstime/mono"
	"tailscale.com/types/key"
)

var debugViaExitConfig = envknob.RegisterString("TS_DEBUG_TAILNET_VIA_EXIT_CONFIG")

const (
	viaExitClient = "client"
	viaExitTarget = "target"
	viaExitRelay  = "relay"

	viaExitProbeRetry    = 3 * time.Second
	viaExitProbeInterval = 30 * time.Second
	viaExitProbeValidFor = 45 * time.Second
)

var errViaExitUnavailable = errors.New("pinned exit relay path unavailable")

type viaExitConfig struct {
	Role      string               `json:"role"`
	Peer      tailcfg.StableNodeID `json:"peer"`                 // other endpoint, or UDP endpoint on the relay
	Relay     tailcfg.StableNodeID `json:"relay,omitempty"`      // required at both endpoints
	Address   netip.AddrPort       `json:"address"`              // relay UDP endpoint advertised to clients
	LocalPort uint16               `json:"local_port,omitempty"` // udp relay listen port, relay role only
}

// viaExit pins one pair, independently from the stock preferred endpoint.
// Conn.mu protects publication and revocation of a run. The relay manager
// publishes the current allocation and readiness without changing bestAddr.
type viaExit struct {
	cfg    viaExitConfig
	run    atomic.Pointer[viaExitRun]
	exitID atomic.Pointer[tailcfg.StableNodeID]

	indexMu sync.Mutex
	indices map[uint32]mono.Time // outgoing handshake sender indices for the configured peer
}

type viaExitRun struct {
	peer        *endpoint
	relayKey    key.NodePublic // clients only
	clientKey   key.NodePublic // relay's configured TLS client
	clientDisco key.DiscoPublic
	peerDisco   key.DiscoPublic
	peerExpiry  time.Time
	otherExpiry time.Time
	blocked     atomic.Bool
	allocation  atomic.Pointer[viaExitAllocation] // committed data path, or on Sammy the live server allocation
	pending     atomic.Pointer[viaExitAllocation] // candidate used for Disco until confirmed
	forwarded   atomic.Uint64
}

// The VNI in UDP frames is local to a server. TCP frames additionally identify
// the allocation's server instance and Lamport counter, so a reused VNI cannot
// match either a stale bridge or a stale endpoint confirmation.
type viaExitRelayID [key.DiscoPublicRawLen + 8]byte

type viaExitAllocation struct {
	vni          packet.VirtualNetworkID
	server       key.DiscoPublic
	lamport      uint64
	id           viaExitRelayID
	boundSession *directTCPSession                  // client only; a new bridge socket needs a new bind
	probedAt     mono.Time                          // endpoints only; relay just records an allocation
	withLive     func(port uint16, use func()) bool // relay only, tied to the local server instance
}

func (r *viaExitRun) readyAllocation(now mono.Time) *viaExitAllocation {
	// UDP data carries only the VNI. Pause instead of treating an old
	// confirmation as proof for a new instance reusing the same VNI.
	pending := r.pending.Load()
	a := r.allocation.Load()
	if a == nil || a.probedAt.IsZero() || now.Sub(a.probedAt) >= viaExitProbeValidFor ||
		(pending != nil && pending.vni == a.vni && pending.id != a.id) {
		return nil
	}
	return a
}

func loadViaExit(tcp *directTCP) (*viaExit, error) {
	path := debugViaExitConfig()
	if path == "" {
		return nil, nil
	}
	if runtime.GOOS != "linux" || !hasUDPTransport || !buildfeatures.HasDebug || !buildfeatures.HasNATTraversal {
		return nil, errors.New("tailnet via exit requires Linux, UDP, debug and relay client support")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cfg viaExitConfig
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("expected exactly one tailnet via exit configuration object")
	}
	if cfg.Peer == "" || !cfg.Address.IsValid() || cfg.Address.Port() == 0 || cfg.Address.Addr().IsUnspecified() || cfg.Address.Addr().IsMulticast() || cfg.Address.Addr().Is4In6() {
		return nil, errors.New("tailnet via exit requires a peer and a numeric relay UDP address")
	}
	switch cfg.Role {
	case viaExitClient:
		if tcp == nil || tcp.cfg.Role != "dial" || cfg.Relay != tcp.cfg.Peer || cfg.Peer == cfg.Relay || cfg.LocalPort != 0 {
			return nil, errors.New("tailnet via exit client must dial its configured relay over direct TCP")
		}
	case viaExitTarget:
		if cfg.Relay == "" || cfg.Peer == cfg.Relay || cfg.LocalPort != 0 {
			return nil, errors.New("tailnet via exit target requires a distinct relay ID")
		}
	case viaExitRelay:
		if tcp == nil || tcp.cfg.Role != "listen" || tcp.cfg.Peer == cfg.Peer || cfg.Relay != "" || cfg.LocalPort == 0 || !buildfeatures.HasRelayServer {
			return nil, errors.New("tailnet via exit relay requires a direct TCP listener and a local Peer Relay port")
		}
	default:
		return nil, errors.New("expected tailnet via exit role client, target or relay")
	}
	return &viaExit{cfg: cfg}, nil
}

// SetViaExitSelected records the current exit node preference. A run with a
// different exit keeps its pin (no bypass), but is blocked until reset.
func (c *Conn) SetViaExitSelected(id tailcfg.StableNodeID) {
	if v := c.viaExit; v != nil && v.cfg.Role == viaExitClient {
		c.mu.Lock()
		defer c.mu.Unlock()
		v.exitID.Store(&id)
		c.checkViaExitLocked()
	}
}

func (v *viaExit) selected() bool {
	id := v.exitID.Load()
	return id != nil && *id == v.cfg.Relay
}

// DebugSetViaExit arms the one configured circuit. Pending pins block sends to
// the enrolled peer rather than using its direct or DERP path.
func (c *Conn) DebugSetViaExit(on bool) error {
	v := c.viaExit
	if v == nil {
		if !on {
			return nil
		}
		return errors.New("tailnet via exit is not configured")
	}
	c.mu.Lock()
	if !on {
		if old := v.run.Swap(nil); old != nil {
			old.blocked.Store(true)
		}
		c.mu.Unlock()
		return nil
	}
	if old := v.run.Load(); old != nil {
		c.mu.Unlock()
		if !old.usable() {
			return errors.New("tailnet via exit requires off before rearming a revoked circuit")
		}
		return nil
	}
	r, err := c.newViaExitRunLocked(v)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	v.run.Store(r)
	c.mu.Unlock()
	if v.cfg.Role == viaExitClient {
		go c.refreshViaExit(r)
	}
	return nil
}

// Reuse the stock control-plane allocation and both authenticated bind probes
// after inactivity or a TCP reconnect. Never switch the user's data route.
func (c *Conn) refreshViaExit(r *viaExitRun) {
	v := c.viaExit
	tick := time.NewTicker(viaExitProbeRetry)
	defer tick.Stop()
	var previous *directTCPSession
	for v.run.Load() == r && r.usable() && c.connCtx.Err() == nil {
		s := v.tcpSession(c.directTCP)
		if previous != nil && previous != s {
			c.relayManager.stopWork(r.peer)
		}
		previous = s
		if s != nil {
			now := mono.Now()
			a := r.readyAllocation(now)
			if a == nil || a.boundSession != s || now.Sub(a.probedAt) >= viaExitProbeInterval {
				c.relayManager.startViaExitRelayDiscovery(r)
			}
		}
		select {
		case <-c.connCtx.Done():
			return
		case <-tick.C:
		}
	}
}

func (c *Conn) viaExitNodeLocked(id tailcfg.StableNodeID) tailcfg.NodeView {
	for _, n := range c.peersByID {
		if n.StableID() == id {
			return n
		}
	}
	return tailcfg.NodeView{}
}

func (c *Conn) newViaExitRunLocked(v *viaExit) (*viaExitRun, error) {
	if c.closed || c.privateKey.IsZero() || !c.self.Valid() || c.usingCachedNetmap.Load() || !c.directTCPPolicyAllowsLocked() {
		return nil, errors.New("tailnet via exit requires a live authorized node")
	}
	peer := c.viaExitNodeLocked(v.cfg.Peer)
	if !directTCPPeerValid(peer) || peer.DiscoKey().IsLowOrder() {
		return nil, errors.New("invalid circuit peer")
	}
	ep, ok := c.peerMap.endpointForNodeKey(peer.Key())
	if !ok || ep.nodeID != peer.ID() {
		return nil, errors.New("circuit peer has no endpoint")
	}
	r := &viaExitRun{peer: ep, peerDisco: peer.DiscoKey(), peerExpiry: peer.KeyExpiry()}
	if v.cfg.Role == viaExitRelay {
		client := c.viaExitNodeLocked(c.directTCP.cfg.Peer)
		if !directTCPPeerValid(client) || client.DiscoKey().IsLowOrder() || c.self.HasCap(nodecap.DisableRelayServer) ||
			!nodeHasCap(c.filt, client, c.self, peercap.Relay) {
			return nil, errors.New("TCP client is not permitted to use this peer relay")
		}
		r.clientKey, r.clientDisco, r.otherExpiry = client.Key(), client.DiscoKey(), client.KeyExpiry()
	} else {
		relay := c.viaExitNodeLocked(v.cfg.Relay)
		if !directTCPPeerValid(relay) || c.self.HasCap(nodecap.DisableRelayClient) || !nodeHasCap(c.filt, relay, c.self, peercap.RelayTarget) {
			return nil, errors.New("exit is not an authorized peer relay")
		}
		r.relayKey, r.otherExpiry = relay.Key(), relay.KeyExpiry()
		if v.cfg.Role == viaExitClient && (!v.selected() || v.tcpSession(c.directTCP) == nil) {
			return nil, errors.New("select this exit node and connect direct TCP first")
		}
	}
	return r, nil
}

func (c *Conn) blockViaExitLocked() {
	if v := c.viaExit; v != nil {
		if r := v.run.Load(); r != nil {
			r.blocked.Store(true)
		}
	}
}

func (c *Conn) checkViaExitLocked() {
	v := c.viaExit
	if v == nil {
		return
	}
	r := v.run.Load()
	if r == nil || r.blocked.Load() {
		return
	}
	peer := c.peersByID[r.peer.nodeID]
	ep, _ := c.peerMap.endpointForNodeKey(r.peer.publicKey)
	if !c.self.Valid() || c.privateKey.IsZero() || c.usingCachedNetmap.Load() || !c.directTCPPolicyAllowsLocked() ||
		!directTCPPeerValid(peer) || ep != r.peer || peer.StableID() != v.cfg.Peer || peer.DiscoKey() != r.peerDisco || !peer.KeyExpiry().Equal(r.peerExpiry) {
		r.blocked.Store(true)
		return
	}
	if v.cfg.Role == viaExitRelay {
		client := c.viaExitNodeLocked(c.directTCP.cfg.Peer)
		if !directTCPPeerValid(client) || client.Key() != r.clientKey || client.DiscoKey() != r.clientDisco || !client.KeyExpiry().Equal(r.otherExpiry) ||
			c.self.HasCap(nodecap.DisableRelayServer) || !nodeHasCap(c.filt, client, c.self, peercap.Relay) {
			r.blocked.Store(true)
		}
	} else {
		relay := c.viaExitNodeLocked(v.cfg.Relay)
		if !directTCPPeerValid(relay) || relay.Key() != r.relayKey || !relay.KeyExpiry().Equal(r.otherExpiry) ||
			c.self.HasCap(nodecap.DisableRelayClient) || !nodeHasCap(c.filt, relay, c.self, peercap.RelayTarget) || (v.cfg.Role == viaExitClient && !v.selected()) {
			r.blocked.Store(true)
		}
	}
}

func (r *viaExitRun) usable() bool {
	if r == nil || r.blocked.Load() {
		return false
	}
	now := time.Now()
	return (r.peerExpiry.IsZero() || now.Before(r.peerExpiry)) && (r.otherExpiry.IsZero() || now.Before(r.otherExpiry))
}

func (v *viaExit) tcpSession(t *directTCP) *directTCPSession {
	if t == nil {
		return nil
	}
	if r := t.run.Load(); r != nil && r.ctx.Err() == nil && r.selectedMode() == directTCPRequired {
		if s := r.session.Load(); s != nil && s.viaExit && s.ctx.Err() == nil {
			return s
		}
	}
	return nil
}

// ViaExitStatus is the current opt-in and its allocation status, not a peer's
// normal preferred transport.
type ViaExitStatus struct {
	Role      string `json:"role,omitempty"`
	Enabled   bool   `json:"enabled"`
	Ready     bool   `json:"ready"`
	Blocked   bool   `json:"blocked"`
	VNI       uint32 `json:"vni,omitempty"`
	Forwarded uint64 `json:"forwarded_frames"`
}

func (c *Conn) DebugViaExitStatus() ViaExitStatus {
	var st ViaExitStatus
	if v := c.viaExit; v != nil {
		st.Role = v.cfg.Role
		if r := v.run.Load(); r != nil {
			st.Enabled, st.Blocked, st.Forwarded = true, !r.usable(), r.forwarded.Load()
			if a := r.allocation.Load(); a != nil {
				st.VNI = a.vni.Get()
				s := v.tcpSession(c.directTCP)
				switch v.cfg.Role {
				case viaExitClient:
					st.Ready = !st.Blocked && s != nil && a.boundSession == s && r.readyAllocation(mono.Now()) == a
				case viaExitTarget:
					st.Ready = !st.Blocked && r.readyAllocation(mono.Now()) == a
				case viaExitRelay:
					st.Ready = !st.Blocked && s != nil && s.viaUDP != nil && a.withLive(v.cfg.LocalPort, func() {})
				}
			}
		}
	}
	return st
}

func (c *Conn) viaExitPin(ep *endpoint) *viaExitRun {
	if v := c.viaExit; v != nil && v.cfg.Role != viaExitRelay && ep != nil {
		if r := v.run.Load(); r != nil && (r.peer.nodeID == ep.nodeID || ep.stableID == v.cfg.Peer) {
			return r
		}
	}
	return nil
}

func (c *Conn) sendViaExit(r *viaExitRun, ep *endpoint, flow int, buffs [][]byte, offset int) error {
	a := r.readyAllocation(mono.Now())
	if !r.usable() || r.peer != ep || a == nil {
		return errViaExitUnavailable
	}
	v := c.viaExit
	if v.cfg.Role == viaExitTarget {
		_, err := c.sendUDPBatch(flow, epAddr{ap: v.cfg.Address, vni: a.vni}, buffs, offset)
		return err
	}
	s := v.tcpSession(c.directTCP)
	if s == nil || a.boundSession != s {
		return errViaExitUnavailable
	}
	gh := packet.GeneveHeader{Protocol: packet.GeneveProtocolWireGuard, VNI: a.vni}
	for _, b := range buffs {
		if offset < 0 || offset > len(b) {
			return errors.New("invalid relay packet offset")
		}
		p := make([]byte, packet.GeneveFixedHeaderLength, packet.GeneveFixedHeaderLength+len(b)-offset)
		if err := gh.Encode(p); err != nil {
			return err
		}
		if err := s.sendViaExitFrame(a.id, append(p, b[offset:]...)); err != nil {
			return err
		}
	}
	return nil
}

// noteViaExitAllocationLocked is called after the stock relay server granted
// an allocation. It permits only the configured TLS client and UDP target.
func (c *Conn) noteViaExitAllocationLocked(resp UDPRelayAllocResp) {
	v := c.viaExit
	if v == nil || v.cfg.Role != viaExitRelay || resp.Message == nil || resp.WithLiveAllocation == nil {
		return
	}
	r := v.run.Load()
	if !r.usable() || resp.ReqRxFromNodeKey != r.clientKey || resp.ReqRxFromDiscoKey != r.clientDisco {
		return
	}
	se := resp.Message.UDPRelayEndpoint
	want := key.NewSortedPairOfDiscoPublic(r.clientDisco, r.peerDisco)
	if !want.Equal(key.NewSortedPairOfDiscoPublic(se.ClientDisco[0], se.ClientDisco[1])) || !slices.Contains(se.AddrPorts, v.cfg.Address) {
		return
	}
	a := newViaExitAllocation(se.VNI, se.ServerDisco, se.LamportID)
	if a == nil || a.olderThan(r.allocation.Load()) {
		return
	}
	a.withLive = resp.WithLiveAllocation
	// A reply published by a retired server may arrive after its successor.
	// Never let it replace the allocation already admitted to the bridge.
	a.withLive(v.cfg.LocalPort, func() { r.allocation.Store(a) })
}

func newViaExitAllocation(n uint32, server key.DiscoPublic, lamport uint64) *viaExitAllocation {
	if n == 0 || n >= 1<<24 {
		return nil
	}
	a := &viaExitAllocation{server: server, lamport: lamport}
	server.AppendTo(a.id[:0])
	binary.BigEndian.PutUint64(a.id[key.DiscoPublicRawLen:], lamport)
	a.vni.Set(n)
	return a
}

func (a *viaExitAllocation) olderThan(b *viaExitAllocation) bool {
	// Lamport counters are ordered only within a server instance.
	return b != nil && a.server == b.server && a.lamport < b.lamport
}

func (c *Conn) viaExitConsiderRelay(e *newRelayServerEndpointEvent) (*viaExitRun, bool) {
	v := c.viaExit
	ep := e.wlb.ep
	r := c.viaExitPin(ep)
	if !e.viaExitInvitation && e.wlb.viaExitRun == nil {
		return nil, r == nil // don't overwrite a pinned pair's bind with stock work
	}
	if !r.usable() || r.peer != ep || !slices.Contains(e.se.AddrPorts, v.cfg.Address) {
		return nil, false
	}
	switch v.cfg.Role {
	case viaExitClient:
		if e.viaExitInvitation || e.wlb.viaExitRun != r || e.server.nodeKey != r.relayKey {
			return nil, false
		}
	case viaExitTarget:
		if !e.viaExitInvitation || e.server.isValid() {
			return nil, false
		}
	}
	e.se.AddrPorts = []netip.AddrPort{v.cfg.Address}
	return r, true
}

// beginViaExitRelayBind returns a completion hook bound to exactly this
// allocation and TCP session. The relay manager calls it on authenticated pong.
func (c *Conn) beginViaExitRelayBind(r *viaExitRun, se udprelay.ServerEndpoint) func(netip.AddrPort) {
	if !r.usable() || c.viaExit.run.Load() != r {
		return nil
	}
	a := newViaExitAllocation(se.VNI, se.ServerDisco, se.LamportID)
	if a == nil || a.olderThan(r.allocation.Load()) || a.olderThan(r.pending.Load()) {
		return nil
	}
	v := c.viaExit
	if v.cfg.Role == viaExitClient {
		a.boundSession = v.tcpSession(c.directTCP)
		if a.boundSession == nil {
			return nil
		}
	}
	r.pending.Store(a)
	return func(addr netip.AddrPort) {
		// The relay run loop owns both endpoint-side stores. Commit only the
		// current candidate; a failed or delayed bind leaves the old path alone.
		if addr == v.cfg.Address && v.run.Load() == r && r.usable() && r.pending.Load() == a &&
			(a.boundSession == nil || a.boundSession == v.tcpSession(c.directTCP)) {
			n := *a
			n.probedAt = mono.Now()
			r.allocation.Store(&n)
			r.pending.Store(nil)
		}
	}
}

func (r *viaExitRun) discoAllocation(vni packet.VirtualNetworkID, s *directTCPSession, id *viaExitRelayID) *viaExitAllocation {
	for _, a := range [2]*viaExitAllocation{r.pending.Load(), r.allocation.Load()} {
		if a != nil && a.vni == vni && a.boundSession == s && (id == nil || a.id == *id) {
			return a
		}
	}
	return nil
}

func (c *Conn) viaExitProbePath(src epAddr, sender key.DiscoPublic, viaTCP bool) (*viaExitRun, *viaExitAllocation) {
	v := c.viaExit
	if v == nil || v.cfg.Role == viaExitRelay || src.ap != v.cfg.Address || !src.vni.IsSet() || viaTCP != (v.cfg.Role == viaExitClient) {
		return nil, nil
	}
	r := v.run.Load()
	if !r.usable() || sender != r.peerDisco {
		return nil, nil
	}
	var s *directTCPSession
	if viaTCP {
		s = v.tcpSession(c.directTCP)
		if s == nil {
			return nil, nil
		}
	}
	return r, r.discoAllocation(src.vni, s, nil)
}

// Pilot bind and probe work explicitly names its allocation. Never select a
// TCP transport just because an ordinary UDP relay packet has the same VNI.
func (c *Conn) sendViaExitDisco(r *viaExitRun, a *viaExitAllocation, dst epAddr, dstDisco key.DiscoPublic, m disco.Message) {
	v := c.viaExit
	if a == nil || !r.usable() || v.run.Load() != r || dst.ap != v.cfg.Address || dst.vni != a.vni {
		return
	}
	var send func([]byte) error
	if s := a.boundSession; s != nil {
		send = func(p []byte) error {
			if v.run.Load() != r || !r.usable() || v.tcpSession(c.directTCP) != s || r.discoAllocation(dst.vni, s, &a.id) == nil {
				return errViaExitUnavailable
			}
			return s.sendViaExitFrame(a.id, p)
		}
	}
	c.sendDiscoMessageOn(dst, key.NodePublic{}, dstDisco, m, discoVerboseLog, send)
}

func viaExitFrameMatches(a *viaExitAllocation, p []byte) (packet.GeneveHeader, bool) {
	var g packet.GeneveHeader
	if a == nil || g.Decode(p) != nil || g.Version != 0 || g.VNI != a.vni || len(p) <= packet.GeneveFixedHeaderLength {
		return g, false
	}
	if g.Protocol == packet.GeneveProtocolDisco {
		return g, disco.LooksLikeDiscoWrapper(p[packet.GeneveFixedHeaderLength:])
	}
	return g, !g.Control && g.Protocol == packet.GeneveProtocolWireGuard && len(p)-packet.GeneveFixedHeaderLength >= device.MessageTransportSize
}

func (c *Conn) receiveViaExitTCP(s *directTCPSession, id viaExitRelayID, p []byte) (*endpoint, []byte) {
	v := c.viaExit
	if v == nil || v.cfg.Role != viaExitClient || s != v.tcpSession(c.directTCP) {
		return nil, nil
	}
	r := v.run.Load()
	if !r.usable() {
		return nil, nil
	}
	var g packet.GeneveHeader
	if g.Decode(p) != nil || g.Version != 0 || len(p) <= packet.GeneveFixedHeaderLength {
		return nil, nil
	}
	data := p[packet.GeneveFixedHeaderLength:]
	if g.Protocol == packet.GeneveProtocolDisco && disco.LooksLikeDiscoWrapper(data) && r.discoAllocation(g.VNI, s, &id) != nil {
		src := epAddr{ap: v.cfg.Address, vni: g.VNI}
		c.handleDiscoMessage(data, src, g.Control, key.NodePublic{}, discoRXPathViaExit)
	} else if a := r.readyAllocation(mono.Now()); g.Protocol == packet.GeneveProtocolWireGuard && !g.Control &&
		len(data) >= device.MessageTransportSize && a != nil && a.vni == g.VNI && a.id == id && a.boundSession == s {
		return r.peer, data
	}
	return nil, nil
}

func (v *viaExit) withBridgeFrame(s *directTCPSession, p []byte, id *viaExitRelayID, forward func(viaExitRelayID) bool) {
	r := v.run.Load()
	if !r.usable() || s.run.peer.publicKey != r.clientKey || s.run.session.Load() != s || s.run.ctx.Err() != nil || s.viaUDP == nil {
		return
	}
	a := r.allocation.Load()
	if _, ok := viaExitFrameMatches(a, p); !ok || (id != nil && a.id != *id) {
		return
	}
	a.withLive(v.cfg.LocalPort, func() {
		if forward(a.id) {
			r.forwarded.Add(1)
		}
	})
}

func (v *viaExit) writeBridgeUDP(s *directTCPSession, id viaExitRelayID, p []byte) {
	v.withBridgeFrame(s, p, &id, func(viaExitRelayID) bool {
		if s.viaUDP.SetWriteDeadline(time.Now().Add(time.Second)) != nil {
			return false
		}
		_, err := s.viaUDP.Write(p)
		return err == nil
	})
}

func (v *viaExit) readBridgeUDP(s *directTCPSession) {
	defer s.cancel() // unexpected bridge read failure requires a fresh socket
	buf := make([]byte, device.MaxMessageSize+1)
	for {
		n, err := s.viaUDP.Read(buf)
		if err != nil {
			// A connected UDP socket may receive an ICMP error before the
			// local relay service has started; allow a later bind to retry.
			if neterror.UDPPortUnreachable(err) {
				continue
			}
			return
		}
		p := buf[:n]
		v.withBridgeFrame(s, p, nil, func(id viaExitRelayID) bool { return s.sendViaExitFrame(id, p) == nil })
	}
}

// Track the public WireGuard sender indices before a circuit is armed as well
// as while it is active. An incoming transport datagram from an unknown UDP
// address has no authenticated endpoint yet; its receiver index nevertheless
// identifies sessions for which the enrolled peer must use the relay. This is
// only a drop rule, never an authentication or endpoint-learning decision.
func (c *Conn) noteViaExitWGSend(ep *endpoint, batch [][]byte, offset int) {
	v := c.viaExit
	if v == nil || v.cfg.Role == viaExitRelay || ep.stableID != v.cfg.Peer || offset < 0 {
		return
	}
	for _, b := range batch {
		if len(b)-offset < 8 {
			continue
		}
		p := b[offset:]
		if !looksLikeHandshakeMsg(p) { // unlike the full type word, admits retry flags
			continue
		}
		now := mono.Now()
		v.indexMu.Lock()
		for index, until := range v.indices {
			if now.After(until) {
				delete(v.indices, index)
			}
		}
		if v.indices == nil {
			v.indices = make(map[uint32]mono.Time)
		}
		// Allow time for the handshake response as well as the session lifetime.
		v.indices[binary.LittleEndian.Uint32(p[4:8])] = now.Add(device.RejectAfterTime + time.Minute)
		v.indexMu.Unlock()
	}
}

func (c *Conn) viaExitRejectIngress(ep *endpoint, src epAddr, p []byte) bool {
	v := c.viaExit
	if v == nil || v.cfg.Role == viaExitRelay {
		return false
	}
	r := v.run.Load()
	if r == nil {
		return false
	}
	if c.viaExitPin(ep) == nil {
		if len(p) < 8 || p[0] != device.MessageTransportType {
			return false
		}
		v.indexMu.Lock()
		until := v.indices[binary.LittleEndian.Uint32(p[4:8])]
		v.indexMu.Unlock()
		if !mono.Now().Before(until) {
			return false
		}
	}
	return !c.viaExitAcceptUDP(r, src)
}

func (c *Conn) viaExitAcceptUDP(r *viaExitRun, src epAddr) bool {
	if !r.usable() || c.viaExit.cfg.Role != viaExitTarget || src.ap != c.viaExit.cfg.Address {
		return false
	}
	a := r.readyAllocation(mono.Now())
	return a != nil && a.vni == src.vni
}

func (c *Conn) viaExitPeerRelayCandidate(wlb endpointWithLastBest, n key.NodePublic) bool {
	pin := c.viaExitPin(wlb.ep)
	if wlb.viaExitRun == nil {
		return pin == nil
	}
	return pin == wlb.viaExitRun && pin.usable() && pin.peer == wlb.ep && c.viaExit.cfg.Role == viaExitClient && n == pin.relayKey
}
