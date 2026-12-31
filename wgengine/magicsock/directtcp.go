// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package magicsock

import (
	"bytes"
	"context"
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
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/device"
	"tailscale.com/envknob"
	"tailscale.com/feature/buildfeatures"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/nodecap"
	"tailscale.com/tstime/mono"
)

var debugDirectTCPConfig = envknob.RegisterString("TS_DEBUG_DIRECT_TCP_CONFIG")

const (
	directTCPProtocol      = "tailscale-direct-tcp/2"
	directTCPRelayProtocol = "tailscale-direct-tcp/4"
	directTCPServerName    = "direct-tcp.invalid"
	directTCPTimeout       = 5 * time.Second
	directTCPKeepAlive     = 30 * time.Second
	directTCPQueue         = 64
	directTCPMaxBatch      = 256 << 10
	receiveDirectTCPName   = "ReceiveDirectTCP"
)

var (
	errDirectTCPDisconnected = errors.New("direct TCP is not connected")
	errDirectTCPQueueFull    = errors.New("direct TCP send queue is full")
)

type directTCPConfig struct {
	Peer     tailcfg.StableNodeID `json:"peer"`
	Role     string               `json:"role"`
	Address  netip.AddrPort       `json:"address"`
	CertFile string               `json:"cert_file"`
	KeyFile  string               `json:"key_file"`
	PeerCert string               `json:"peer_cert_file"`
}

// directTCP is the transport shared by fixed-address and rendezvous modes.
// Its receiver belongs to one Bind.Open generation; enabling either mode
// doesn't rebind UDP. Conn.mu serializes replacement of runs.
type directTCP struct {
	cfg      directTCPConfig
	tls      *tls.Config
	via      *viaExit       // immutable after startup
	auto     *tcpRendezvous // immutable after startup; mutually exclusive with fixed-address config
	run      atomic.Pointer[directTCPRun]
	rx       atomic.Pointer[directTCPReceiver]
	txBytes  atomic.Uint64
	txFrames atomic.Uint64
	rxBytes  atomic.Uint64
	rxFrames atomic.Uint64
}

type directTCPMode byte

const (
	directTCPNormal directTCPMode = iota
	directTCPRequired
)

func (m directTCPMode) String() string {
	if m == directTCPRequired {
		return "tcp"
	}
	return "normal"
}

type directTCPRun struct {
	peer            *endpoint
	expiry          time.Time
	ctx             context.Context
	cancel          context.CancelFunc
	done            chan struct{}
	session         atomic.Pointer[directTCPSession]
	relayRendezvous *tcpRendezvousRun // nil for fixed-address configuration

	// The selected mode survives disconnects. Only the listener's acceptance
	// of a mode request or the dialer's receipt of its echo can change it.
	modeMu    sync.Mutex    // serializes negotiation with rendezvous run replacement
	mode      atomic.Uint32 // directTCPMode
	request   directTCPMode // dialer only, immutable after publication
	confirmed chan struct{} // closed by the dialer worker on the first acknowledgement
}

func (r *directTCPRun) selectedMode() directTCPMode { return directTCPMode(r.mode.Load()) }

type directTCPSession struct {
	run     *directTCPRun
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	tx      chan directTCPBatch
	viaExit bool         // multiplexed framing negotiated through TLS ALPN
	viaUDP  *net.UDPConn // set only on the relay
}

type directTCPBatch struct {
	data   []byte
	frames uint64
}

type directTCPPacket struct {
	session *directTCPSession
	data    []byte
	relay   *viaExitRelayID // nil for ordinary direct TCP
}

type directTCPReceiver struct {
	done    chan struct{}
	packets chan directTCPPacket
}

func loadDirectTCP() (*directTCP, error) {
	path := debugDirectTCPConfig()
	if path == "" {
		return nil, nil
	}
	if runtime.GOOS != "linux" || !buildfeatures.HasDebug {
		return nil, errors.New("direct TCP requires a Linux build with debug support")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var cfg directTCPConfig
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(json.RawMessage)); err != io.EOF {
		return nil, errors.New("expected exactly one direct TCP configuration object")
	}
	return newDirectTCP(cfg)
}

func newDirectTCP(cfg directTCPConfig) (*directTCP, error) {
	addr := cfg.Address.Addr().Unmap()
	if cfg.Peer == "" || (cfg.Role != "dial" && cfg.Role != "listen") || !addr.IsValid() ||
		cfg.Address.Port() == 0 || addr.IsMulticast() || tsaddr.IsTailscaleIP(addr) ||
		(cfg.Role == "dial" && addr.IsUnspecified()) {
		return nil, errors.New("direct TCP requires a peer stable ID, dial/listen role, and numeric underlay address with a nonzero port")
	}
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading local TLS identity: %w", err)
	}
	peerPEM, err := os.ReadFile(cfg.PeerCert)
	if err != nil {
		return nil, fmt.Errorf("loading peer TLS certificate: %w", err)
	}
	block, rest := pem.Decode(peerPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("expected one PEM peer TLS certificate")
	}
	peer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing peer TLS certificate: %w", err)
	}
	if bytes.Equal(peer.Raw, cert.Certificate[0]) {
		return nil, errors.New("local and peer TLS certificates must differ")
	}
	roots := x509.NewCertPool()
	roots.AddCert(peer)
	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{directTCPProtocol},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if (cs.NegotiatedProtocol != directTCPProtocol && cs.NegotiatedProtocol != directTCPRelayProtocol) || len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, peer.Raw) {
				return errors.New("unexpected direct TCP peer certificate or protocol")
			}
			return nil
		},
	}
	if cfg.Role == "dial" {
		tlsConfig.RootCAs = roots
		tlsConfig.ServerName = directTCPServerName
	} else {
		tlsConfig.ClientAuth = tls.RequireAndVerifyClientCert
		tlsConfig.ClientCAs = roots
		tlsConfig.SessionTicketsDisabled = true
	}
	return &directTCP{cfg: cfg, tls: tlsConfig}, nil
}

// DirectTCPStatus is the debug-only state of the configured direct TCP peer.
type DirectTCPStatus struct {
	Peer          tailcfg.StableNodeID `json:"peer,omitempty"`
	Role          string               `json:"role,omitempty"`
	Enabled       bool                 `json:"enabled"`
	Connected     bool                 `json:"connected"`
	Blocked       bool                 `json:"blocked"`
	Mode          string               `json:"mode"`
	RequestedMode string               `json:"requested_mode,omitempty"`
	Transport     string               `json:"transport,omitempty"`
	Detail        string               `json:"detail,omitempty"`
	Pending       bool                 `json:"pending"`
	TxBytes       uint64               `json:"tx_bytes"`
	TxFrames      uint64               `json:"tx_frames"`
	RxBytes       uint64               `json:"rx_bytes"`
	RxFrames      uint64               `json:"rx_frames"`
}

// DebugDirectTCPStatus returns the state and lifetime counters of direct TCP.
func (c *Conn) DebugDirectTCPStatus() DirectTCPStatus {
	t := c.directTCP
	status := DirectTCPStatus{Mode: directTCPNormal.String()}
	if t == nil {
		return status
	}
	status.Peer, status.Role = t.cfg.Peer, t.cfg.Role
	status.TxBytes, status.TxFrames = t.txBytes.Load(), t.txFrames.Load()
	status.RxBytes, status.RxFrames = t.rxBytes.Load(), t.rxFrames.Load()
	if t.auto != nil {
		status.Transport = "rendezvous"
		if detail := t.auto.status.Load(); detail != nil {
			status.Detail = *detail
		}
	} else {
		status.Transport = "fixed-address"
	}
	if r := t.run.Load(); r != nil {
		status.Enabled = true
		status.Blocked = r.ctx.Err() != nil
		status.Connected = !status.Blocked && r.session.Load() != nil
		status.Mode = r.selectedMode().String()
		if ar := r.relayRendezvous; ar != nil {
			status.Peer = ar.stableID
			status.Role = "dial"
			if ar.server {
				status.Role = "listen"
			}
			if detail := ar.status.Load(); detail != nil {
				status.Detail = *detail
			}
		}
		if status.Role == "dial" {
			status.RequestedMode = r.request.String()
			status.Pending = !status.Blocked && !r.isConfirmed()
		}
	}
	return status
}

// DebugSetDirectTCP arms or disarms the listener, or requests a mode from
// the dialer. A dialer request remains pending if waiting for its reply times out.
func (c *Conn) DebugSetDirectTCP(ctx context.Context, on bool) error {
	r, err := c.requestDirectTCPMode(on)
	if err != nil || r == nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*directTCPTimeout)
	defer cancel()
	select {
	case <-r.confirmed:
	case <-r.done:
	case <-ctx.Done():
	}
	select {
	case <-r.done:
		// A successful worker closes confirmed before it exits.
		if !r.isConfirmed() {
			return fmt.Errorf("direct TCP mode %s not confirmed: request stopped", r.request)
		}
	default:
	}
	if r.isConfirmed() {
		return nil
	}
	return fmt.Errorf("direct TCP mode %s not confirmed; check status for the pending request", r.request)
}

func (r *directTCPRun) isConfirmed() bool {
	select {
	case <-r.confirmed:
		return true
	default:
		return false
	}
}

func (c *Conn) requestDirectTCPMode(on bool) (*directTCPRun, error) {
	t := c.directTCP
	if t == nil {
		if !on {
			return nil, nil
		}
		return nil, errors.New("direct TCP is not configured")
	}
	if t.auto != nil {
		return nil, errors.New("debug direct-tcp on/off requires fixed-address configuration; use tailscale set for TCP rendezvous")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	old := t.run.Load()
	listener := t.cfg.Role == "listen"
	request := directTCPNormal
	if !listener && on {
		request = directTCPRequired
	}
	if listener && !on {
		if old != nil {
			old.stop()
			t.run.Store(nil)
		}
		return nil, nil
	}
	if old != nil && old.ctx.Err() == nil {
		if listener {
			return nil, nil
		}
		if old.request == request {
			return old, nil
		}
	}
	if c.closed || c.privateKey.IsZero() || !c.self.Valid() || c.usingCachedNetmap.Load() {
		return nil, errors.New("direct TCP requires an active node with a live network map")
	}
	if !c.directTCPPolicyAllowsLocked() {
		return nil, errors.New("direct TCP is not allowed by the node's HTTPS/DERP-only policy")
	}
	var node tailcfg.NodeView
	for _, n := range c.peersByID {
		if n.StableID() == t.cfg.Peer {
			node = n
			break
		}
	}
	if !directTCPPeerValid(node) {
		return nil, errors.New("configured direct TCP peer is unavailable or expired")
	}
	ep, ok := c.peerMap.endpointForNodeKey(node.Key())
	if !ok || ep.nodeID != node.ID() {
		return nil, errors.New("configured direct TCP peer has no active endpoint")
	}

	var ctx context.Context
	var cancel context.CancelFunc
	if expiry := node.KeyExpiry(); expiry.IsZero() {
		ctx, cancel = context.WithCancel(c.connCtx)
	} else {
		ctx, cancel = context.WithDeadline(c.connCtx, expiry)
	}
	var ln net.Listener
	var dial netns.Dialer
	if listener {
		if old != nil {
			old.stop() // release the old listener before binding its address
		}
		lc := netns.Listener(c.logf, c.netMon)
		lc.KeepAlive = directTCPKeepAlive
		var err error
		ln, err = lc.Listen(ctx, "tcp", t.cfg.Address.String())
		if err != nil {
			cancel()
			return nil, fmt.Errorf("direct TCP listen: %w", err)
		}
	} else {
		dial = netns.FromDialer(c.logf, c.netMon, &net.Dialer{KeepAlive: directTCPKeepAlive, Timeout: directTCPTimeout})
		if netns.IsSOCKSDialer(dial) {
			cancel()
			return nil, errors.New("direct TCP does not support a SOCKS underlay")
		}
	}
	r := &directTCPRun{peer: ep, expiry: node.KeyExpiry(), ctx: ctx, cancel: cancel, done: make(chan struct{}),
		request: request, confirmed: make(chan struct{})}
	if old != nil && !listener {
		// Replacing a dialer request opens a fresh TLS connection. Never
		// select normal routing just because the old connection closed.
		old.stop()
		r.mode.Store(old.mode.Load())
	}
	t.run.Store(r)
	go t.runConnections(r, ln, dial, c.dlogf)
	if listener {
		return nil, nil
	}
	return r, nil
}

func directTCPPeerValid(n tailcfg.NodeView) bool {
	return n.Valid() && !n.IsWireGuardOnly() && !n.Expired() && (n.KeyExpiry().IsZero() || time.Now().Before(n.KeyExpiry()))
}

func (c *Conn) directTCPPolicyAllowsLocked() bool {
	return !c.onlyTCP443.Load() && !c.self.HasCap(nodecap.OnlyTCP443)
}

// checkDirectTCPPeerLocked revokes the session but leaves the peer TCP-only
// until the operator explicitly turns it off. The caller holds Conn.mu.
func (c *Conn) checkDirectTCPPeerLocked() {
	if t := c.directTCP; t != nil {
		if t.auto != nil {
			c.reconcileTCPRendezvousLocked()
			return
		}
		if r := t.run.Load(); r != nil {
			n := c.peersByID[r.peer.nodeID]
			ep, _ := c.peerMap.endpointForNodeKey(r.peer.publicKey)
			if !c.self.Valid() || c.usingCachedNetmap.Load() || !c.directTCPPolicyAllowsLocked() ||
				!directTCPPeerValid(n) || n.StableID() != t.cfg.Peer || n.KeyExpiry() != r.expiry || ep != r.peer {
				r.stop()
			}
		}
	}
}

func (t *directTCP) stop() {
	if t != nil {
		if r := t.run.Load(); r != nil {
			if t.auto != nil {
				// Rendezvous workers may need Conn.mu to send a control message.
				r.cancel()
			} else {
				r.stop()
			}
		}
	}
}

func (r *directTCPRun) stop() {
	r.cancel()
	<-r.done
}

func (t *directTCP) runConnections(r *directTCPRun, ln net.Listener, dial netns.Dialer, logf func(string, ...any)) {
	defer close(r.done)
	defer r.cancel()
	if ln != nil {
		defer ln.Close()
		defer context.AfterFunc(r.ctx, func() { ln.Close() })()
		defer r.stopSession()
		for r.ctx.Err() == nil {
			raw, err := ln.Accept()
			if err != nil {
				if r.ctx.Err() == nil {
					logf("magicsock: direct TCP accept: %v", err)
				}
				return
			}
			t.serve(r, raw, true, logf)
		}
		return
	}

	backoff := time.Second
	for r.ctx.Err() == nil {
		raw, err := dial.DialContext(r.ctx, "tcp", t.cfg.Address.String())
		if err != nil {
			if r.ctx.Err() == nil {
				logf("magicsock: direct TCP dial: %v", err)
			}
		} else if t.serve(r, raw, false, logf) {
			if r.request == directTCPNormal {
				return
			}
			backoff = time.Second
		}
		timer := time.NewTimer(backoff)
		select {
		case <-r.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, 10*time.Second)
	}
}

func (t *directTCP) serve(r *directTCPRun, raw net.Conn, server bool, logf func(string, ...any)) bool {
	return t.serveTLS(r, raw, server, t.tls, logf)
}

func (t *directTCP) serveTLS(r *directTCPRun, raw net.Conn, server bool, cfg *tls.Config, logf func(string, ...any)) bool {
	handedOff := false
	defer func() {
		if !handedOff {
			raw.Close()
		}
	}()
	defer context.AfterFunc(r.ctx, func() { raw.Close() })()
	var secure *tls.Conn
	if server {
		secure = tls.Server(raw, cfg)
	} else {
		secure = tls.Client(raw, cfg)
	}
	hctx, cancel := context.WithTimeout(r.ctx, directTCPTimeout)
	err := secure.HandshakeContext(hctx)
	cancel()
	if err != nil {
		if r.ctx.Err() == nil {
			logf("magicsock: direct TCP handshake: %v", err)
		}
		return false
	}
	mode, err := r.negotiateMode(secure, server)
	if err != nil {
		if r.ctx.Err() == nil {
			logf("magicsock: direct TCP mode negotiation: %v", err)
		}
		return false
	}
	if ar := r.relayRendezvous; ar != nil {
		ar.status.Store(nil)
	}
	if mode == directTCPNormal {
		if !server {
			if r.relayRendezvous == nil {
				t.run.CompareAndSwap(r, nil)
			}
			close(r.confirmed)
		}
		return true // control-only connection; don't start WireGuard I/O
	}

	// The listener must keep accepting authenticated mode commands even if
	// the old data socket is half-open. Only the dialer waits for data I/O.
	s, err := t.startSession(r, raw, secure)
	if err != nil {
		logf("magicsock: direct TCP relay socket: %v", err)
		return false
	}
	handedOff = true
	if !server {
		if !r.isConfirmed() {
			close(r.confirmed)
		}
		<-s.done
	}
	return true
}

func (r *directTCPRun) stopSession() {
	if s := r.session.Load(); s != nil {
		s.cancel()
		<-s.done
	}
}

func (t *directTCP) startSession(r *directTCPRun, raw net.Conn, secure *tls.Conn) (*directTCPSession, error) {
	viaExit := secure.ConnectionState().NegotiatedProtocol == directTCPRelayProtocol
	var udp *net.UDPConn
	if viaExit && t.via != nil && t.via.cfg.Role == viaExitRelay {
		var err error
		udp, err = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(t.via.cfg.LocalPort)})
		if err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(r.ctx)
	s := &directTCPSession{run: r, ctx: ctx, cancel: cancel, done: make(chan struct{}), tx: make(chan directTCPBatch, directTCPQueue), viaExit: viaExit, viaUDP: udp}
	r.session.Store(s)
	go t.transfer(ctx, s, raw, secure)
	return s, nil
}

func (t *directTCP) transfer(ctx context.Context, s *directTCPSession, raw net.Conn, secure *tls.Conn) {
	defer close(s.done)
	if s.viaUDP != nil {
		udpDone := make(chan struct{})
		go func() {
			defer close(udpDone)
			t.via.readBridgeUDP(s)
		}()
		defer func() {
			s.viaUDP.Close()
			<-udpDone
		}()
	}
	stopClosing := context.AfterFunc(ctx, func() {
		raw.Close()
		if s.viaUDP != nil {
			s.viaUDP.Close()
		}
	})
	defer stopClosing()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer s.cancel() // unblock the reader on write failure
		t.write(ctx, secure, s.tx)
	}()
	defer func() {
		s.cancel()
		raw.Close() // unblock the writer before waiting
		<-writerDone
		s.run.session.CompareAndSwap(s, nil)
	}()

	for ctx.Err() == nil {
		pkt, relay, err := readDirectTCPWireFrame(secure, s.viaExit)
		if err != nil {
			return
		}
		if relay != nil && t.via != nil && t.via.cfg.Role == viaExitRelay {
			t.via.writeBridgeUDP(s, *relay, pkt)
			continue
		}
		if rx := t.rx.Load(); rx != nil {
			select {
			case rx.packets <- directTCPPacket{session: s, data: pkt, relay: relay}:
			case <-rx.done:
			case <-ctx.Done():
			}
		}
	}
}

// After mutual TLS, the dialer sends one mode byte and the listener echoes
// that byte after accepting the mode. NORMAL is a control-only connection;
// TCP is followed by framed WireGuard datagrams. Repeating either request is
// safe if the acknowledgement was lost. Disconnects don't change the mode.
func (r *directTCPRun) negotiateMode(c net.Conn, listener bool) (directTCPMode, error) {
	if err := c.SetDeadline(time.Now().Add(directTCPTimeout)); err != nil {
		return directTCPNormal, err
	}
	defer c.SetDeadline(time.Time{})
	if !listener {
		if err := writeDirectTCPMode(c, r.request); err != nil {
			return directTCPNormal, err
		}
	}
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return directTCPNormal, err
	}
	mode := directTCPMode(b[0])
	if mode != directTCPNormal && mode != directTCPRequired {
		return directTCPNormal, fmt.Errorf("unexpected direct TCP mode byte %d", mode)
	}
	if !listener && mode != r.request {
		return directTCPNormal, fmt.Errorf("direct TCP acknowledged %s, requested %s", mode, r.request)
	}
	if listener {
		r.stopSession() // only a valid, authenticated request can replace the data session
	}
	r.modeMu.Lock()
	if err := r.ctx.Err(); err != nil {
		r.modeMu.Unlock()
		return directTCPNormal, err
	}
	r.mode.Store(uint32(mode))
	r.modeMu.Unlock()
	if listener {
		if err := writeDirectTCPMode(c, mode); err != nil {
			return directTCPNormal, err
		}
	}
	return mode, nil
}

func writeDirectTCPMode(w io.Writer, mode directTCPMode) error {
	n, err := w.Write([]byte{byte(mode)})
	if err == nil && n != 1 {
		return io.ErrShortWrite
	}
	return err
}

func readDirectTCPFrame(r io.Reader) ([]byte, error) {
	p, _, err := readDirectTCPWireFrame(r, false)
	return p, err
}

func readDirectTCPWireFrame(r io.Reader, allowRelay bool) ([]byte, *viaExitRelayID, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, nil, err
	}
	var relay *viaExitRelayID
	if allowRelay && header == [2]byte{} {
		if _, err := io.ReadFull(r, header[:]); err != nil {
			return nil, nil, err
		}
		relay = new(viaExitRelayID)
		if _, err := io.ReadFull(r, relay[:]); err != nil {
			return nil, nil, err
		}
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n < device.MessageTransportSize || n > device.MaxMessageSize {
		return nil, nil, fmt.Errorf("invalid direct TCP frame length %d", n)
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return p, relay, err
}

func (s *directTCPSession) sendViaExitFrame(relay viaExitRelayID, p []byte) error {
	if !s.viaExit || s.run.session.Load() != s || s.ctx.Err() != nil {
		return errViaExitUnavailable
	}
	if len(p) < device.MessageTransportSize || len(p) > device.MaxMessageSize {
		return errors.New("invalid TCP relay frame length")
	}
	if len(s.tx) == cap(s.tx) {
		return errDirectTCPQueueFull
	}
	data := make([]byte, 4, 4+len(relay)+len(p))
	binary.BigEndian.PutUint16(data[2:], uint16(len(p)))
	data = append(data, relay[:]...)
	select {
	case s.tx <- directTCPBatch{data: append(data, p...)}:
		return nil
	default:
		return errDirectTCPQueueFull
	}
}

func (t *directTCP) write(ctx context.Context, c net.Conn, tx <-chan directTCPBatch) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case b := <-tx:
			if c.SetWriteDeadline(time.Now().Add(directTCPTimeout)) != nil {
				return
			}
			if n, err := c.Write(b.data); err != nil || n != len(b.data) {
				return
			}
			if b.frames != 0 { // relay frames have separate counters
				t.txBytes.Add(uint64(len(b.data)) - 2*b.frames)
				t.txFrames.Add(b.frames)
			}
		}
	}
}

func (c *Conn) directTCPRunForPeer(ep *endpoint) *directTCPRun {
	if t := c.directTCP; t != nil && ep != nil {
		if r := t.run.Load(); r != nil && r.peer.nodeID == ep.nodeID && r.peer.publicKey == ep.publicKey && r.selectedMode() == directTCPRequired {
			if ar := r.relayRendezvous; ar == nil || ar.stableID == ep.stableID {
				return r
			}
		}
	}
	return nil
}

func (r *directTCPRun) send(ep *endpoint, buffs [][]byte, offset int) error {
	s := r.session.Load()
	if r.ctx.Err() != nil || ep != r.peer || s == nil {
		return errDirectTCPDisconnected
	}
	if len(s.tx) == cap(s.tx) {
		return errDirectTCPQueueFull
	}
	var size int
	for _, b := range buffs {
		n := len(b) - offset
		if offset < 0 || n < device.MessageTransportSize || n > device.MaxMessageSize || size+2+n > directTCPMaxBatch {
			return errors.New("invalid direct TCP WireGuard batch size")
		}
		size += 2 + n
	}
	if size == 0 {
		return nil
	}
	data := make([]byte, 0, size)
	for _, b := range buffs {
		data = binary.BigEndian.AppendUint16(data, uint16(len(b)-offset))
		data = append(data, b[offset:]...)
	}
	select {
	case s.tx <- directTCPBatch{data: data, frames: uint64(len(buffs))}:
		return nil
	default:
		return errDirectTCPQueueFull
	}
}

func (t *directTCP) openReceiver(c *Conn) conn.ReceiveFunc {
	rx := &directTCPReceiver{done: make(chan struct{}), packets: make(chan directTCPPacket, directTCPQueue)}
	t.rx.Store(rx)
	return func(slab []byte, packets []conn.ReceivedPacket) (int, error) {
		for {
			select {
			case <-rx.done:
				return 0, net.ErrClosed
			case p := <-rx.packets:
				r := p.session.run
				if r.ctx.Err() != nil || t.run.Load() != r || r.session.Load() != p.session || t.rx.Load() != rx || len(p.data) > len(slab) {
					continue
				}
				ep, data := r.peer, p.data
				if p.relay != nil {
					ep, data = c.receiveViaExitTCP(p.session, *p.relay, p.data)
					if ep == nil {
						continue
					}
				} else {
					if c.viaExitRejectIngress(ep, epAddr{}, data) {
						continue
					}
					t.rxBytes.Add(uint64(len(data)))
					t.rxFrames.Add(1)
				}
				copy(slab, data)
				packets[0] = conn.ReceivedPacket{Size: len(data), Endpoint: ep}
				ep.noteRecvActivity(epAddr{}, mono.Now())
				return 1, nil
			}
		}
	}
}

func (t *directTCP) closeReceiver() {
	if rx := t.rx.Swap(nil); rx != nil {
		close(rx.done)
	}
}
