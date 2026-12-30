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
	directTCPProtocol    = "tailscale-direct-tcp/1"
	directTCPServerName  = "direct-tcp.invalid"
	directTCPTimeout     = 5 * time.Second
	directTCPKeepAlive   = 30 * time.Second
	directTCPQueue       = 64
	directTCPMaxBatch    = 256 << 10
	receiveDirectTCPName = "ReceiveDirectTCP"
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

// directTCP is allocated only when explicitly configured. Its receiver belongs
// to a single Bind.Open generation; enabling the transport doesn't rebind UDP.
// Conn.mu serializes changes to run. Workers never acquire Conn.mu.
type directTCP struct {
	cfg      directTCPConfig
	tls      *tls.Config
	run      atomic.Pointer[directTCPRun]
	rx       atomic.Pointer[directTCPReceiver]
	txBytes  atomic.Uint64
	txFrames atomic.Uint64
	rxBytes  atomic.Uint64
	rxFrames atomic.Uint64
}

type directTCPRun struct {
	peer    *endpoint
	expiry  time.Time
	ctx     context.Context
	cancel  context.CancelFunc
	done    chan struct{}
	session atomic.Pointer[directTCPSession]
}

type directTCPSession struct {
	run *directTCPRun
	tx  chan directTCPBatch
}

type directTCPBatch struct {
	data   []byte
	frames uint64
}

type directTCPPacket struct {
	session *directTCPSession
	data    []byte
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
			if cs.NegotiatedProtocol != directTCPProtocol || len(cs.PeerCertificates) == 0 || !bytes.Equal(cs.PeerCertificates[0].Raw, peer.Raw) {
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
	Peer      tailcfg.StableNodeID `json:"peer,omitempty"`
	Role      string               `json:"role,omitempty"`
	Enabled   bool                 `json:"enabled"`
	Connected bool                 `json:"connected"`
	Blocked   bool                 `json:"blocked"` // explicit off/on needed after peer or key invalidation
	TxBytes   uint64               `json:"tx_bytes"`
	TxFrames  uint64               `json:"tx_frames"`
	RxBytes   uint64               `json:"rx_bytes"`
	RxFrames  uint64               `json:"rx_frames"`
}

// DebugDirectTCPStatus returns the state and lifetime counters of direct TCP.
func (c *Conn) DebugDirectTCPStatus() DirectTCPStatus {
	t := c.directTCP
	if t == nil {
		return DirectTCPStatus{}
	}
	status := DirectTCPStatus{Peer: t.cfg.Peer, Role: t.cfg.Role,
		TxBytes: t.txBytes.Load(), TxFrames: t.txFrames.Load(), RxBytes: t.rxBytes.Load(), RxFrames: t.rxFrames.Load()}
	if r := t.run.Load(); r != nil {
		status.Enabled = true
		status.Blocked = r.ctx.Err() != nil
		status.Connected = !status.Blocked && r.session.Load() != nil
	}
	return status
}

// DebugSetDirectTCP switches the configured peer to or from TCP-only sends.
func (c *Conn) DebugSetDirectTCP(on bool) error {
	t := c.directTCP
	if t == nil {
		if !on {
			return nil
		}
		return errors.New("direct TCP is not configured (set TS_DEBUG_DIRECT_TCP_CONFIG before daemon start)")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !on {
		if r := t.run.Load(); r != nil {
			r.stop()
			t.run.Store(nil)
		}
		return nil
	}
	if r := t.run.Load(); r != nil {
		if r.ctx.Err() != nil {
			return errors.New("direct TCP authorization changed; turn it off before re-enabling")
		}
		return nil
	}
	if c.closed || c.privateKey.IsZero() || !c.self.Valid() || c.usingCachedNetmap.Load() {
		return errors.New("direct TCP requires an active node with a live network map")
	}
	if !c.directTCPPolicyAllowsLocked() {
		return errors.New("direct TCP is not allowed by the node's HTTPS/DERP-only policy")
	}
	var node tailcfg.NodeView
	for _, n := range c.peersByID {
		if n.StableID() == t.cfg.Peer {
			node = n
			break
		}
	}
	if !directTCPPeerValid(node) {
		return errors.New("configured direct TCP peer is unavailable or expired")
	}
	ep, ok := c.peerMap.endpointForNodeKey(node.Key())
	if !ok || ep.nodeID != node.ID() {
		return errors.New("configured direct TCP peer has no active endpoint")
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
	if t.cfg.Role == "listen" {
		lc := netns.Listener(c.logf, c.netMon)
		lc.KeepAlive = directTCPKeepAlive
		var err error
		ln, err = lc.Listen(ctx, "tcp", t.cfg.Address.String())
		if err != nil {
			cancel()
			return fmt.Errorf("direct TCP listen: %w", err)
		}
	} else {
		dial = netns.FromDialer(c.logf, c.netMon, &net.Dialer{KeepAlive: directTCPKeepAlive, Timeout: directTCPTimeout})
		if netns.IsSOCKSDialer(dial) {
			cancel()
			return errors.New("direct TCP does not support a SOCKS underlay")
		}
	}
	r := &directTCPRun{peer: ep, expiry: node.KeyExpiry(), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	t.run.Store(r)
	go t.runConnections(r, ln, dial, c.dlogf)
	return nil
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
			r.stop()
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
	defer raw.Close()
	defer context.AfterFunc(r.ctx, func() { raw.Close() })()
	var secure *tls.Conn
	if server {
		secure = tls.Server(raw, t.tls)
	} else {
		secure = tls.Client(raw, t.tls)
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
	ctx, cancel := context.WithCancel(r.ctx)
	s := &directTCPSession{run: r, tx: make(chan directTCPBatch, directTCPQueue)}
	r.session.Store(s)
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		defer raw.Close() // unblock the reader when inside Read
		defer cancel()    // also unblock it when waiting for receive queue space
		t.write(ctx, secure, s.tx)
	}()
	defer func() {
		r.session.Store(nil)
		cancel()
		raw.Close() // unblock the writer before waiting
		<-writerDone
	}()

	for ctx.Err() == nil {
		pkt, err := readDirectTCPFrame(secure)
		if err != nil {
			return true
		}
		if rx := t.rx.Load(); rx != nil {
			select {
			case rx.packets <- directTCPPacket{session: s, data: pkt}:
			case <-rx.done:
			case <-ctx.Done():
			}
		}
	}
	return true
}

func readDirectTCPFrame(r io.Reader) ([]byte, error) {
	var header [2]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(header[:]))
	if n < device.MessageTransportSize || n > device.MaxMessageSize {
		return nil, fmt.Errorf("invalid direct TCP frame length %d", n)
	}
	p := make([]byte, n)
	_, err := io.ReadFull(r, p)
	return p, err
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
			t.txBytes.Add(uint64(len(b.data)) - 2*b.frames)
			t.txFrames.Add(b.frames)
		}
	}
}

func (c *Conn) directTCPRunForPeer(ep *endpoint) *directTCPRun {
	if t := c.directTCP; t != nil && ep != nil {
		if r := t.run.Load(); r != nil && r.peer.nodeID == ep.nodeID {
			return r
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

func (t *directTCP) openReceiver() conn.ReceiveFunc {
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
				copy(slab, p.data)
				packets[0] = conn.ReceivedPacket{Size: len(p.data), Endpoint: r.peer}
				r.peer.noteRecvActivity(epAddr{}, mono.Now())
				t.rxBytes.Add(uint64(len(p.data)))
				t.rxFrames.Add(1)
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
