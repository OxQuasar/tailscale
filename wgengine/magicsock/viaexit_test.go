// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

//go:build linux && !android && !ts_omit_debug && !ts_omit_relayserver && !ts_omit_derp

package magicsock

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/net/packet"
	"tailscale.com/net/udprelay"
	relayendpoint "tailscale.com/net/udprelay/endpoint"
	"tailscale.com/tailcfg"
	"tailscale.com/tailcfg/peercap"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
	"tailscale.com/types/views"
	"tailscale.com/util/eventbus"
	"tailscale.com/util/usermetric"
	"tailscale.com/wgengine/filter"
	"tailscale.com/wgengine/filter/filtertype"
)

func TestViaExitWireGuard(t *testing.T) {
	loopback := netip.MustParseAddr("127.0.0.1")
	tcp, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.AddrPortFrom(loopback, 0)))
	if err != nil {
		t.Fatal(err)
	}
	dial, listen := directTCPTestConfigs(t, tcp.Addr().(*net.TCPAddr).AddrPort())
	tcp.Close()

	server, err := udprelay.NewServer(t.Logf, 0, true, new(usermetric.Registry), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	port, _ := server.Ports()
	relayAddr := netip.AddrPortFrom(loopback, port)
	server.SetStaticAddrPorts(views.SliceOf([]netip.AddrPort{relayAddr}))
	derpMap, cleanupDERP := runDERPAndStun(t, t.Logf, localhostListener{}, loopback)
	t.Cleanup(cleanupDERP)

	const tcpEnv, circuitEnv = "TS_DEBUG_DIRECT_TCP_CONFIG", "TS_DEBUG_TAILNET_VIA_EXIT_CONFIG"
	t.Cleanup(func() {
		envknob.Setenv(tcpEnv, "")
		envknob.Setenv(circuitEnv, "")
	})
	newStack := func(cfg viaExitConfig, tcp *directTCPConfig) *magicStack {
		t.Helper()
		setConfig := func(name string, cfg any) {
			j, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, j, 0600); err != nil {
				t.Fatal(err)
			}
			envknob.Setenv(name, path)
			t.Cleanup(func() { envknob.Setenv(name, "") })
		}
		if tcp != nil {
			setConfig(tcpEnv, tcp)
		}
		setConfig(circuitEnv, cfg)
		s := newMagicStack(t, t.Logf, localhostListener{}, derpMap)
		envknob.Setenv(tcpEnv, "")
		envknob.Setenv(circuitEnv, "")
		t.Cleanup(s.Close)
		return s
	}
	client := newStack(viaExitConfig{Role: viaExitClient, Peer: "n3", Relay: "n2", Address: relayAddr}, &dial)
	relay := newStack(viaExitConfig{Role: viaExitRelay, Peer: "n3", Address: relayAddr, LocalPort: port}, &listen)
	target := newStack(viaExitConfig{Role: viaExitTarget, Peer: "n1", Relay: "n2", Address: relayAddr}, nil)

	// Reproduce feature/relayserver's subscription without importing the
	// extension (which itself imports magicsock). Real DERP, Disco, relay
	// allocation, bind challenge, UDP and WireGuard are all exercised.
	ec := relay.conn.eventBus.Client("test peer relay")
	t.Cleanup(ec.Close)
	pub := eventbus.Publish[UDPRelayAllocResp](ec)
	eventbus.SubscribeFunc(ec, func(req UDPRelayAllocReq) {
		se, err := server.AllocateEndpoint(req.Message.ClientDisco[0], req.Message.ClientDisco[1])
		if err != nil {
			t.Errorf("allocating relay: %v", err)
			return
		}
		go pub.Publish(UDPRelayAllocResp{
			ReqRxFromNodeKey:  req.RxFromNodeKey,
			ReqRxFromDiscoKey: req.RxFromDiscoKey,
			WithLiveAllocation: func(port uint16, use func()) bool {
				return server.WithLiveAllocation(port, se.VNI, se.LamportID, use)
			},
			Message: &disco.AllocateUDPRelayEndpointResponse{
				Generation: req.Message.Generation,
				UDPRelayEndpoint: disco.UDPRelayEndpoint{
					ServerDisco: se.ServerDisco, ClientDisco: se.ClientDisco,
					VNI: se.VNI, LamportID: se.LamportID, AddrPorts: se.AddrPorts,
					BindLifetime: se.BindLifetime.Duration, SteadyStateLifetime: se.SteadyStateLifetime.Duration,
				},
			},
		})
	})

	stopMesh := meshStacks(t.Logf, func(idx int, nm *netmap.NetworkMap) {
		self := nm.SelfNode.AsStruct()
		self.ID, self.Key = tailcfg.NodeID(idx+1), nm.NodeKey
		nm.SelfNode = self.View()
		for i, node := range nm.Peers {
			n := node.AsStruct()
			n.Cap = tailcfg.CurrentCapabilityVersion
			n.StableID = tailcfg.StableNodeID(fmt.Sprintf("n%d", n.ID))
			nm.Peers[i] = n.View()
		}
	}, client, relay, target)
	t.Cleanup(stopMesh)

	addr := func(s *magicStack) netip.Prefix { return netip.PrefixFrom(s.IP(), 32) }
	f := filter.New([]filtertype.Match{
		{Srcs: []netip.Prefix{addr(client)}, Caps: []filtertype.CapMatch{{Dst: addr(relay), Cap: peercap.Relay}}},
		{Srcs: []netip.Prefix{addr(relay)}, Caps: []filtertype.CapMatch{{Dst: addr(client), Cap: peercap.RelayTarget}, {Dst: addr(target), Cap: peercap.RelayTarget}}},
	}, nil, nil, nil, nil, nil)
	for _, s := range []*magicStack{client, relay, target} {
		s.conn.SetFilter(f)
	}
	waitDirectTCP(t, client.conn.relayManager.hasPeerRelayServers.Load)
	for _, s := range []*magicStack{relay, client} {
		if err := s.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
			t.Fatal(err)
		}
	}
	if err := client.conn.DebugSetViaExit(true); err == nil {
		t.Fatal("armed without the configured exit selected")
	}
	client.conn.SetViaExitSelected("n2")
	// Both daemons are configured, but off. Verify an actual stock UDP
	// relay bind through the same server, then arm without clearing it.
	client.conn.mu.Lock()
	peer, ok := client.conn.peerMap.endpointForNodeKey(target.conn.publicKeyAtomic.Load())
	client.conn.mu.Unlock()
	if !ok {
		t.Fatal("client cannot find target endpoint")
	}
	client.conn.relayManager.startUDPRelayPathDiscoveryFor(peer, addrQuality{}, false)
	waitDirectTCP(t, func() bool {
		peer.mu.Lock()
		defer peer.mu.Unlock()
		return peer.bestAddr.ap == relayAddr && peer.bestAddr.vni.IsSet()
	})
	passDirectTCPPing(t, client, target)
	for _, s := range []*magicStack{relay, target, client} {
		if err := s.conn.DebugSetViaExit(true); err != nil {
			t.Fatal(err)
		}
	}
	waitDirectTCP(t, func() bool {
		return client.conn.DebugViaExitStatus().Ready && target.conn.DebugViaExitStatus().Ready
	})
	before := relay.conn.DebugViaExitStatus()
	passDirectTCPPing(t, client, target)
	passDirectTCPPing(t, target, client)
	if after := relay.conn.DebugViaExitStatus(); after.Forwarded <= before.Forwarded || after.VNI != client.conn.DebugViaExitStatus().VNI {
		t.Fatalf("relayed traffic not observed: before %+v after %+v", before, after)
	}
	passDirectTCPPing(t, relay, target) // unrelated pair still works

	if err := relay.conn.DebugSetDirectTCP(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	waitDirectTCP(t, func() bool { return !client.conn.DebugDirectTCPStatus().Connected })
	if st := client.conn.DebugViaExitStatus(); !st.Enabled || st.Ready {
		t.Fatalf("disconnected client state: %+v", st)
	}
	pin := client.conn.viaExit.run.Load()
	buf := make([]byte, packet.GeneveFixedHeaderLength+device.MessageTransportSize)
	if err := pin.peer.send(0, [][]byte{buf}, packet.GeneveFixedHeaderLength, true); !errors.Is(err, errViaExitUnavailable) {
		t.Fatalf("disconnected circuit used alternate endpoint: %v", err)
	}
	if err := relay.conn.DebugSetDirectTCP(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	waitDirectTCP(t, func() bool { return client.conn.DebugViaExitStatus().Ready })
	passDirectTCPPing(t, client, target)
	passDirectTCPPing(t, target, client)

	// Thoth stops answering pilot probes even though Sammy still has a
	// working UDP binding for it. The old confirmation expires; a probe
	// against the unchanged binding must not extend it.
	if err := target.conn.DebugSetViaExit(false); err != nil {
		t.Fatal(err)
	}
	old := pin.allocation.Load()
	client.conn.relayManager.startViaExitRelayDiscovery(pin)
	waitDirectTCP(t, func() bool { return pin.pending.Load() != nil })
	select {
	case <-time.After(250 * time.Millisecond):
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	if pin.allocation.Load() != old {
		t.Fatal("an off target renewed the circuit on its previously bound UDP path")
	}
	if err := target.conn.DebugSetViaExit(true); err != nil {
		t.Fatal(err)
	}
	client.conn.relayManager.stopWork(pin.peer)
	client.conn.relayManager.startViaExitRelayDiscovery(pin)
	waitDirectTCP(t, func() bool {
		return pin.allocation.Load() != old && client.conn.DebugViaExitStatus().Ready && target.conn.DebugViaExitStatus().Ready
	})

	// Break the UDP leg while leaving TLS up and the direct paths reachable.
	trustDirectTCPTestUDP(t, client, target)
	trustDirectTCPTestUDP(t, target, client)
	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	if st := relay.conn.DebugViaExitStatus(); st.Ready {
		t.Fatalf("bridge still trusts an allocation from a retired relay server: %+v", st)
	}
	for _, pair := range [][2]*magicStack{{client, target}, {target, client}} {
		src, dst := pair[0], pair[1]
		select {
		case src.tun.Outbound <- tuntest.Ping(dst.IP(), src.IP()):
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		select {
		case p := <-dst.tun.Inbound:
			t.Fatalf("packet reached destination after the UDP relay stopped: %x", p)
		case <-time.After(200 * time.Millisecond):
		}
	}
	if !client.conn.DebugDirectTCPStatus().Connected {
		t.Fatal("TCP disconnected while testing loss of the UDP leg")
	}
	client.conn.SetViaExitSelected("different-node")
	if st := client.conn.DebugViaExitStatus(); !st.Enabled || !st.Blocked {
		t.Fatalf("changed exit lost pin: %+v", st)
	}
	for _, s := range []*magicStack{client, target} {
		if err := s.conn.DebugSetViaExit(false); err != nil {
			t.Fatal(err)
		}
	}
	passDirectTCPPing(t, client, target)
}

func TestViaExitStockRelayAndProbeAdmission(t *testing.T) {
	address := netip.MustParseAddrPort("192.0.2.1:1234")
	c := &Conn{viaExit: &viaExit{cfg: viaExitConfig{Role: viaExitTarget, Peer: "client", Address: address}}}
	ep := &endpoint{c: c, stableID: "client"}
	event := newRelayServerEndpointEvent{wlb: endpointWithLastBest{ep: ep}, se: relayendpoint.ServerEndpoint{AddrPorts: []netip.AddrPort{address}}}
	pin := &viaExitRun{peer: ep, peerDisco: key.NewDisco().Public()}
	a := newViaExitAllocation(1, key.NewDisco().Public(), 1)
	pin.allocation.Store(a)
	src := epAddr{ap: address, vni: a.vni}

	for _, on := range []bool{false, true, false} {
		if on {
			c.viaExit.run.Store(pin)
		} else if err := c.DebugSetViaExit(false); err != nil {
			t.Fatal(err)
		}
		event.viaExitInvitation = false
		if got, allowed := c.viaExitConsiderRelay(&event); got != nil || allowed != !on {
			t.Fatalf("on=%v: stock relay admission = (%p, %v), want (nil, %v)", on, got, allowed, !on)
		}
		event.viaExitInvitation = true
		if got, allowed := c.viaExitConsiderRelay(&event); allowed != on || (got != nil) != on {
			t.Fatalf("on=%v: pilot relay admission = (%p, %v)", on, got, allowed)
		}
		if _, path := c.viaExitProbePath(src, pin.peerDisco, false); (path != nil) != on {
			t.Fatalf("on=%v: pilot probe path=%v", on, path)
		}
		if _, path := c.viaExitProbePath(src, key.NewDisco().Public(), false); path != nil {
			t.Fatal("pilot probe admitted for a different peer")
		}
		if _, path := c.viaExitProbePath(src, pin.peerDisco, true); path != nil {
			t.Fatal("pilot probe admitted on the wrong transport")
		}
	}
}

func TestViaExitAllocationChanges(t *testing.T) {
	addr := netip.MustParseAddrPort("192.0.2.1:1234")
	server := key.NewDisco().Public()
	t.Run("target", func(t *testing.T) {
		c := &Conn{viaExit: &viaExit{cfg: viaExitConfig{Role: viaExitTarget, Address: addr}}}
		pin := new(viaExitRun)
		c.viaExit.run.Store(pin)
		begin := func(vni uint32, id uint64) func(netip.AddrPort) {
			return c.beginViaExitRelayBind(pin, relayendpoint.ServerEndpoint{VNI: vni, ServerDisco: server, LamportID: id})
		}
		begin(2, 20)(addr)
		working := pin.allocation.Load()
		if working == nil || !c.DebugViaExitStatus().Ready {
			t.Fatal("initial verified relay was not committed")
		}
		if bind := begin(1, 10); bind != nil {
			t.Fatal("accepted an invitation older than the committed allocation")
		}
		stale := begin(3, 30)
		current := begin(4, 40)
		stale(addr)
		if pin.allocation.Load() != working {
			t.Fatal("a pending or superseded bind displaced the working relay")
		}
		current(addr)
		if got := pin.allocation.Load(); got == working || got.vni.Get() != 4 {
			t.Fatalf("latest confirmed allocation = %+v, want VNI 4", got)
		}
	})
	t.Run("relay", func(t *testing.T) {
		c := &Conn{viaExit: &viaExit{cfg: viaExitConfig{Role: viaExitRelay, Address: addr, LocalPort: addr.Port()}}}
		pin := &viaExitRun{clientKey: key.NewNode().Public(), clientDisco: key.NewDisco().Public(), peerDisco: key.NewDisco().Public()}
		c.viaExit.run.Store(pin)
		note := func(vni uint32, id uint64, srv key.DiscoPublic, live bool) {
			c.noteViaExitAllocationLocked(UDPRelayAllocResp{
				ReqRxFromNodeKey: pin.clientKey, ReqRxFromDiscoKey: pin.clientDisco,
				WithLiveAllocation: func(port uint16, use func()) bool {
					if !live || port != addr.Port() {
						return false
					}
					use()
					return true
				},
				Message: &disco.AllocateUDPRelayEndpointResponse{UDPRelayEndpoint: disco.UDPRelayEndpoint{
					ClientDisco: [2]key.DiscoPublic{pin.clientDisco, pin.peerDisco},
					ServerDisco: srv, VNI: vni, LamportID: id, AddrPorts: []netip.AddrPort{addr},
				}},
			})
		}
		note(2, 20, server, true)
		active := pin.allocation.Load()
		if active == nil || active.vni.Get() != 2 {
			t.Fatal("live allocation not registered")
		}
		note(1, 10, server, true)
		note(3, 30, key.NewDisco().Public(), false)
		if pin.allocation.Load() != active {
			t.Fatal("older or retired allocation displaced the live bridge")
		}
	})
}

func TestViaExitReusedVNI(t *testing.T) {
	addr := netip.MustParseAddrPort("192.0.2.1:1234")
	old := newViaExitAllocation(1, key.NewDisco().Public(), 1)
	replacement := relayendpoint.ServerEndpoint{VNI: 1, ServerDisco: key.NewDisco().Public(), LamportID: 1}
	t.Run("target waits for confirmation", func(t *testing.T) {
		c := &Conn{viaExit: &viaExit{cfg: viaExitConfig{Role: viaExitTarget, Address: addr}}}
		r := new(viaExitRun)
		c.viaExit.run.Store(r)
		orig := relayendpoint.ServerEndpoint{VNI: 1, ServerDisco: old.server, LamportID: 1}
		c.beginViaExitRelayBind(r, orig)(addr)
		src := epAddr{ap: addr, vni: old.vni}
		if !c.viaExitAcceptUDP(r, src) {
			t.Fatal("verified original allocation blocked")
		}
		commit := c.beginViaExitRelayBind(r, replacement)
		if c.viaExitAcceptUDP(r, src) {
			t.Fatal("reused VNI admitted without a new confirmation")
		}
		commit(addr)
		if !c.viaExitAcceptUDP(r, src) {
			t.Fatal("replacement allocation blocked after confirmation")
		}
	})
	t.Run("bridge frame identifies allocation", func(t *testing.T) {
		v := &viaExit{cfg: viaExitConfig{Role: viaExitRelay, LocalPort: addr.Port()}}
		ep := &endpoint{publicKey: key.NewNode().Public()}
		r := &viaExitRun{clientKey: ep.publicKey}
		v.run.Store(r)
		next := newViaExitAllocation(replacement.VNI, replacement.ServerDisco, replacement.LamportID)
		next.withLive = func(_ uint16, use func()) bool { use(); return true }
		r.allocation.Store(next)
		run := &directTCPRun{ctx: t.Context(), peer: ep}
		s := &directTCPSession{run: run, ctx: t.Context(), viaExit: true, viaUDP: new(net.UDPConn), tx: make(chan directTCPBatch, 1)}
		run.session.Store(s)
		p := make([]byte, packet.GeneveFixedHeaderLength+device.MessageTransportSize)
		g := packet.GeneveHeader{Protocol: packet.GeneveProtocolWireGuard, VNI: next.vni}
		if err := g.Encode(p); err != nil {
			t.Fatal(err)
		}
		v.withBridgeFrame(s, p, &old.id, func(viaExitRelayID) bool { t.Fatal("stale frame accepted"); return false })
		v.withBridgeFrame(s, p, &next.id, func(id viaExitRelayID) bool { return s.sendViaExitFrame(id, p) == nil })
		select {
		case batch := <-s.tx:
			_, id, err := readDirectTCPWireFrame(bytes.NewReader(batch.data), true)
			if err != nil || id == nil || *id != next.id {
				t.Fatalf("relay frame identity = (%v, %v), want %v", id, err, next.id)
			}
		default:
			t.Fatal("current allocation did not carry frame")
		}
	})
}

func TestViaExitUDPOutageLeavesTCPAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(t.Context())
		defer stop()
		c := &Conn{connCtx: ctx, directTCP: new(directTCP), viaExit: &viaExit{cfg: viaExitConfig{Role: viaExitClient}}}
		pin := &viaExitRun{peer: &endpoint{c: c}}
		r := &directTCPRun{ctx: ctx}
		r.mode.Store(uint32(directTCPRequired))
		sessionCtx, cancel := context.WithCancel(ctx)
		defer cancel()
		s := &directTCPSession{run: r, ctx: sessionCtx, cancel: cancel, viaExit: true}
		r.session.Store(s)
		c.directTCP.run.Store(r)
		c.viaExit.run.Store(pin)
		go c.refreshViaExit(pin)
		time.Sleep(2 * viaExitProbeValidFor)
		if c.DebugViaExitStatus().Ready || s.ctx.Err() != nil {
			t.Fatal("unreachable UDP leg either reported ready or tore down the TCP carrier")
		}
	})
}

func TestViaExitRejectShortDisco(t *testing.T) {
	a := newViaExitAllocation(1, key.DiscoPublic{}, 1)
	g := packet.GeneveHeader{Protocol: packet.GeneveProtocolDisco, VNI: a.vni}
	p := make([]byte, device.MessageTransportSize)
	if err := g.Encode(p); err != nil {
		t.Fatal(err)
	}
	copy(p[packet.GeneveFixedHeaderLength:], disco.Magic)
	if _, ok := viaExitFrameMatches(a, p); ok {
		t.Fatal("accepted truncated Disco wrapper")
	}
}

func TestViaExitRejectUnknownIngress(t *testing.T) {
	c := &Conn{viaExit: &viaExit{cfg: viaExitConfig{Role: viaExitClient, Peer: "target"}}}
	ep := &endpoint{c: c, stableID: "target"}
	other := &endpoint{c: c, stableID: "other", nodeID: 1}
	const index uint32 = 1234
	response := make([]byte, device.MessageResponseSize)
	binary.LittleEndian.PutUint32(response, device.MessageResponseType|1<<31) // handshake retry
	binary.LittleEndian.PutUint32(response[4:], index)
	c.noteViaExitWGSend(ep, [][]byte{response}, 0)
	p := binary.LittleEndian.AppendUint32(nil, device.MessageTransportType)
	p = binary.LittleEndian.AppendUint32(p, index)
	if c.viaExitRejectIngress(nil, epAddr{}, p) {
		t.Fatal("disabled circuit rejected transport data")
	}
	c.viaExit.run.Store(&viaExitRun{peer: ep})
	for _, mapped := range []*endpoint{nil, other, ep} {
		if !c.viaExitRejectIngress(mapped, epAddr{}, p) {
			t.Fatal("wrong underlay accepted transport data using the pinned receiver index")
		}
	}
	p[len(p)-1]++
	if c.viaExitRejectIngress(other, epAddr{}, p) {
		t.Fatal("unrelated endpoint and index were rejected")
	}
}
