// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package disco

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// TCPRendezvous is one side of an authenticated DERP rendezvous. The
// initiator chooses Attempt and StartUnixMilli; the answer echoes both.
// Endpoint and CertSHA256 describe the sender only. It is not a mode change.
type TCPRendezvous struct {
	Answer         bool
	Attempt        [16]byte
	StartUnixMilli int64
	Endpoint       netip.AddrPort
	CertSHA256     [32]byte
}

const tcpRendezvousLen = 1 + 16 + 8 + 4 + 2 + 32

func (m *TCPRendezvous) AppendMarshal(b []byte) []byte {
	ret, p := appendMsgHeader(b, typeTCPRendezvous, v0, tcpRendezvousLen)
	if m.Answer {
		p[0] = 1
	}
	copy(p[1:17], m.Attempt[:])
	binary.BigEndian.PutUint64(p[17:25], uint64(m.StartUnixMilli))
	if addr := m.Endpoint.Addr(); addr.Is4() {
		a := addr.As4()
		copy(p[25:29], a[:])
	}
	binary.BigEndian.PutUint16(p[29:31], m.Endpoint.Port())
	copy(p[31:], m.CertSHA256[:])
	return ret
}

func parseTCPRendezvous(ver byte, p []byte) (*TCPRendezvous, error) {
	if ver != v0 || len(p) != tcpRendezvousLen || p[0] > 1 {
		return nil, errors.New("invalid TCP rendezvous message")
	}
	return &TCPRendezvous{
		Answer:         p[0] == 1,
		Attempt:        [16]byte(p[1:17]),
		StartUnixMilli: int64(binary.BigEndian.Uint64(p[17:25])),
		Endpoint:       netip.AddrPortFrom(netip.AddrFrom4([4]byte(p[25:29])), binary.BigEndian.Uint16(p[29:31])),
		CertSHA256:     [32]byte(p[31:]),
	}, nil
}
