// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package disco

import (
	"net/netip"
	"testing"
)

func TestTCPRendezvousMessage(t *testing.T) {
	for _, answer := range []bool{false, true} {
		want := TCPRendezvous{Answer: answer, Attempt: [16]byte{1, 2, 3}, StartUnixMilli: 1798720000000,
			Endpoint: netip.MustParseAddrPort("192.0.2.10:17553"), CertSHA256: [32]byte{4, 5, 6}}
		b := want.AppendMarshal(nil)
		if got, err := Parse(b); err != nil || *got.(*TCPRendezvous) != want {
			t.Fatalf("round trip = (%+v, %v), want %+v", got, err, want)
		}
		for _, bad := range [][]byte{b[:len(b)-1], append(append([]byte(nil), b...), 0), b[:3]} {
			if _, err := Parse(bad); err == nil {
				t.Fatal("accepted malformed rendezvous length")
			}
		}
		b[1]++
		if _, err := Parse(b); err == nil {
			t.Fatal("accepted unknown rendezvous version")
		}
	}
}
