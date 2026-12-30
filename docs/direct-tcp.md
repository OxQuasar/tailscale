# Experimental direct TCP transport (fork only)

This Linux-only experiment carries the WireGuard datagrams for **one** configured
peer on a mutually authenticated TLS/TCP connection. The peer can be an exit
node, but the experiment does not select or change the exit node. It changes
the path for this pair only, not the rest of the tailnet. Both nodes need the
patched `tailscale` and `tailscaled` binaries. The mode negotiation build uses
ALPN `tailscale-direct-tcp/2`; it does not interoperate with the first fork
prototype's `/1` direct TCP transport.

## Configure each daemon

Set `TS_DEBUG_DIRECT_TCP_CONFIG` to the path of a JSON file readable by
`tailscaled`, with these fields:

```json
{
  "peer": "<other node's stable ID>",
  "role": "dial",
  "address": "203.0.113.10:9443",
  "cert_file": "/etc/tailscale/direct-tcp/local.crt",
  "key_file": "/etc/tailscale/direct-tcp/local.key",
  "peer_cert_file": "/etc/tailscale/direct-tcp/peer.crt"
}
```

Use the other node's `ID` from `tailscale status --json`, not its hostname,
public key, or Tailscale IP. Give the dialer the listener's **public underlay
address**; give the listener `"role": "listen"` and the address/port to bind
locally. The listener must be reachable from the dialer on that TCP port. Use
an explicit address family for a controlled comparison and restrict listener
access at the firewall when practical. SOCKS underlays are not supported.

Use one distinct self-signed TLS certificate per node. The listening node's
certificate must be valid for `direct-tcp.invalid` and server authentication;
the dialer's must be valid for client authentication. For example, on the
respective nodes, using private working directories:

```sh
# Listener
umask 077
openssl req -x509 -newkey ed25519 -nodes -days 30 -subj /CN=direct-tcp.invalid \
  -addext subjectAltName=DNS:direct-tcp.invalid -addext extendedKeyUsage=serverAuth \
  -keyout local.key -out local.crt

# Dialer
umask 077
openssl req -x509 -newkey ed25519 -nodes -days 30 -subj /CN=direct-tcp-client \
  -addext extendedKeyUsage=clientAuth -keyout local.key -out local.crt
```

Exchange only the `.crt` files and verify their fingerprints over a trusted
channel. Each daemon pins the exact certificate of the other node, in addition
to the normal WireGuard authentication. Keep the key files local and private.
The files are read at daemon startup. Replace the certificate files on both
ends and restart the daemons to rotate them.

## Switch and verify

Run `tailscale debug direct-tcp on` on the listener once to arm it, then use
these commands on the dialer:

```sh
tailscale debug direct-tcp on      # request TCP and wait for acknowledgement
tailscale debug direct-tcp status
tailscale debug direct-tcp off     # request normal routing and wait for acknowledgement
```

Arming the listener leaves its current peer routing in `normal` mode until an
authenticated dialer requests `tcp`. Negotiating `tcp` makes the configured
peer's WireGuard sends TCP-only on both nodes. Losing the data connection does
not change either node's mode. The dialer retries automatically.

Dialer `off` opens a fresh authenticated connection to negotiate `normal`. The
listener restores normal routing but stays armed for the next `on`. If the
request cannot be confirmed, the dialer keeps its previous mode and retries;
use `status` to see `mode`, `requested_mode`, `pending`, and `connected`. A
response can be lost after the listener applied a request; retrying the same
request is safe. `blocked` indicates that a run stopped, e.g. because peer
authorization changed. Retry the command once authorization is restored.

Use an independent management path for recovery if direct TCP is unreachable.
`off` on the listener disarms it and resets its local routing immediately; it
cannot notify the dialer. Restarting a daemon also resets its local mode. If
both ends need an emergency reset and cannot negotiate, reset both locally.

Discovery and Tailscale control traffic may still use UDP or DERP; a regular
`tailscale ping` reports a discovery path, not this data path. With real tunnel
traffic, check that the TCP frame and byte counters are increasing on both
nodes. Use an underlay capture to confirm the measured data path. The counters
are cumulative for the daemon's lifetime and count WireGuard datagram bytes,
not TLS or TCP overhead.

With no configuration, the transport is not installed. This experiment is not
a stable CLI or wire protocol.
