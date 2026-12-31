# Experimental tailnet traffic via an exit node (fork only)

This Linux pilot pins **one** pair, Mariposa ↔ Thoth, to a designated exit
node, Sammy. Mariposa ↔ Sammy uses the fork's mutual-TLS TCP tunnel; Sammy ↔
Thoth uses ordinary UDP Peer Relay. Mariposa and Thoth remain the WireGuard
endpoints. Sammy does not decrypt their traffic, NAT it, or need to advertise
routes to their Tailscale addresses. Ordinary exit-node routing and unrelated
peer pairs are not changed. This is not a whole-tailnet switch.

## Set up each daemon

Use this branch's `tailscale` and `tailscaled` on all three nodes. Configure
[direct TCP](direct-tcp.md) from Mariposa (dialer) to Sammy (listener). Configured
nodes negotiate ALPN `/4` for relay frames that identify the exact allocation.
Ordinary direct TCP negotiates `/2` with a TCP-only fork node, which cannot
participate in the pinned circuit.

On each daemon, set `TS_DEBUG_TAILNET_VIA_EXIT_CONFIG` to a readable JSON file.
Replace the names below with stable node IDs from `tailscale status --json`;
replace `203.0.113.10:40000` with Sammy's UDP underlay IP and port reachable
from Thoth. This address is separate from the TCP listener address. Sammy's
`local_port` must match its IPv4 Peer Relay listen port (the advertised port
can differ if UDP is forwarded by NAT).

| Machine | JSON configuration |
| --- | --- |
| Mariposa | `{"role":"client","peer":"THOTH_ID","relay":"SAMMY_ID","address":"203.0.113.10:40000"}` |
| Sammy | `{"role":"relay","peer":"THOTH_ID","address":"203.0.113.10:40000","local_port":40000}` |
| Thoth | `{"role":"target","peer":"MARIPOSA_ID","relay":"SAMMY_ID","address":"203.0.113.10:40000"}` |

Configure Sammy's existing Peer Relay with the advertised address, for example
`tailscale set --relay-server-port=40000 --relay-server-static-endpoints=203.0.113.10:40000`.
Tailnet policy must let Mariposa use Sammy as a Peer Relay, and the control
plane must advertise Sammy as eligible to both endpoints. Keep the usual
Mariposa ↔ Thoth traffic grants: the circuit does not grant access. Mariposa
must select Sammy as its ordinary exit node. The pilot requires a live network
map and does not run under a DERP-only policy.

## Arm and verify

1. Arm `tailscale debug direct-tcp on` on Sammy, then run it on Mariposa.
2. Run `tailscale debug tailnet-via-exit on` on Sammy, then Thoth, then Mariposa.
3. Run `tailscale debug tailnet-via-exit status` on all three. Mariposa and Thoth
   report `ready` after an authenticated pilot probe from the other opted-in
   endpoint. Sammy reports whether its bridge and the matching local allocation
   are available. `ready` is not instantaneous: UDP loss or a peer turning
   `off` can take up to 45 seconds after the last successful probe to appear.
   Verify with actual traffic in both directions and an increasing
   `forwarded_frames` count on Sammy. A normal `tailscale ping` reports a
   discovery path, not the WireGuard data path. DERP is still used for relay
   allocation and bind coordination, not the pinned pair's user traffic.

An armed circuit never changes to direct UDP or DERP when a leg drops. A TCP
reconnection starts a fresh bind; the client also periodically refreshes the
relay probe. Failure of the UDP leg does not reset the shared TCP connection.
Changing the selected exit, losing authorization, or rotating a participant's
identity can block the circuit; rearm with `off` followed by `on` after
correcting the cause. `off` is local, not a negotiated disable: run it on all
three for a normal rollback. Ordinary Peer Relay is available when off.
Use an independent management path. Both
experiments reset to off when the daemon restarts. They do not provide a
persistent host-level firewall or routing guarantee across daemon restarts.
