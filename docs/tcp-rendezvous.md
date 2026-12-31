# Automatic direct IPv4 TCP (fork only)

On Linux, two patched nodes can try a direct IPv4 TCP connection without a
manually forwarded port. This is an opt-in transport for the selected exit-node
pair, not an exit-node selector or a replacement for the separate
[tailnet-via-exit pilot](tailnet-via-exit.md). It does not change how other peers
route. No certificate files, explicit peer IPs, or daemon restarts are needed
to toggle it once both nodes are running the build and the tailnet has a TCP
reflector.

## Operator: provision a TCP STUN reflector once

Run the fork's `derper` on a public IPv4 host reachable from both nodes. Add
`-tcp-stun-port=3478` to its service arguments and permit that IPv4/TCP port on
the **reflector**. The listener is separate from DERP signaling and from UDP
STUN; TCP and UDP can use the same numeric port. Neither peer needs a manually
forwarded port. The reflector uses the real source socket address, so do not
put a proxy that changes the TCP source tuple in front of it.

Choose how the peers discover this address: bake its IPv4 address and port
into `tailscaled` at build time (below), or publish `"TCPSTUNPort": 3478` on
the reflector's node in the trusted DERP map. The address must be a literal
public IPv4 address (`IPv4` in the map), so recovery does not depend on DNS
that may go through the unavailable exit node. A map entry with `STUNOnly: true`
can advertise just the reflector; keep working DERP nodes in the map for
signaling. Up to three reflectors are tried in parallel. A stock DERP map has
no advertised TCP STUN reflector.

## Build and deploy

From the fork checkout on Linux, build for the target's architecture (`amd64`
for Sammy; change `GOARCH` for a different target). Replace the example
address with the reflector's actual IPv4 address and port. Omit the `-ldflags`
line if using the trusted DERP map instead.

```sh
git fetch origin
git switch experiment/direct-tcp-rendezvous
git pull --ff-only
REV=$(git rev-parse --short=9 HEAD)
OUT=$(mktemp -d "/tmp/tailscale-$REV.XXXXXX")
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 ./tool/go build -o "$OUT/" \
  -ldflags '-X tailscale.com/wgengine/magicsock.tcpRendezvousDefaultReflector=203.0.113.10:3478' \
  ./cmd/tailscale ./cmd/tailscaled ./cmd/derper
(cd "$OUT" && sha256sum tailscale tailscaled > SHA256SUMS)
```

Deploy the new `tailscale` and `tailscaled` on both peers using the
[fork deployment runbook](../README.fork.md#deploy-on-sammy-alpineopenrc),
keeping the existing node state and socket. Use builds with Debug and NAT
traversal support. When migrating from the older pilots, remove
`TS_DEBUG_DIRECT_TCP_CONFIG` and `TS_DEBUG_TAILNET_VIA_EXIT_CONFIG` from the
service environment before restarting into this build. The automatic mode
cannot run alongside those configurations.

## Enable and verify

Run the fork CLI as a local administrator or configured Tailscale operator.
If the CLI was staged under `/opt/tailscale-pilot/<REV>/`, use that copy rather
than a system-installed version.

```sh
# On Sammy (already an approved exit node):
sudo tailscale set --accept-exit-node-tcp-from=mariposa

# On Mariposa (omit --exit-node if Sammy is already selected):
sudo tailscale set --exit-node=sammy --exit-node-transport=tcp

# On both:
tailscale debug direct-tcp status
```

Exit opt-in permits one named peer; the CLI resolves that name to a stable
node ID. Use the stable ID to resolve ambiguous hostnames. Existing exit
approval and tailnet access policy still apply. An exit with Shields Up does
not accept this transport. The saved preferences survive daemon restarts;
certificates are newly generated for each attempt.

`transport: rendezvous` identifies the automatic mode. `mode: tcp`,
`connected: true`, and increasing frame counters confirm an active direct
TCP tunnel. `mode: normal` with `pending: true` means TCP has not been
acknowledged yet. After TCP is acknowledged, a broken path stays pinned:
expect `mode: tcp`, `connected: false`, and no automatic data fallback. `detail`
shows the last failed stage. DERP carries the authenticated rendezvous messages,
including each ephemeral TLS certificate fingerprint, not this tunnel's data.

## Disable and recover

1. On Mariposa, keep Sammy selected and run `sudo tailscale set --exit-node-transport=auto`.
2. Confirm both peers report `mode: normal` before disarming Sammy.
3. On Sammy, run `sudo tailscale set --accept-exit-node-tcp-from=` if you want
   to revoke Mariposa's opt-in.

`auto` uses an authenticated connection to confirm the mode change; if the
pair cannot connect, it stays pending. When changing exits, the client gives
the old exit up to 12 seconds to acknowledge before releasing its local pin.
If the old exit does not acknowledge, it may still be pinned; clear its
`--accept-exit-node-tcp-from=` setting over an independent management path.

For recovery or migration, `tailscale set --exit-node-transport=` clears the
transport preference and pin locally without waiting for an acknowledgement.
`tailscale up --reset` clears both rendezvous preferences locally along with
its normal resets. Neither operation resets the peer's mode.

## Before rollout

A two-node test with Sammy and Mariposa confirmed raw TCP simultaneous open
without port forwarding. It temporarily cleared Mariposa's exit selection.
Before live rollout of this automatic mode, test it while Sammy stays
selected as the exit, verify ordinary traffic through Sammy with the direct
TCP counters, then verify reconnect and explicit `auto` rollback. NATs can
still prevent simultaneous open; the fork does not claim a direct path where
none exists.
