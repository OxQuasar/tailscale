# OxQuasar Tailscale fork runbook

## Automatic TCP rendezvous

Use `experiment/direct-tcp-rendezvous` for the direct TCP transport between
Mariposa and its selected exit node, Sammy. Once both run the Linux fork and a
[public IPv4 TCP STUN reflector is configured](docs/tcp-rendezvous.md#operator-provision-a-tcp-stun-reflector-once),
run one command per machine with the **fork CLI**:

```sh
# Sammy (already an approved exit node)
sudo tailscale set --accept-exit-node-tcp-from=mariposa

# Mariposa
sudo tailscale set --exit-node=sammy --exit-node-transport=tcp
```

No certificate files, forwarded port on either peer, or daemon restart is
needed to toggle it. DERP still carries the handshake messages, not the direct
TCP data. Check `tailscale debug direct-tcp status` on both for `mode: tcp` and
`connected: true`. See the [rendezvous runbook](docs/tcp-rendezvous.md) for
build, deployment, and rollback. This does not route Mariposa–Thoth traffic via
Sammy.

## Fixed-address TCP and tailnet-via-exit pilots

The instructions below are for `experiment/tailnet-via-exit`, which builds on
`experiment/direct-tcp`. They are not needed for automatic TCP rendezvous.
The upstream [README](README.md) is unchanged.

| Feature | What it changes |
| --- | --- |
| Ordinary exit node | Mariposa selects Sammy for internet traffic with `tailscale set --exit-node=sammy`. This setting alone does not send Mariposa–Thoth traffic through Sammy. |
| `direct-tcp` | Moves the Mariposa–Sammy WireGuard pair to an authenticated TLS/TCP connection. It does not select an exit node. |
| `tailnet-via-exit` | Pins one pair, Mariposa–Thoth, through Sammy: TCP from Mariposa to Sammy, UDP Peer Relay from Sammy to Thoth. WireGuard stays end-to-end. All three nodes must opt in. |

## Build both binaries

From the fork checkout on Linux (Sammy is x86-64):

```sh
git fetch origin
git switch experiment/tailnet-via-exit
git pull --ff-only
REV=$(git rev-parse --short=9 HEAD)
OUT=$(mktemp -d "/tmp/tailscale-$REV.XXXXXX")
TS_USE_TOOLCHAIN=1 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
  ./build_dist.sh -o "$OUT/" ./cmd/tailscale ./cmd/tailscaled
file "$OUT/tailscale" "$OUT/tailscaled"
"$OUT/tailscale" version
(cd "$OUT" && sha256sum tailscale tailscaled > SHA256SUMS)
```

This produces static binaries that run on Alpine, with the commit embedded in
both. Use `GOARCH=arm64` instead for an ARM64 node. Don't omit Debug or Peer
Relay at build time. No service is restarted by the build.

## Deploy on Sammy (Alpine/OpenRC)

Use Sammy's **public SSH path** or the VPS console, not Tailscale. Keep this
session open through the restart. Use the trusted SSH host key and your local
`id_main` identity. Set these variables from the inventory; the first two are
placeholders. Stage the binaries without touching the running service:

```sh
HOST=SAMMY_PUBLIC_IP
PORT=SAMMY_PUBLIC_SSH_PORT
KEY="$HOME/.ssh/id_main"
tar -C "$OUT" -czf - tailscale tailscaled SHA256SUMS |
  ssh -o StrictHostKeyChecking=yes -p "$PORT" -i "$KEY" "root@$HOST" \
    "set -eu; mkdir -p /opt/tailscale-pilot; cd /opt/tailscale-pilot;
     test ! -e '$REV'; tmp=\$(mktemp -d .upload.XXXXXX);
     tar -xzf - -C \"\$tmp\"; (cd \"\$tmp\" && sha256sum -c SHA256SUMS);
     chmod 0755 \"\$tmp\"; mv \"\$tmp\" '$REV'"
```

On Sammy, set `REV` to the **same** build revision. Confirm that
`rc-service tailscale status` shows started and `/etc/init.d/tailscale` uses
`/usr/sbin/tailscaled` for a first install. For a later upgrade, note the
currently deployed path instead. Verify the staged CLI runs before stopping
anything:

```sh
PILOT="/opt/tailscale-pilot/$REV"
"$PILOT/tailscale" version
BACKUP=$(mktemp -d /root/tailscale-pilot-rollback.XXXXXX)
cp -p /etc/init.d/tailscale "$BACKUP/tailscale.init"
cp -p /etc/conf.d/tailscale "$BACKUP/tailscale.conf"
printf 'Rollback backup: %s\n' "$BACKUP"
```

1. Run `rc-service tailscale stop`. If it fails, stop the rollout. Back up the
   stopped daemon's state with `cp -p /var/lib/tailscale/tailscaled.state
   "$BACKUP/tailscaled.state"`.
2. In `/etc/init.d/tailscale`, change only the `command=` line to the **literal
   full path** `/opt/tailscale-pilot/<REV>/tailscaled`. Keep the existing socket,
   state file, flags, port, and user. Leave `/usr/sbin/tailscaled` and
   `/usr/bin/tailscale` alone. If you're only testing the binary swap, don't add
   any pilot config yet.
3. Run `rc-service tailscale start`. Check `rc-service tailscale status` and
   `readlink /proc/$(pgrep -x tailscaled)/exe` (there should be one daemon).
   Run `"$PILOT/tailscale" status --json --peers=false` and check that Sammy
   is `Running`, online, and still has the same node ID, Tailscale IP, and
   `ExitNodeOption: true`. Check `"$PILOT/tailscale" debug prefs` still shows
   `0.0.0.0/0` and `::/0` in `AdvertiseRoutes`. That verifies the exit
   advertisement; to verify internet forwarding, test from a client already
   using Sammy as its exit.

**Rollback:** over public SSH, stop the service, restore `tailscale.init` and
`tailscale.conf` to `/etc/init.d/tailscale` and `/etc/conf.d/tailscale` with
`cp -p`, then start the previous daemon and verify it is online. Keep the current
state file unless recovering from an immediate failed cutover that damaged it;
only restore the backed-up state while the daemon is stopped. Do not run
`tailscale up --reset` as part of a binary swap.

**Thoth and Mariposa:** deploy the same build for each machine's architecture.
If using systemd, inspect `systemctl cat tailscaled` and use a drop-in to point
`ExecStart` (and `ExecStopPost` if it calls `tailscaled --cleanup`) to the staged
binary, preserving the installed service's arguments. Clear an existing
command with an empty assignment before replacing it. Preserve the original
state and socket on each node; keep a non-Tailscale recovery path for restarts.

## Configure and switch the pilots

Run the commands below with the **fork CLI**, e.g.
`/opt/tailscale-pilot/<REV>/tailscale` on Sammy. Use each host's local administrator
or configured Tailscale operator. Both switches start **off** after a daemon restart.

- **TCP:** follow [direct TCP configuration](docs/direct-tcp.md#configure-each-daemon).
  Set `TS_DEBUG_DIRECT_TCP_CONFIG` to the daemon's JSON path: Sammy is `listen`,
  Mariposa is `dial`. Use the other machine's stable node ID and the listener's
  reachable **underlay** TCP address. Exchange only certificates; keep private
  keys on their own machines.
- **Via exit:** follow [tailnet-via-exit configuration](docs/tailnet-via-exit.md#set-up-each-daemon).
  Set `TS_DEBUG_TAILNET_VIA_EXIT_CONFIG` on all three daemons: Sammy is `relay`,
  Thoth is `target`, Mariposa is `client`. Set Sammy's `local_port` to its UDP
  Peer Relay port and advertise the matching UDP address reachable from Thoth.
  Tailnet policy must permit the relay and preserve the usual Mariposa–Thoth
  traffic grants. Mariposa must select Sammy as its ordinary exit node.

Put the environment variables in the **daemon** environment, not just your
interactive shell: `export` them in `/etc/conf.d/tailscale` on Sammy or use
`Environment=` in a systemd drop-in. Restart each daemon after setting its
configuration. Don't enable the circuit until all three nodes are ready.

| Action | Order and command |
| --- | --- |
| TCP on | `tailscale debug direct-tcp on` on **Sammy**, then **Mariposa**. |
| TCP status | `tailscale debug direct-tcp status` on both; check `mode`, `connected`, `pending`, and counters. |
| TCP off | Turn off the via-exit pilot first if in use. Run `tailscale debug direct-tcp off` on **Mariposa** and check it negotiated `normal`. Run `off` on **Sammy** too if you want to disarm its listener. |
| Via exit on | With TCP up, run `tailscale debug tailnet-via-exit on` on **Sammy**, then **Thoth**, then **Mariposa**. |
| Via exit status | Run `tailscale debug tailnet-via-exit status` on all three. Check `ready`, test actual Mariposa–Thoth traffic in both directions, and confirm Sammy's `forwarded_frames` increases. |
| Via exit off | Run `tailscale debug tailnet-via-exit off` on **both Mariposa and Thoth**, then on **Sammy**. `off` is local; it doesn't notify the other nodes or turn off ordinary exit-node routing. |

Neither pilot silently switches its pinned data to native UDP or DERP when a
leg drops. If TCP mode can't be negotiated back to `normal`, use an independent
management path to run `direct-tcp off` on both ends. For the via-exit pilot,
`ready` can take up to 45 seconds after the last successful probe to reflect an
outage or a peer turning its switch off. A plain `tailscale ping` is a discovery
check, not proof that user traffic took the pinned path.
