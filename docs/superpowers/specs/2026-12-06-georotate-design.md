# georotate — Design

Date: 2026-12-06 · Status: draft for approval

`georotate` is a small cross-platform CLI that changes the device's public IP
and apparent location by routing all traffic through a real, authorized
WireGuard exit node (Mullvad VPN), chosen randomly inside a user-defined
geographic radius, on a schedule the user controls.

(`iprotate` in the original request was a placeholder name; `georotate` is
the builder's call and can be renamed.)

## 1. Intent

The user wants control over three things, without a desktop app:

1. **How far** the apparent location may move: a radius in km around a fixed
   center (the identity feature).
2. **When** the IP changes: once per session, on demand, or on an interval.
3. **How long** an IP is kept.

Purpose: privacy on untrusted networks (public Wi-Fi, shared networks) and
not exposing the real public IP. It must work OS-wide (not per browser), on
Windows and Debian, on any network type, and must not disturb normal
internet use.

## 2. Goals, non-goals, anti-goals

**Goals**
- Real exit-path change through Mullvad WireGuard relays (verified by an
  external check after every change).
- Radius filtering with Haversine distance from a center that stays fixed
  for the session.
- Modes: session (default), manual, auto, custom, plus stop/restore.
- Kill switch (default on), DNS and IPv6 leak protection.
- Session survives closing the terminal.
- Single static binary per OS/arch, published on GitHub Releases with checksums.

**Non-goals**
- GUI, web dashboard, tray app, Electron, database, microservices.
- Supporting other VPN providers in v1. The core is plain WireGuard, so a
  generic provider can be added later.
- Bundling or embedding a WireGuard implementation.
- Anonymity guarantees.

**Anti-goals (failure even if it "works")**
- Silently widening the radius or faking a location.
- Leaking the real IP or DNS while the kill switch is on.
- Leaving routes, DNS, firewall rules or adapters behind after restore.
- Rotating aggressively when every node is failing.
- Touching router config or other devices on the LAN.
- Storing browsing activity, the real IP, or sending telemetry.
- Claiming zero downtime or anonymity.

## 3. Constraints and verified facts

Each fact below was checked against the source listed.

| Fact | Source |
|---|---|
| Mullvad relay list (`GET https://api.mullvad.net/app/v1/relays`) has 492 active WireGuard relays in 84 cities. City coordinates live in `locations[<code>]`, and relays reference them by `location`. Relays carry `active`, `public_key`, `ipv4_addr_in`, `ipv6_addr_in`. `wireguard.ipv4_gateway` is `10.64.0.1`. | Live API call, 2026-12-06 |
| Mullvad's OpenVPN relay list is empty, so WireGuard is the only option. | Same API response |
| One Mullvad WireGuard key gets one tunnel address valid on **every** relay. Configs differ only in `[Peer] PublicKey/Endpoint`. DNS is `10.64.0.1`, endpoint port 51820. | `mullvad/mullvad-wg.sh` source |
| From Jambi (−1.610, 103.613): 0 relays within 50 km; 6 within 500 km (all Singapore, 324 km); 10 within 1,000 km. | Computed from the live list |
| Relays answer ICMP echo (Singapore ≈ 17–19 ms from the dev network). | Measured |
| WireGuard for Windows: `wireguard /installtunnelservice <path.conf>` creates service `WireGuardTunnel$<name>`, and `/uninstalltunnelservice <name>` removes it. A running tunnel "may be queried and modified at runtime using the standard wg(8) utility". | wireguard-windows `docs/enterprise.md` |
| Windows kill switch turns on when a tunnel has **one peer** with an AllowedIP of `/0`. It permits the tunnel service's own packets, tunnel traffic, loopback, DHCP and NDP. Port 53 is allowed only to the configured DNS servers. Everything else, including LAN, is blocked. Using `0.0.0.0/1,128.0.0.0/1` instead of /0 disables it. | `docs/enterprise.md` |
| `PostUp`/`PreDown` scripts in a config are **ignored** by WireGuard for Windows unless an admin sets `DangerousScriptExecution`. | `docs/adminregistry.md` |
| `wg set <if> peer <key> endpoint … allowed-ips …` and `peer <key> remove` work live. allowed-ips replace the peer's list. | `wg(8)` |
| wg-quick handles a default route via policy routing (fwmark). `DNS=` uses `resolvconf`. Mullvad documents a kill switch as `PostUp`/`PreDown` iptables + ip6tables `REJECT` rules. | `wg-quick(8)`, Mullvad Linux guide |
| `https://am.i.mullvad.net/json` returns `ip, city, country, latitude, longitude, mullvad_exit_ip, blacklisted, organization`. | Live call |
| Rejected free sources: VPN Gate (OpenVPN/SoftEther only, volunteer-run, logs destination FQDNs ≥ 3 months); Tor (not OS-wide, TCP only); Proton free (≈10 random countries). | vpngate.net about/abuse pages, Proton free-vs-paid page |

**Environment constraints:** Windows 11 dev machine on Ethernet, with no WSL,
no Docker and no WireGuard installed yet. Go 1.27 is installed. Debian cannot
be tested for real on this machine.

## 4. Approaches considered

| | A. Go CLI driving official WireGuard tools **(chosen)** | B. Go CLI embedding wireguard-go + Wintun | C. Python CLI driving official tools |
|---|---|---|---|
| Security | Audited WireGuard binaries own routes, DNS and the firewall/kill switch. Our code never edits routing tables. | We would write the routing, DNS and WFP/nftables kill switch ourselves, which is the largest risk surface. | Same as A. |
| Performance / resources | Kernel/NT driver, fastest. The CLI runs only on demand (0 MB idle). The watcher (auto mode only) is ~5–8 MB RSS. | Userspace crypto, a resident daemon, more RAM and CPU. | Interpreter ~30–50 MB per run. |
| Windows / Debian | Both, via `wireguard.exe` + `wg.exe` / `wg-quick` + systemd. | Both, but each needs its own route/DNS/firewall code. | Both, but packaging (PyInstaller) triggers AV false positives. |
| Distribution | One ~6 MB static binary. The user also installs WireGuard (one official MSI / one apt line). | One binary, nothing else to install. | Python runtime or a large bundle. |
| Maintainability | Small. Network behavior is delegated to WireGuard. | Large: we own network-state correctness. | Small, but loosely typed. |
| Restore safety | Stopping the tunnel makes WireGuard revert everything it added. | We must revert everything ourselves. | Same as A. |

Rust was considered as the language for A. It gives the same result with
slower development, and the WireGuard ecosystem tooling is Go-native. Go
wins on cross-compilation and distribution simplicity. WireGuard was chosen
over OpenVPN: it is formally analyzed (Noise IK), has a small codebase,
handles roaming between networks natively, and is the only protocol Mullvad
still offers.

## 5. Design

### 5.1 Shape
One Go binary, flat `package main`. Dependencies: stdlib + `golang.org/x/sys`
(Windows token, ACLs, service config, file locks). There is no resident
process except an optional **watcher** (`georotate __watch`, same binary),
which runs only in auto mode or when failover is `next`.

### 5.2 Exit-node source (Mullvad)
- `georotate config import <file.conf>`: the user downloads **one** WireGuard
  config from Mullvad's own website (any relay). georotate keeps only
  `[Interface] PrivateKey, Address`.
  - It rejects files that lack them.
  - It rejects files whose peer is not a known Mullvad relay key.
  - It **drops** any `PostUp/PreUp/PostDown/PreDown/Table/FwMark`.
  - After importing, it tells the user to delete the downloaded file.
  - georotate never sees the Mullvad account number.
- Relay list: fetched from `api.mullvad.net/app/v1/relays`, cached on disk,
  and refreshed when older than 24 h or with `nodes --refresh`.
- Every field from the API is validated before it reaches a config file
  (trust boundary): the key is base64 of 32 bytes, the IP parses, the
  hostname matches `^[a-z0-9-]+$`, and coordinates are in range.

### 5.3 Geography
- Distance: Haversine, R = 6371.0088 km (mean Earth radius). Error vs. the
  ellipsoid is ≤ 0.5%, which is below the precision of city-level
  coordinates.
- Distance is measured **center → relay city coordinates as published by
  Mullvad**. That is city-level data, not the exact datacenter.
- Center options, frozen in state for the whole session:
  - `auto`: the approximate current location, from `am.i.mullvad.net/json`
    queried **before** the tunnel is up. It is refused while a tunnel is
    active, because it would detect the VPN location. The first detection is
    saved as the *initial* center. Only coordinates and city are stored,
    never the real IP.
  - `initial`: the saved initial center.
  - `"City"` or `"City, CC"`: offline lookup in an embedded GeoNames
    `cities15000` extract (CC BY 4.0, ≈ 33k cities, trimmed to name, country,
    lat, lon, population). Ties go to the most populous match. The resolved
    place is always printed.
  - `"lat,lon"`: validated ranges.
- Radius: any number with 0 < r ≤ 20,038 km (half of Earth's circumference).
  If no relay is inside the radius, georotate exits with a clear message
  listing the nearest relay and its distance. It **never** widens the radius.

### 5.4 Selection
1. Candidates: `active` relays inside the radius.
2. Exclude the current relay, relays that failed in the last 10 min, and the
   last 3 exit IPs. Those exclusions are relaxed, in that order, only if
   nothing else is left, and the output says so.
3. `prefer=random` (default): pick uniformly at random. Latency is measured
   for the chosen relay only.
4. `prefer=latency`: ping candidates with one ICMP echo each (bounded
   concurrency, 1 s timeout), then pick randomly among the 3 fastest.
5. `max-latency=N ms`: ping candidates in random order until one qualifies.
   If none qualifies, say so; never pick silently above the limit.
6. If exactly one candidate exists, warn that rotation cannot change the IP.

ICMP uses a stdlib raw socket and needs admin/root, which network-changing
commands already have. Unprivileged `nodes` shows distance only. Pings sent
while a tunnel is up travel through the current relay. Relative ordering is
still meaningful, and this is documented.

### 5.5 Tunnel lifecycle (WireGuard owns all network changes)
Tunnel name: `georotate`. Generated config:

```
[Interface]
PrivateKey = <imported>
Address    = <imported>
DNS        = 10.64.0.1

[Peer]
PublicKey           = <relay>
Endpoint            = <relay ipv4_addr_in>:51820
AllowedIPs          = 0.0.0.0/0, ::/0      # kill switch on (see 5.7)
PersistentKeepalive = 25
```

The keepalive keeps NAT mappings alive on hotspots and CGNAT, and gives a
reliable handshake age for health checks.

| | Windows | Debian |
|---|---|---|
| Config path | `%ProgramData%\georotate\georotate.conf`, ACL SYSTEM+Administrators only | `/etc/wireguard/georotate.conf`, 0600 root |
| Up | `wireguard.exe /installtunnelservice <path>` | `systemctl start wg-quick@georotate` |
| Persist across reboot | `persist=reboot`: leave the service auto-start. `persist=session` (default): set the service start type to manual, so it does not come back after shutdown. | `persist=reboot`: `systemctl enable --now`. `persist=session`: `start` only. |
| Down | `wireguard.exe /uninstalltunnelservice georotate` | `systemctl stop` + `disable wg-quick@georotate` |
| Live control | `wg.exe` | `wg` |

The session survives closing the terminal because the tunnel is an OS
service, not a child of the CLI. In session mode, WireGuard's own handshake
retry *is* the "reconnect to the same node" behavior, and it roams
automatically across Ethernet, Wi-Fi and hotspot. No georotate process is
needed for that.

### 5.6 Rotation: pre-handshake, then switch (no teardown)
Goal: prepare the new node before leaving the old one, with no leak window.

1. Atomically rewrite the `[Peer]` section of the config on disk (temp file
   + rename), so any service restart lands on the new node.
2. `wg set georotate peer NEW endpoint E:51820 allowed-ips 10.64.0.1/32 persistent-keepalive 25`.
   Only the in-tunnel DNS gateway, which exists on every relay, routes to the
   new peer. All other traffic still uses the old peer.
3. Send one DNS query to 10.64.0.1, which triggers the handshake with NEW.
   Wait up to 10 s for `wg show georotate latest-handshakes` to show NEW.
4. If the handshake succeeds:
   - `wg set georotate peer NEW allowed-ips 0.0.0.0/0,::/0`, which moves the
     default route in the cryptokey table atomically;
   - then `wg set georotate peer OLD remove`.
5. If the handshake fails: remove NEW (traffic was never moved), restore the
   config file, mark NEW failed (10 min cooldown), and apply the failover
   policy.
6. Verify via `am.i.mullvad.net/json`: `mullvad_exit_ip == true` and the IP
   differs from the previous one. Record the exit IP, city, latency and
   time in state.

The interface, DNS (10.64.0.1 on every relay), routes and Windows kill-switch
filters are never torn down. The gap for new connections is about one
handshake round-trip. **Existing TCP/UDP flows still break**, because the
public IP changes. Downloads, calls and logins may drop. The docs say this
plainly, and no "zero downtime" claim is made.

*If live `wg set` proves unreliable on Windows (H1/H2 in §7):* the only
other path is restarting the tunnel service with the new file. That removes
the WFP filters for a moment, which is a real-IP leak window. The user's
rule is that the real IP must never be used silently while the kill switch
is on, so this path is decided as follows:
- **Kill switch on:** the restart path is **never** used. `rotate`, `auto` and
  failover `next` refuse on Windows with a clear explanation. `start`,
  `stop`, session mode and verification are unaffected.
- **Kill switch off:** the user already accepted exposure, so the restart path
  is allowed, and every use prints a warning line.

Custom WFP filters to bridge the gap are explicitly rejected, because they
reintroduce the risk §4 rejected Approach B for. The live path is what the
WireGuard GUI itself uses (the named-pipe UAPI that `wg.exe` talks to), so
H1 is expected to hold. The early real spike in §7 settles it.

### 5.7 Kill switch, DNS, IPv6, LAN
- **Kill switch on (default):**
  - Windows: single peer with `/0`, so WireGuard's built-in WFP kill switch
    applies. It includes DNS restriction to 10.64.0.1 and covers IPv6.
  - Debian: georotate-generated `PostUp`/`PreDown` with Mullvad's documented
    iptables/ip6tables `REJECT` rules, tagged with `-m comment --comment georotate`
    so `restore` can find leftovers.
- **Kill switch off:**
  - Windows: `AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1` (no WFP).
  - Debian: no PostUp rules.
  - georotate prints a warning: if the tunnel service stops, traffic uses
    the real IP, and on Windows DNS may leak through other adapters.
- **IPv6:** `::/0` (or the two /1 halves) is always routed into the tunnel.
  If no IPv6 tunnel address exists, IPv6 is dropped rather than leaked.
- **LAN access:** blocked by the kill switch.
  - Debian: `--allow-lan` inserts ACCEPT rules for RFC 1918, link-local and
    multicast before the REJECT.
  - Windows: WireGuard's kill switch cannot exempt LAN, so `--allow-lan`
    requires `--kill-switch off`. The CLI explains this instead of guessing.
- **Captive portals** (hotel or airport Wi-Fi) are blocked by the kill
  switch. The documented flow is: `georotate stop`, log in, `georotate start`.

### 5.7a Network compatibility
- **Covered:** Ethernet, Wi-Fi (private/public), hotspots, shared/home
  networks, CGNAT. All of these need outbound UDP to the relay. Roaming
  between them is WireGuard-native.
- **Restrictive Wi-Fi:** the endpoint port is configurable with
  `--port`/`config set port`. It is validated against the relay list's
  `wireguard.port_ranges`, which live on 2026-12-06 were
  `53, 123, 4000–33433, 33565–51820, 52001–60000`. The default is 51820.
  Troubleshooting suggests `--port 53` or `--port 123` when the handshake
  never completes. If the first handshake fails, `start` prints that hint.
- **Out of scope for v1 (documented as known limitations):**
  - TCP-only networks: these need Mullvad's UDP-over-TCP/Shadowsocks helper,
    a resident process that conflicts with WireGuard's kill switch and the
    "WireGuard owns all network changes" design.
  - IPv6-only networks without NAT64/464XLAT: the endpoint is IPv4.

### 5.7b Linux support matrix
- **Supported:**
  - Debian 12 (bookworm) and 13 (trixie), amd64 and arm64, desktop or server.
  - Other systemd distros may work but are untested and not claimed.
- **Requires:**
  - `wireguard-tools`;
  - `iptables` (the nft backend is fine);
  - a resolvconf provider for `DNS=`: systemd-resolved if it is already
    active (Debian 12+ ships its `resolvconf` shim), otherwise `openresolv`.
  georotate never installs packages. `doctor` detects what is present and
  prints the exact `apt install` line. Docs note the NetworkManager
  interaction and that the empirical DNS leak test (§5.11) is the check
  that matters.
- **Coexistence with nftables/ufw/firewalld:** a packet must pass every base
  chain on the output hook, so georotate's REJECT applies whatever other
  firewalls allow. Their own drops still apply too.

### 5.8 Modes

| Mode | Rotation | Default failover | Watcher |
|---|---|---|---|
| `session` (default) | none; `rotate` allowed on explicit request | `same`: stay on the node, WireGuard keeps retrying | no |
| `manual` | only via `georotate rotate` | `same` | no |
| `auto` | every `--interval` (min 30 s, recommended ≥ 5 min) | `next` | yes |
| `custom` | interactive wizard that exposes every knob below | as chosen | if needed |

**Session vs manual.** Network behavior is identical, and there is one code
path. They differ in status wording ("kept until you end the session" vs
"changes when you run rotate"). This keeps the two requested mental models
without duplicating logic.

**Custom knobs** (also available as `start` flags):
- `--center`, `--radius`, `--interval`
- rotation manual/auto
- `--prefer random|latency`, `--max-latency`
- `--failover same|next`
- `--kill-switch on|off`, `--allow-lan`
- `--persist session|reboot`

**Watcher.** It is spawned detached:
- Windows: `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`, with no console.
- Linux: `setsid`.

It survives terminal close but **not** a reboot. After a reboot the tunnel
(if `persist=reboot`) stays on its last node, which fails safe, and `status`
says "auto rotation stopped, run `georotate resume`".

The watcher holds `watcher.lock` for its lifetime, so `status` checks
liveness by trying the lock (no PID files). It re-reads `state.json` at most
every 5 s, which is local only. `pause`, `resume`, interval changes and
`stop` therefore just edit state.

Health check: every 30 s, read the local `wg show latest-handshakes`. If the
handshake is older than 180 s, the node is considered unhealthy (with the
25 s keepalive, WireGuard rehandshakes every ~2 min while healthy).

Failover `next`:
- rotate to another candidate;
- if that one fails too, assume the **local network** is the problem and
  back off exponentially (1, 2, 4 … 15 min);
- after 3 consecutive failures, stop switching, keep the kill switch, and
  report `degraded`.

All mutating commands take a global lock (`LockFileEx`/`flock`, released by
the OS if a process dies), so the watcher and a manual `rotate` never race.

### 5.9 Commands

```
georotate                      interactive menu (TTY, no args)
georotate start [flags]        connect (default: --mode session)
georotate rotate               change exit node now
georotate status               local status + last verified exit
georotate pause | resume [--interval D]
georotate nodes [--center X] [--radius KM] [--refresh]
georotate config [show | import FILE | set KEY VALUE]
georotate verify               live IPv4/IPv6/DNS leak check
georotate stop                 end session: tunnel down, watcher stops
georotate restore              stop + sweep leftovers + verify clean state
georotate doctor               environment + leftover diagnostics
georotate version | --help
```

- `--dry-run` on `start`, `rotate`, `stop` and `restore` prints every command
  and the generated config (private key redacted) and changes nothing.
- Read-only commands (`status`, `nodes`, `verify`, `config show`, `doctor`,
  `help`) run unprivileged. Mutating commands require an elevated terminal or
  root and say so if missing.
- `restore` works **offline** (local commands only). It handles:
  - a registered but stopped service;
  - tagged iptables leftovers;
  - a stale watcher;
  - a missing state file.

  Manual fallback, documented in README:
  - Windows: `wireguard /uninstalltunnelservice georotate`
  - Debian: `wg-quick down georotate`

### 5.10 Files and privacy

| | Windows | Debian |
|---|---|---|
| Directory | `%ProgramData%\georotate\` (ACL: SYSTEM/Admins full, Users read) | `/var/lib/georotate/` (0755) |
| Secret | `georotate.conf` (SYSTEM/Admins only) | `/etc/wireguard/georotate.conf` (0600) |

Directory contents:
- `config.json`: user defaults.
- `state.json`: session, center coords and city, current relay, last 3
  **exit** IPs, failures, next rotation time.
- `relays.json`: cache.
- `watcher.log`: rotation events only, capped at 256 KB.

Never stored: the real IP, browsing data, account number.

Network requests made by georotate, all HTTPS with timeouts, are exactly:
- `api.mullvad.net` (relay list);
- `am.i.mullvad.net` (center detection, verification);
- ICMP to relay IPs.

There is no telemetry.

### 5.11 Verification (`verify`)
This mirrors Mullvad's own connection-check page (mullvad.net/en/check). The
mechanism was read from that page's JavaScript and probed live on 2026-12-06.

1. `GET https://am.i.mullvad.net/config` returns `dns_leak_domain`,
   `ipv4_url` (`https://ipv4.am.i.mullvad.net`) and `ipv6_url`
   (`https://ipv6.am.i.mullvad.net`).
2. **IPv4:** `GET <ipv4_url>/json` returns `ip, city, country, mullvad_exit_ip,
   blacklisted, organization`. PASS when `mullvad_exit_ip == true`.
3. **IPv6:** `GET <ipv6_url>/json` with a short timeout:
   - Mullvad answer: PASS.
   - Non-Mullvad answer: **LEAK**.
   - Timeout or failure: "IPv6 blocked / unavailable (no leak)".
4. **DNS:** 6× `GET https://<random-uuid-hex>.<dns_leak_domain>` with
   `Accept: application/json`. Each request forces the OS resolver to look up
   a never-seen name. The server answers with the resolvers that asked:
   `[{ip, mullvad_dns, organization, country, city, quad9_dns}]`. De-duplicate
   by `ip`. **LEAK** if any entry has `mullvad_dns == false`. Go on Windows
   resolves through the OS resolver, so this exercises the same path apps use.
5. `verify` prints the resolver organizations (not stored). Results are kept
   in state only as pass/fail plus a timestamp.

Dev-network note: this network has no IPv6 egress (probe timed out), so a
real IPv6 test here can only show the "blocked/unavailable" state.

### 5.12 Output style
- Two-space margin and a header line `georotate · <command>`.
- Thin rule `────`, aligned label column.
- `✓ ✗ !` step markers during `start`/`rotate`.
- Color only on state words: green Connected, yellow Degraded/Paused, red
  Disconnected/LEAK.
- `NO_COLOR` env var or a non-TTY gives plain text with the same layout.
- Windows enables VT processing and UTF-8 output; it falls back to ASCII
  markers if VT cannot be enabled.

Every value shown is measured, and its age is labeled: "verified 2m ago",
"latency at connect".

```
  georotate · status
  ────────────────────────────────────────────
  Status          ● Connected
  Mode            Session
  Network         Ethernet (Ethernet 2)
  Public IP       138.199.60.41   verified 2m ago
  Exit location   Singapore, SG   sg-sin-wg-004
  Center          Jambi, ID  (-1.61, 103.61)
  Radius          500 km
  Distance        324 km
  Latency         19 ms           at connect
  Handshake       41 s ago
  Kill switch     On
  Auto rotation   Off
  Next rotation   Manual · georotate rotate
  ────────────────────────────────────────────
  Connection active. Your IP stays the same until
  you rotate or end the session.
```

### 5.13 Repository and distribution
- Flat layout: `main.go`, `ui.go`, `geo.go`, `relays.go`, `select.go`,
  `wgconf.go`, `tunnel.go`, `tunnel_windows.go`, `tunnel_linux.go`,
  `state.go`, `watch.go`, `verify.go`, `data/cities.tsv.gz`, and
  `tools/gencities` (a script that rebuilds the city extract from GeoNames).
- License: **MIT**. It is compatible with Go (BSD-3) and x/sys (BSD-3).
  GeoNames data is CC BY 4.0, with attribution in README and NOTICE.
  WireGuard tools are invoked, not linked, so their licenses do not apply to
  our code.
- Repository docs: README (install, usage, troubleshooting, known
  limitations, privacy statement), SECURITY.md, CONTRIBUTING.md,
  CHANGELOG.md, `.gitignore`, `config.example.json`.
- CI: GitHub Actions running `go vet` + `go test` on windows-latest,
  ubuntu-latest and a `debian:stable` container.
- Release workflow on tag: builds windows/amd64, windows/arm64, linux/amd64
  and linux/arm64 with `CGO_ENABLED=0 -trimpath`, plus `SHA256SUMS`, using
  the preinstalled `gh` CLI. No third-party release actions.
- Push, tag and release commands are prepared in docs but **not run**
  without the user's approval.

## 6. Security and privacy summary
- Audited crypto only (WireGuard). No custom crypto or protocol.
- Least privilege: read-only commands run unprivileged, and the secret file
  is admin/root-only.
- Imported configs can never execute scripts.
- API data is validated before it is written into configs.
- `exec` is called with an argument list, never a shell string. On Debian,
  `PostUp` lines are built from constants and validated values only.
- The private key is redacted in all output and dry-runs.
- SECURITY.md: install the binary to an admin-only path (Program Files,
  /usr/local/bin), because an elevated watcher re-executes it.
- Honest scope statement: georotate improves network privacy. It does not
  provide anonymity or protect against malware, phishing, browser
  fingerprinting, account tracking or doxxing. It also hides the user's IP
  from websites but not from Mullvad.

## 7. Testing plan and labels

Results will be reported in four buckets: **real**, **simulated**,
**failed**, **not yet possible**.

- **Automated (simulated, CI)** covers:
  - Haversine against reference distances;
  - city lookup and ambiguity;
  - center and radius validation;
  - interval parsing and the 30 s floor;
  - selection exclusions, empty radius and single-node warning;
  - import validation (rejects scripts and non-Mullvad peers);
  - config rendering per OS and kill-switch/LAN variant;
  - rotation command order and rollback, via a fake command runner;
  - state round-trip.
- **Real, on this Windows machine**, after the user installs WireGuard and
  imports a Mullvad config, and only with explicit approval:
  1. `doctor`, then `start --dry-run`, then snapshot routes and DNS.
  2. `start`, then `verify`.
  3. Close the terminal and reopen, then `status` (persistence check).
  4. `rotate` with measured switch time.
  5. Auto mode at 30 s for a few cycles, plus pause and resume.
  6. Kill switch: break the endpoint and confirm requests fail instead of
     showing the real IP.
  7. `restore`, then compare the routes and DNS snapshot.
  8. CPU and RAM sampling throughout.
- **Order:** an early real spike of H1–H3 runs right after the session path
  (`start`/`stop`/`restore`/`rotate`) is built and unit-tested, **before** the
  watcher and auto mode. If the spike is not possible yet, those parts are
  built against the fake runner and marked "real test pending".
- **Hypotheses the real test must confirm** (fallbacks noted):
  - H1: `wg.exe set` works live on WireGuard for Windows (fallback: §5.6
    restart path).
  - H2: WFP filters stay through peer changes.
  - H3: the 10.64.0.1/32 pre-handshake works.
  - H4: manual start type ends the session at shutdown.
  - H5: the detached watcher survives terminal close.
  - H6: the ICMP raw socket works as admin on Windows.
- **Not possible here:** Debian real-network tests (no Debian host, WSL or
  Docker), and Wi-Fi/hotspot (machine is on Ethernet). A manual test
  checklist ships in the docs for these.

## 8. Calls made by the builder (please check)
1. The name `georotate`.
2. Mullvad config is imported from a file downloaded by the user. The tool
   never handles the account number.
3. Session and manual share one code path and differ only in wording.
4. Persist default = `session` (ends at shutdown). `reboot` is opt-in.
5. Auto-rotation minimum 30 s, recommended ≥ 5 min (to be re-evaluated with
   measured switch time).
6. `PersistentKeepalive = 25` (≈ 32 bytes every 25 s).
7. Status shows the last verified exit (with its age) instead of calling the
   network on every `status`. `verify` does the live check.
8. On Windows, `--allow-lan` requires `--kill-switch off` (WireGuard limitation).
9. The center city database is embedded offline (≈ 0.6 MB compressed) so
   `--center "City"` never sends the user's place name anywhere.
10. With the kill switch on, Windows never uses the leaking restart fallback.
    Rotation is refused instead (§5.6).
11. TCP-only and IPv6-only networks are out of scope for v1. The UDP port is
    configurable for restrictive Wi-Fi (§5.7a).
12. Linux target: Debian 12/13, amd64/arm64. georotate never installs packages
    itself (§5.7b).

## 9. Left to the builder
Exact flag spellings beyond those above, internal function boundaries, test
fixtures, the precise wording of messages, and the interactive menu layout
within the style in §5.12.

## 10. Downloads this work will need (approval requested with the design)
- Go module `golang.org/x/sys` (BSD-3, via `go get`).
- GeoNames `cities15000.zip` (≈ 3 MB, CC BY 4.0) from `download.geonames.org`,
  to generate the embedded extract.
- Later and separately: WireGuard for Windows (official MSI from
  wireguard.com), which the **user** installs before real tests.
