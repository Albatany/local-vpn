# <div align="center"> <img width="420" height="120" alt="georotate-logo" src="https://github.com/user-attachments/assets/3fe0560c-43f2-48b3-af30-ba72bd30dc44" /> </div>


[![CI](https://github.com/Albatany/local-vpn/actions/workflows/ci.yml/badge.svg)](https://github.com/Albatany/local-vpn/actions/workflows/ci.yml)

**Geographic IP rotation from the command line.** georotate routes all of your
device's traffic through a real WireGuard exit node, chosen at random **inside
a radius you set** around a fixed center, and changes it **only when you
decide**: once per session, on demand, or on an interval.

Exit nodes come from either:
- **Proton VPN Free** (free): WireGuard configs you download from your own free
  Proton account. See [Set up Proton VPN Free](#set-up-proton-vpn-free-free).
- **[Mullvad VPN](https://mullvad.net)** (paid): every relay, with city
  coordinates, from one account key.

Illustrative example (relay names and distances from the real relay list; IP and timings are examples):

```
  georotate · start
  ────────────────────────────────────────────
  ✓ Center        Jambi City, ID  (-1.60, 103.62)
  ✓ Relays        492 active · 6 within 500 km
  ✓ Selected      sg-sin-wg-004 · Singapore · 323 km · 19 ms
  ✓ Tunnel        up · persistence session
  ✓ Handshake     0.4 s
  ✓ Verified      exit 138.199.60.41 · Singapore, Singapore · Mullvad
  ────────────────────────────────────────────
  Connection active. Your IP stays the same until
  you rotate or end the session.
```

- Single small binary (Windows and Debian), no GUI, no daemon unless you use auto mode.
- WireGuard does the networking: the official WireGuard tools apply and remove routes, DNS and
  the kill switch. On Debian, georotate supplies the kill-switch rules that wg-quick applies;
  they are tagged `georotate` so `restore` can find leftovers. georotate never edits other
  network settings.
- Kill switch, DNS and IPv6 leak protection, and a live leak check (`georotate verify`).
- No telemetry, no tracking, no browsing logs.

> georotate is an independent open-source project. It is **not affiliated with Mullvad or Proton**.

## Contents

- [How it works](#how-it-works)
- [Requirements and costs](#requirements-and-costs)
- [Install](#install)
- [Set up Proton VPN Free (free)](#set-up-proton-vpn-free-free)
- [Set up your Mullvad config](#set-up-your-mullvad-config)
- [Quick start](#quick-start)
- [Modes](#modes)
- [Radius and center](#radius-and-center)
- [Commands](#commands)
- [Kill switch, DNS, IPv6 and LAN](#kill-switch-dns-ipv6-and-lan)
- [Privacy](#privacy)
- [Known limitations](#known-limitations)
- [Troubleshooting](#troubleshooting)
- [Testing safely](#testing-safely)
- [License](#license)

## How it works

```
   your apps ──► WireGuard tunnel "georotate" ──► Mullvad relay (inside radius) ──► internet
                 (official WireGuard tools:          chosen at random from
                  routes, DNS, kill switch)          api.mullvad.net relay list

   georotate:  pick relay (Haversine distance from your center)
               write tunnel config ──► start OS tunnel service
               rotate = live peer swap (wg set), no teardown
               verify = am.i.mullvad.net (IPv4, IPv6, DNS leak test)
```

1. georotate downloads Mullvad's public relay list. Each relay comes with
   its city coordinates.
2. It keeps the active relays whose city is within your radius, measured
   with the Haversine formula from your center.
3. It picks one at random and avoids the relay and exit IPs you used most
   recently.
4. It writes a WireGuard config and starts the tunnel as an **OS service**.
   On Windows that is WireGuard for Windows' tunnel service; on Debian it is
   `wg-quick@georotate`. The session therefore survives closing the terminal.
5. To rotate, georotate first completes a handshake with the new relay
   through the in-tunnel gateway only. It then moves all traffic to the new
   relay in one step and removes the old one. The tunnel, DNS and kill switch
   stay up throughout.

## Requirements and costs

| | Windows 10/11 | Debian 12 / 13 (amd64, arm64) |
|---|---|---|
| Tunnel | [WireGuard for Windows](https://www.wireguard.com/install/) (official MSI) | `sudo apt install wireguard-tools iptables` |
| DNS manager | built in | systemd-resolved, or `sudo apt install openresolv` |
| Rights | an elevated terminal (*Run as administrator*) to connect | `sudo` to connect |

You also need exit nodes from one of these:

| | Proton VPN Free | Mullvad |
|---|---|---|
| Cost | **free** (unlimited data) | paid: €5/month at the time of writing |
| Locations | about 10 countries, free servers only | every Mullvad relay (about 50 countries) |
| Servers georotate uses | the configs you download (one server each) | the whole relay list, automatically |
| Location precision | country (`≈ Rotterdam, NL`), or `--city` | city |
| Rotation | key and peer switched in one step (about one handshake of downtime) | pre-handshake, then switch |
| Devices | 1 at a time | 5 |
| Verify | positive match with the session's exit | Mullvad's own exit and DNS flags |

Why not other free sources?
- Public proxy lists are untrusted.
- VPN Gate is volunteer-run and keeps logs of visited hostnames.
- Tor is not system-wide on Windows and carries TCP only.
- Cloudflare WARP cannot choose an exit location.

## Install

1. Download the binary for your system from
   [Releases](https://github.com/Albatany/local-vpn/releases), along with
   `SHA256SUMS`.
2. Verify the checksum:
   ```powershell
   Get-FileHash .\georotate_0.1.1_windows_amd64.exe -Algorithm SHA256   # compare with SHA256SUMS
   ```
   ```bash
   sha256sum -c SHA256SUMS --ignore-missing
   ```
3. Put it in a folder that only administrators can write to. The elevated
   watcher re-runs this binary, so a user-writable location would be a
   privilege-escalation risk.
   - **Windows:** `C:\Program Files\georotate\georotate.exe` (add the folder to `PATH`)
   - **Debian:** `sudo install -m 0755 georotate_0.1.1_linux_amd64 /usr/local/bin/georotate`
4. Run `georotate doctor` to check the requirements.

### Debian quick start (Proton VPN Free)

```bash
# 1. Requirements (skip openresolv if you use systemd-resolved; doctor tells you)
sudo apt install wireguard-tools iptables openresolv curl

# 2. Download, verify, install (use linux_arm64 on ARM laptops)
cd ~/Downloads
curl -fLO https://github.com/Albatany/local-vpn/releases/download/v0.1.1/georotate_0.1.1_linux_amd64
curl -fLO https://github.com/Albatany/local-vpn/releases/download/v0.1.1/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
sudo install -m 0755 georotate_0.1.1_linux_amd64 /usr/local/bin/georotate

# 3. Check, import your Proton configs (a folder of .conf files), connect
sudo georotate doctor
sudo georotate config import ~/Downloads/proton
sudo georotate start --center Jambi --radius 500
sudo georotate verify

# If anything goes wrong
sudo georotate restore          # manual fallback: sudo wg-quick down georotate
```

A free Proton account allows one device at a time: do not connect the same
configs on two machines at once.

Building from source requires Go 1.26 or later:
```bash
git clone https://github.com/Albatany/local-vpn.git
cd local-vpn
go build -trimpath -o georotate .    # use -o georotate.exe on Windows
```

## Set up Proton VPN Free (free)

1. Create a free account at proton.me (you do this yourself; georotate never
   asks for your email or password).
2. Sign in at account.protonvpn.com and go to **Downloads → WireGuard
   configuration**. Choose platform **Windows** (also fine for Linux), keep
   the default options, and download a config for each **free** server you
   want to rotate between. Two or more are needed to rotate.
3. Put the `.conf` files in one folder and import it in an elevated
   terminal (or with `sudo`). `--dry-run` checks them first, unelevated:
   ```
   georotate config import --dry-run C:\Users\you\Downloads\proton
   georotate config import C:\Users\you\Downloads\proton
   ```
4. **Delete the downloaded files.** They contain your private keys.

georotate reads the server name from each file (`# NL-FREE#223`) and places it
at the largest city of that country, marked approximate. Pass `--city
"Amsterdam"` to set it yourself. With a non-empty pool, `provider auto` uses
it; switch with `georotate config set provider mullvad|pool`.

georotate rejects configs that could leak: hostname endpoints (resolved
outside the tunnel), split tunnels, and configs without DNS. Free servers can
be busy; if a handshake fails, try again or rotate.

Disconnect any other VPN app (the Proton or Mullvad app) before
`georotate start`: georotate records your normal connection just before it
connects, so it can tell a leak from the tunnel.

## Set up your Mullvad config

1. Sign in at mullvad.net, then go to **Downloads → WireGuard configuration**.
2. Generate a key and download a config for **any one** server, or the
   `.zip` for a city or country. georotate uses only the key and the tunnel
   address from it. That pair is valid on every Mullvad relay.
3. Import it in an elevated terminal (or with `sudo`). `--dry-run` checks the
   file first without saving anything and needs no elevation:
   ```
   georotate config import --dry-run mullvad_wireguard_windows_sg_sin.zip
   georotate config import mullvad_wireguard_windows_sg_sin.zip
   ```
   The Mullvad account needs paid time. Without it the connection fails at
   the handshake, which looks the same as a blocked port: georotate reports
   "no answer", names both causes and restores your connection.
4. **Delete the downloaded file.** It contains your private key. georotate
   keeps its own copy, readable only by administrators/root.

georotate never asks for your Mullvad account number. Any scripts in the file
(`PostUp` and similar) are discarded and never run.

## Quick start

```
georotate start                                   # session mode, 500 km around your approximate location
georotate start --center "Jambi" --radius 500     # around a city (offline lookup)
georotate start --center "-1.61,103.61" --radius 1000
georotate start --mode manual --radius 100        # change only when you ask
georotate start --mode auto --radius 500 --interval 5m

georotate rotate      # new exit node now
georotate status      # what is connected, verified exit, handshake age
georotate verify      # live IPv4 / IPv6 / DNS leak check
georotate stop        # end the session, normal connection back
```

Run `georotate` with no arguments in a terminal for an interactive menu.

## Modes

| Mode | IP changes when | If the exit node fails | Background process |
|---|---|---|---|
| `session` (default) | only when you run `rotate`, start a new session, or change settings | WireGuard keeps retrying the **same** node | none |
| `manual` | only when you run `rotate` | retries the same node | none |
| `auto` | every `--interval` (minimum 30s, 5m or more recommended) | switches to another node in the radius, with backoff | detached watcher |
| `custom` | interactive wizard exposing every option below | as chosen | if needed |

- Session and manual behave the same on the network. The difference is what
  `status` tells you.
- `pause` and `resume [--interval 10m]` control auto mode without starting over.
- **Every rotation breaks existing connections** (downloads, calls, logins),
  because your public IP changes. Use session or manual mode when you need a
  stable IP.

Options:
- `--prefer random|latency`, `--max-latency MS`
- `--failover same|next`
- `--kill-switch on|off`, `--allow-lan`
- `--persist session|reboot`: by default the session ends at shutdown.
- `--port N`: any UDP port Mullvad accepts, such as 53 or 123 on restrictive Wi-Fi.

## Radius and center

The center is fixed for the whole session. Choose it with `--center`:

| `--center` | Meaning |
|---|---|
| `auto` (default) | your approximate location, from your public IP *before* connecting |
| `initial` | the location detected the first time you used georotate |
| `"Jambi"` or `"London, CA"` | a city from an embedded GeoNames database (no network request) |
| `"-1.61,103.61"` | exact coordinates |

The radius is any distance in km greater than 0 and up to 20038.
- Write `1000`, not `1.000` or `1,000`. Ambiguous numbers are rejected rather
  than misread.
- Distance is measured from your center to the relay's **city** as published
  by Mullvad. It is not the exact datacenter.

**If no relay is inside your radius, georotate says so and names the nearest
one. It never widens the radius by itself.** Real numbers from Jambi,
Indonesia:

| Radius | Exit nodes |
|---|---|
| 50 km | 0 (nearest: Singapore, 323 km) |
| 500 km | 6 (Singapore) |
| 1000 km | 10 (Singapore, Kuala Lumpur, Jakarta) |

Use `georotate nodes --center "Your City" --radius 1000` to explore before
connecting. Small radii (5–50 km) only work if you are near a city that has
Mullvad servers.

## Commands

| Command | What it does | Needs admin/root |
|---|---|---|
| `start [flags]` | connect | yes |
| `rotate` | change exit node now | yes |
| `status` | session, last verified exit, handshake | no |
| `verify` | live IPv4 / IPv6 / DNS leak test | no |
| `nodes [--center] [--radius] [--refresh]` | list exit nodes in a radius | no (latency needs admin) |
| `pause` / `resume [--interval]` | control auto rotation | yes |
| `stop` | end session, remove tunnel | yes |
| `restore` | stop + remove leftovers + reset, works offline | yes |
| `config [show \| import FILE \| set KEY VALUE]` | settings and Mullvad config | `import`/`set`: yes |
| `doctor` | check requirements and leftovers | no |

`start`, `rotate`, `stop` and `restore` accept `--dry-run`. It prints what
would happen (private key redacted) and changes nothing.

Config keys for `config set`:
- `mode`, `radius_km`, `center`, `interval`
- `prefer`, `max_latency_ms`, `failover`
- `kill_switch`, `allow_lan`, `persist`, `port`

See `config.example.json`.

## Kill switch, DNS, IPv6 and LAN

- **Kill switch (default on).** While the tunnel exists, traffic cannot leave
  outside it.
  - Windows: WireGuard's built-in firewall kill switch.
  - Debian: Mullvad's documented iptables rules, tagged `georotate`.

  If a relay stops answering, your traffic is blocked. It does not silently
  fall back to your real IP.
- **Kill switch off** keeps the internet working if the tunnel service stops,
  at the cost of exposing your real IP. georotate warns you.
- **DNS** goes through Mullvad's in-tunnel resolver (10.64.0.1). On Windows
  the kill switch also blocks DNS to any other server.
- **IPv6** is always routed into the tunnel. If the tunnel has no IPv6, IPv6
  is dropped rather than leaked.
- **LAN devices** (printers, NAS) are blocked while the kill switch is on.
  - Debian: `--allow-lan` adds exceptions.
  - Windows: WireGuard's kill switch cannot exempt the LAN, so `--allow-lan`
    requires `--kill-switch off`.
- **Hotel and airport Wi-Fi login pages** are blocked by the kill switch. Run
  `georotate stop`, log in, then run `georotate start` again.

## Privacy

georotate improves your **network privacy**: websites and the local network
see a Mullvad IP instead of yours, and your DNS goes to Mullvad.

It does **not** make you anonymous. It does not protect against:
- malware or phishing;
- browser fingerprinting, or tracking through accounts you sign in to;
- cyberattacks on your device, or doxxing.

Mullvad, not your ISP, can see your connection metadata.

What georotate stores, all locally:
- settings;
- the session center (coordinates and city);
- the current relay;
- the last 3 Mullvad exit IPs;
- a small rotation log.

It never stores your real IP, the sites you visit, or your Mullvad account
number.

The only network requests georotate makes:

| Endpoint | Why |
|---|---|
| `api.mullvad.net/app/v1/relays` | relay list (cached 24 h) |
| `am.i.mullvad.net` (`/json`, `/config`, `ipv4.`/`ipv6.` hosts, `*.dnsleak…`) | approximate center, exit verification, leak test |
| ICMP echo to relay IPs | latency |

There is no telemetry.

## Known limitations

- Needs outbound UDP. **TCP-only networks** are not supported in v1.
- IPv6-only networks without NAT64 are not supported. The endpoint is IPv4.
- Exit locations are city-level. The location websites show comes from
  GeoIP databases and can differ from the relay's city.
- The auto-rotation watcher does not restart after a reboot. The tunnel does
  (with `--persist reboot`) and stays on its last node; run `georotate resume`.
- No zero-downtime claim. New connections switch within about one handshake,
  but existing connections break when the IP changes.
- Linux kill switch covers traffic from this machine (iptables `OUTPUT`).
  Containers or VMs that route through the host (`FORWARD`) are not covered.
- **Tested for real with Proton VPN Free** on Windows 11 (Ethernet) and
  Debian 13 (Wi-Fi): IP change, rotation between servers, kill switch and
  leak checks; auto mode on Windows. **Not yet tested** through a paid Mullvad
  account, on public Wi-Fi/hotspots, or across a reboot. See [docs/testing.md](docs/testing.md) for exactly what has and
  has not been tested.

### Proton VPN Free (pool) specifics

- Only the servers you imported are used; their location is the country's
  largest city unless you gave `--city`.
- Rotation switches key and peer in one `wg set`: about one handshake without
  traffic (never outside the tunnel). Only servers with the same tunnel
  address can be switched live; Proton uses 10.2.0.2 for all of them.
- Auto rotation is at most every 5 minutes on the pool. Proton's limits for
  free accounts are not published.
- `verify` passes only when the current IP is the session's exit and the DNS
  resolvers belong to the same organization; otherwise it says *unverified*.
  georotate keeps a keyed hash of your real IP and ISP (never the plain
  values) to detect a leak; reading it needs an elevated terminal.

## Troubleshooting

| Problem | Fix |
|---|---|
| `Handshake: no answer` on start | Restrictive network: `georotate start --port 53` (or `--port 123`) |
| No internet after a crash | `georotate restore`. Manual fallback: Windows `wireguard /uninstalltunnelservice georotate`; Debian `sudo wg-quick down georotate` |
| `no exit node within … km` | Increase `--radius`; the message names the nearest node and distance |
| `verify` shows a DNS leak | Your system resolver is not using Mullvad DNS: run `georotate restore`, then `start` again. Note that browsers with "secure DNS" (DoH) bypass the system resolver entirely; turn it off or point it to Mullvad's DoH |
| `this command changes network settings` | Use an elevated terminal (Windows) or `sudo` (Linux) |
| `cannot detect your location while connected` | Use `--center initial`, a city, or coordinates |
| `DNS=` errors on Debian | `sudo apt install openresolv`, or enable systemd-resolved |

`georotate doctor` checks requirements and leftovers.

## Testing safely

- `georotate start --dry-run` shows the config and steps without changing anything.
- Before the first real connection, make sure you can run
  `georotate restore`. It works offline and touches only what georotate
  created.
- Real test results and the manual checklist are in
  [docs/testing.md](docs/testing.md).

## License

MIT, see [LICENSE](LICENSE). City data © [GeoNames](https://www.geonames.org/),
CC BY 4.0 (see [NOTICE](NOTICE)). WireGuard is a registered trademark of
Jason A. Donenfeld. Mullvad is a trademark of Mullvad VPN AB.
