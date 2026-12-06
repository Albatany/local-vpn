# georotate: free exit nodes via a config pool (Proton VPN Free)

Addendum to [2026-12-06-georotate-design.md](2026-12-06-georotate-design.md).
Everything in the main design still applies unless this document changes it.

## 1. Intent and why

The maintainer cannot pay for Mullvad and does not want to spend money on
this project. A real test with an unpaid Mullvad account showed the relays do
not complete the handshake. georotate needs a **free** source of real,
authorized exit nodes. The rest of the requirements stay the same: the whole
operating system routed, Windows and Debian, a kill switch, rotation inside a
radius, and honest verification.

## 2. Goals, non-goals, anti-goals

**Goals**
- Rotate the whole system's IP for free, using WireGuard configs that the
  user downloads from their own Proton VPN Free account.
- Keep Mullvad support exactly as it is.
- Keep every protection the main design has: kill switch, DNS and IPv6 leak
  protection, verification, restore.

**Non-goals**
- Fetching Proton's server list. Its API refuses clients that do not identify
  as a Proton app, and georotate will not impersonate one.
- Creating accounts, or handling Proton passwords.
- Testing other WireGuard providers. The pool is generic, but only Proton
  Free is documented and tested.

**Anti-goals** (failure even if it "works")
- A rotation that sends traffic outside the tunnel, even for a moment.
- Storing the user's real IP in readable form.
- Claiming that a check passed when it could not tell.

## 3. Verified facts and open hypotheses

| Fact | Source |
|---|---|
| Proton Free: unlimited data, 1 device, servers in about 10 countries, including Singapore (323 km from Jambi) and Japan | protonvpn.com/free-vpn, free-vs-paid; third-party list |
| Free accounts can download WireGuard `.conf` files ("only VPN option: VPN Accelerator") | protonvpn.com/support/wireguard-configurations |
| Configs name the server in a `[Peer]` comment (`# CH#600`, `# US-CA#33`), and use `Address = 10.2.0.2/32`, `DNS = 10.2.0.1` | third-party examples; confirm on real files |
| Proton's server list API needs an app-version header | tested: HTTP 400, code 5002 |

Open hypotheses, to be tested with the user's real configs:
- **H7.** A Free account can pick specific free servers when downloading.
  If it cannot, the pool holds whatever servers the user can get.
- **H8.** WireGuard for Windows accepts a live private-key change through
  `wg.exe set` while the WFP kill switch stays active.
- **H9.** Proton's single-device limit allows a sequential switch: remove the
  old peer, then add the new one.
- **H10.** On Proton, the verify heuristics in §5.6 separate a tunnel from a
  leak.

## 4. Approaches (picked: A)

- **A. Proton VPN Free through a config pool.** Free and official. Keeps the
  WireGuard architecture and the kill switch that was just tested. Limits:
  1 device, few countries, location known only per country, server list
  not public. **Picked by the maintainer.**
- B. Tor. Free with no account, but only 21 exits near Jambi, country-level
  location, not system-wide on Windows without third-party components, and
  TCP only.
- C. Mullvad only. No new code; a full test needs payment.

Rejected outright: Cloudflare WARP (no location choice), VPN Gate and public
proxies (untrusted relays), free cloud VMs (need a card; one region).

## 5. Design

### 5.1 Provider

- New setting `provider`: `auto` (default) | `mullvad` | `pool`.
- `auto` means: use the pool when it has at least one entry, otherwise
  Mullvad.
- It can be changed with `config set provider …` or `start --provider …`.
- `status` and `doctor` show the provider in use.

### 5.2 Importing into the pool

```
georotate config import [--dry-run] [--city "Name[, CC]"] <file.conf|file.zip|folder> ...
```

**Routing.** A config whose peer key is a Mullvad relay goes to the Mullvad
identity, as today. Every other config goes to the pool.

**Validation.** Each pool config must pass all of these, or it is rejected
with the reason. This is a trust boundary.
- Exactly one `[Peer]`.
- A valid base64 `PublicKey`.
- `Endpoint` is an IPv4 literal with a port. Hostnames are rejected, because
  resolving them outside the tunnel would leak.
- `AllowedIPs` includes `0.0.0.0/0`, so the config is a full tunnel.
- `Address` is an IPv4 `/32`, optionally with IPv6.
- `DNS` has at least one IPv4 address.

Scripts and unknown keys are dropped and reported.

**Storage.** Split so read-only commands keep working unelevated (main
design §5.9):
- `pool.json` in the data folder (readable by users): name, location,
  endpoint, peer public key, address, DNS. Nothing secret.
- `secret/pool-keys.json` (administrator only): peer key → private key.
- An entry already in the pool (same peer key) is replaced.
- The pool holds at most 64 entries.
- `--dry-run` validates without saving and needs no elevation.

**Location.**
- If a `[Peer]` comment starts with a 2-letter country code (`SG-FREE#12`,
  `JP#3`, `US-CA#33`), the location is the most populous city of that country
  in the embedded GeoNames data. It is shown as approximate (`≈ Singapore`).
- `--city` overrides that, for all files in the same command.
- If neither gives a location, the config is rejected with a message asking
  for `--city`.
- The entry name is the comment (`SG-FREE#12`), or the file name if there is
  no comment.

`config show` lists entries with name, location and endpoint, never keys.
`config pool clear` empties the pool.

### 5.3 Selection

- Pool entries become candidates exactly like relays.
- A new field `Relay.Port` carries the entry's endpoint port. `0` keeps the
  Mullvad port setting.
- Radius, random or latency preference, exclusions and the "never widen"
  rule are unchanged.
- `nodes` lists pool entries in the radius, with latency measured against
  the endpoint.

### 5.4 Connecting

`start` builds the tunnel from the chosen entry: its key, address, DNS,
endpoint and port. The kill switch rules (Windows WFP, Linux iptables) are
the same as for Mullvad.

**Baseline for verification (pool only).** Before the tunnel goes up, one
request to `am.i.mullvad.net/json` records the real IP and the ISP's
organization.
- Only `HMAC-SHA256(k, value)` of each is stored in `state.json`. The key `k`
  is 32 random bytes kept in `secret/` (administrator only).
- `state.json` is readable by local users, so it never holds the real IP.
- If the baseline request fails, `start` stops before changing anything.
- The baseline is used only where georotate runs elevated (`start`,
  `rotate`, the watcher, elevated `verify`). A new exit is accepted only if
  its HMAC differs from the real IP's, and only then stored as the session's
  exit IP.

### 5.5 Rotation (pool)

- Minimum auto interval for the pool: **5 minutes** (Mullvad keeps 30 s).
  Proton's limits for Free accounts are unknown, and a free service should
  not be hammered. Revisited after the real test (H9). Failover `next` keeps
  the existing backoff (1, 2, 4, 8, 15 min).
- Live switching works only between entries with the same `Address`; other
  entries are skipped as rotation targets. Proton uses 10.2.0.2 everywhere.
  A different address would need a tunnel restart, which the main design
  refuses while the Windows kill switch is on.
- The switch is a single `wg set georotate private-key <file>`, with the
  old peer removed and the new peer added on `0.0.0.0/0,::/0`. The key file
  is a temporary file in `secret/`, deleted right after.
- georotate then waits for the handshake (10 s).
- If there is no handshake, the same single command restores the old key and
  peer, and the failure is reported.
- The interface, routes, DNS and kill switch never change, so traffic
  between the two steps goes nowhere. It never goes outside the tunnel.
- Downtime is about one handshake. Existing connections break, as the main
  design already says.
- Mullvad keeps the pre-handshake swap from main §5.6. It is not used for
  the pool, because two simultaneous sessions may break Proton's
  single-device limit (H9).

### 5.6 Verification (pool)

A check passes only on a **positive match** with the session's exit. A
mismatch that is not provably the real connection is shown as
**unverified**, never as pass.

| Check | Pass | Leak | Unverified | Error |
|---|---|---|---|---|
| IPv4 | equals the session's exit IP | (elevated) HMAC equals the real IP | differs from the exit IP; unelevated cannot tell more | request failed |
| IPv6 | blocked, or its organization equals the exit's | (elevated) organization HMAC equals the real ISP | another organization | config fetch failed |
| DNS | every resolver's organization equals the exit's | (elevated) a resolver's organization HMAC equals the real ISP | any other organization (listed by name) | no resolvers |

- `verify` exits 1 on leak or unverified while connected, as today.
- Without an active pool session, `verify` reports plainly, as it does
  today.
- **Known limits, documented:** a provider that resolves DNS through another
  company shows "unverified" (H10 tells which). If the ISP assigns a new real
  IP mid-session, only the positive match still works. The kill switch
  remains the primary protection.
- The Mullvad rules are unchanged.

### 5.7 What the user does (once)

1. Create a free Proton account. They do this themselves; it needs an email
   and a password.
2. On account.protonvpn.com, under Downloads → WireGuard configuration,
   download configs for several free servers. Singapore is preferred, since
   it is within 500 km of Jambi; other countries are optional. Default
   options, platform Windows.
3. Put the files in one folder and import it. Then delete the files.

## 6. Testing

- **Unit (TDD):**
  - pool parsing and validation, including hostname endpoints, split
    tunnels, missing DNS, scripts and oversize files;
  - location from the comment, and `--city`;
  - the provider `auto` rule;
  - candidates and port;
  - order of the rotation command, and rollback on handshake timeout;
  - verify statuses: positive match, leak, unverified (elevated and not);
  - the baseline is never stored in plain text.
- **Real, Windows, with the local dead-man switch:**
  - import the real configs (H7 recorded);
  - `start` → IP changes (verify: IPv4 pass);
  - rotations with a probe every 250 ms (kill switch during the switch,
    downtime measured, H8/H9);
  - `verify` DNS and IPv6 (H10);
  - `stop`, `restore`, network snapshot identical.
- Labels: real, simulated, failed, not possible, as in `docs/testing.md`.

## 7. Calls I made (please check)

- The provider is generic ("pool"). Proton Free is the only documented
  source.
- Location precision is per country unless `--city` is given.
- The pool uses an abrupt swap: roughly 0.1–1 s of downtime, with no
  traffic outside the tunnel. Mullvad keeps the pre-handshake swap.
- The baseline is stored only as an HMAC. Pass needs a positive match with
  the exit; anything else is "unverified" or "leak".
- Pool auto-rotation minimum interval: 5 minutes.
- Non-secret pool data is user-readable; private keys stay admin-only.
- `auto` prefers the pool when it is non-empty.

## 8. Left to the builder

Exact file layout, names of helper functions, and wording of messages (in
the main design's output style).
