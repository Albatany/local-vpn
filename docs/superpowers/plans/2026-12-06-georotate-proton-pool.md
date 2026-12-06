# Config Pool (Proton VPN Free) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (chosen: Native). Steps use checkbox (`- [ ]`) syntax.

**Goal:** Free exit nodes: rotate the whole system's IP through WireGuard configs from the user's Proton VPN Free account, with every existing protection kept.

**Architecture:** A "pool" provider next to Mullvad. Pool entries become `Relay` candidates, so radius selection is unchanged. A pool session records an HMAC baseline of the real IP and ISP before the tunnel. Rotation switches key and peer in one `wg set`. Verify passes only on a positive match with the session exit.

**Tech Stack:** Go (stdlib + golang.org/x/sys), WireGuard tools. Flat `package main`.

**Spec:** docs/superpowers/specs/2026-12-06-georotate-proton-free-design.md (addendum to 2026-12-06-georotate-design.md)

## Global Constraints

- Pool entries: max 64. Endpoint must be an IPv4 literal; `AllowedIPs` must include `0.0.0.0/0`; `Address` an IPv4 /32 (+ optional IPv6); `DNS` with at least one IPv4.
- `pool.json` (data dir, 0644) holds no secrets. `secret/pool-keys.json` (0600, admin ACL) maps peer key → private key. `secret/baseline.key` holds 32 random bytes.
- `state.json` never holds the real IP or ISP name, only `HMAC-SHA256(baseline.key, value)` as hex.
- Pool auto-rotation minimum interval: 5 minutes (`PoolMinInterval`). Mullvad keeps 30 s.
- Provider setting: `auto` (default; pool if it has entries, else Mullvad) | `mullvad` | `pool`.
- Verify statuses (pool): `pass` needs a positive match with the session exit; `leak` only when the HMAC matches the baseline (elevated); otherwise `unverified`. Never pass by elimination.
- English for all code and docs; output style as in the main design §5.12.

## Review Focus

1. A pool config with a hostname endpoint, split tunnel or no DNS is rejected (it would leak or bypass the kill switch).
2. The real IP never lands in `state.json` in plain text, including on failure paths.
3. A failed pool rotation restores the old key **and** peer; no window sends traffic outside the tunnel.
4. Temporary private-key files are deleted on every path.
5. Mullvad behaviour is unchanged (all existing tests still pass).

---

### Task 1: Pool parsing, location, storage

**Files:** Create `pool.go`, `pool_test.go`, `testdata/proton_sample.conf` (fake keys, the real Proton layout). Modify `geo.go` (+`LargestCity`), `relays.go` (+`Relay.Port`).

**Interfaces (produces):**
- `type PoolEntry struct { Name, City, Country string; Point Point; Approx bool; Address, DNS, PeerKey, Endpoint string; Port int }`
- `func (e PoolEntry) Relay() Relay` with `Hostname=Name, IPv4=Endpoint, Port=Port, Active=true`
- `func ParsePoolConf(data []byte, fileName, city string) (PoolEntry, string, []string, error)` returns the entry, the private key and the dropped keys
- `func LargestCity(cc string) (Place, bool)`
- `func LoadPool(dir string) ([]PoolEntry, error)`, `func SavePool(dir string, es []PoolEntry) error`
- `func LoadPoolKeys(secretDir string) (map[string]string, error)`, `func SavePoolKeys(secretDir string, m map[string]string) error`
- `func MergePool(old, add []PoolEntry) ([]PoolEntry, error)` replaces by `PeerKey`; error above 64

- [ ] Tests first:
  - `TestParsePoolConfProton`: name `NL-FREE#223`, ≈ Amsterdam (NL, Approx), endpoint and port 51820, DNS 10.2.0.1, address 10.2.0.2/32, private key returned.
  - `TestParsePoolConfRejects`: hostname endpoint, `AllowedIPs = 10.0.0.0/8`, no DNS, two peers, bad key, and no country with no `--city`.
  - `TestParsePoolConfCityOverride`
  - `TestPoolStorageSplit`: `pool.json` contains no private key; the keys file has it; merge replaces; 65 entries is an error.
- [ ] Run, watch fail; implement; run `go test ./...`, watch pass; commit.

### Task 2: Provider setting and import routing

**Files:** Modify `state.go` (`Settings.Provider`, validation, `PoolMinInterval`), `commands.go` (`cmdConfig`, `configImport`, `configShow`, `configSet`), `commands_test.go`.

**Interfaces:**
- `func (a *app) providerFor(s Settings) string` returns `"mullvad"` or `"pool"`.
- `georotate config import [--dry-run] [--city X] <file|zip|folder>...`: Mullvad relay keys go to the identity, everything else to the pool.
- `georotate config pool clear`; `config set provider auto|mullvad|pool`.

- [ ] Tests first:
  - `TestProviderAutoRule`
  - `TestConfigImportRoutesProtonToPool`: a folder holding 2 Proton files plus 1 Mullvad file; dry-run unelevated saves nothing; elevated saves the pool and the identity.
  - `TestConfigPoolClear`
  - `TestPoolAutoIntervalFloor`: pool + auto + 1m is a usage error.
- [ ] Watch fail, implement, pass, commit.

### Task 3: Connect through the pool

**Files:** Modify `commands.go` (`connect`, `verifyExit`, new `exitSource`), `state.go` (`State.Provider, RealIPMAC, RealOrgMAC, ExitOrg`), new `baseline.go` (key + `macOf`), tests.

**Interfaces:**
- `type exitSource struct{ pool bool; relays []Relay; gateway string; list *RelayList; entries map[string]PoolEntry; keys map[string]string }`
- `func (a *app) loadSource(provider string) (*exitSource, error)`
- `func (src *exitSource) spec(r Relay, s Settings, id Identity) (TunnelSpec, error)`
- `func (a *app) baselineKey() ([]byte, error)`, `func macOf(key []byte, v string) string`

- [ ] Tests first:
  - `TestStartPoolConnects`: the rendered config uses the entry's key, DNS 10.2.0.1 and port; state has a MAC, not the plain IP; `ExitIP` and `ExitOrg` are stored.
  - `TestStartPoolRealIPExitIsNotStored`: the same IP before and after gives exit 1 and an empty `ExitIP`.
  - `TestStartPoolBaselineFailureChangesNothing`: no `Up` call.
- [ ] Watch fail, implement, pass, commit.

### Task 4: Pool rotation

**Files:** Modify `tunnel.go` (+`SwitchPeer`), `commands.go` (`rotate` pool path), tests.

**Interfaces:** `func (t *Tunnel) SwitchPeer(old Relay, oldKeyFile string, next Relay, nextKeyFile, allowed string) error`. It runs one `wg set` with `private-key next`, `peer old remove`, `peer next endpoint ip:port allowed-ips … persistent-keepalive 25`. It waits for the handshake; on failure the reverse command restores the old key and peer.

- [ ] Tests first:
  - `TestSwitchPeerOrderAndRollback`: exact argv; rollback on timeout.
  - `TestRotatePoolSwitchesKeyAndPeer`: state relay changed; config rewritten; no temporary key files left.
  - `TestRotatePoolSkipsDifferentAddress`
- [ ] Watch fail, implement, pass, commit.

### Task 5: Verify, status, nodes, doctor for the pool

**Files:** Modify `verify.go` (+`PoolStatuses`), `commands.go` (`cmdVerify`, `cmdStatus`, `cmdNodes`, `cmdDoctor`), tests.

**Interfaces:** `func PoolStatuses(r Report, exitIP, exitOrg string, real func(string) bool) (ipv4, ipv6, dns string)`. `real` is nil when unelevated.

- [ ] Tests first:
  - `TestPoolStatuses` (table: pass, leak, unverified, error, blocked)
  - `TestVerifyPoolSession` (positive match passes; a mismatch is unverified with exit 1)
  - `TestNodesListsPool`
  - `TestDoctorShowsPool`
- [ ] Watch fail, implement, pass, commit.

### Task 6: Real test and docs

- [ ] Real Windows run with the dead-man switch and probe: import the real Proton config, `start`, `verify`, the kill switch during `rotate` (if 2 or more entries), `stop`, `restore`, snapshot compare. Record H7–H10 honestly in `docs/testing.md`.
- [ ] README "Free option: Proton VPN Free", CHANGELOG, decisions log; push; CI.
