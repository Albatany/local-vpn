# georotate Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A single-binary Go CLI (`georotate`) that routes all traffic through a Mullvad WireGuard relay chosen randomly inside a user-defined radius, with session/manual/auto/custom modes, kill switch, leak verification and safe restore, on Windows and Debian.

**Architecture:** Flat `package main`. The official WireGuard tools own every network change: `wireguard.exe` + `wg.exe` on Windows, `wg-quick@` + `wg` on Debian. georotate only generates the tunnel config, starts and stops the OS tunnel service, and swaps peers live with `wg set`. One optional detached watcher process (`georotate __watch`) handles auto rotation and `next` failover.

**Tech Stack:** Go (go.mod `go 1.24`, local toolchain 1.27), stdlib + `golang.org/x/sys` only. Embedded GeoNames `cities15000` extract. GitHub Actions + `gh` CLI for CI and releases.

**Spec:** `docs/superpowers/specs/2026-12-06-georotate-design.md`. Read it first; section numbers below (§) refer to it.

## Global Constraints

- Module path `github.com/Albatany/georotate`; binary name `georotate`; tunnel/interface name `georotate`.
- All code, identifiers, comments, CLI output, errors, config keys and docs in **English**.
- Dependencies: stdlib + `golang.org/x/sys` only. No CLI frameworks, no color libraries.
- `exec.Command` with argument lists only, never a shell string.
- Never print or log the WireGuard private key (use `Redact`). Never store the real public IP, browsing data, or the Mullvad account number.
- Network endpoints, exactly:
  - `https://api.mullvad.net/app/v1/relays`
  - `https://am.i.mullvad.net` (`/json`, `/config`, and `ipv4.`/`ipv6.` hosts)
  - `https://<uuid>.<dns_leak_domain>`
  - ICMP to relay IPs
- Radius: 0 < r ≤ 20038 km. Earth radius 6371.0088 km. Auto interval minimum 30 s.
- In-tunnel DNS / gateway `10.64.0.1`. Default endpoint port 51820. `PersistentKeepalive = 25`.
- Data dir:
  - Windows `%ProgramData%\georotate`, with the secret subdir `secret\` (DACL SYSTEM + Administrators only).
  - Linux `/var/lib/georotate`, with the secret subdir `secret/` (0700).
  - Linux tunnel conf `/etc/wireguard/georotate.conf` (0600).
  - Env `GEOROTATE_DIR` overrides the data dir (tests, dev).
- Mutating commands (`start`, `rotate`, `stop`, `restore`, `pause`, `resume`, `config import|set`) validate input first, then require elevation/root. They make **no** change before both pass.
- With the kill switch on, the Windows service-restart fallback is never used (§5.6).
- Output style §5.12: 2-space margin, header `georotate · <command>`, rule width 44, label column 16, color only on state words, honors `NO_COLOR`.

## Review Focus

1. Radius typed with thousands separators or units ("1.000", "1,000", "500km"), which Indonesian users write naturally. Expect: "500km" is accepted; "1.000" and "1,000" are rejected as ambiguous with a hint ("write 1000"). Never silently read 1 km. Pinned in Task 1.
2. Remote strings (relay list, check API) containing newlines or terminal escape sequences. Expect: relays with such fields are dropped before any config is written, and remote text printed to the terminal is stripped of control characters. Pinned in Tasks 2 and 6.
3. A mutating command run in a non-elevated terminal. Expect: a clear "run in an elevated terminal / with sudo" message and zero runner calls or file writes. Pinned in Task 9.
4. Commands in the wrong order: `start` while connected, `stop`/`rotate`/`pause` with no session, `resume` outside auto. Expect: idempotent no-ops with a one-line explanation and exit 0 (or exit 1 for `rotate` with no session). Never a half-applied change. Pinned in Tasks 9 and 10.
5. A corrupt or missing `state.json` (power loss, manual edit). Expect: `status` reports it plainly, and `restore` still tears down the tunnel and sweeps leftovers using only local commands. Pinned in Tasks 5 and 9.

---

### Task 1: Scaffold and geography

**Files:**
- Create: `go.mod`, `.gitignore`, `geo.go`, `geo_test.go`, `tools/gencities/main.go`, `data/cities.tsv.gz`, `NOTICE`

**Interfaces:**
- Produces:
  - `type Point struct{ Lat, Lon float64 }`
  - `const EarthRadiusKM = 6371.0088`
  - `const MaxRadiusKM = 20038.0`
  - `func Haversine(a, b Point) float64` (km)
  - `func ParseCoords(s string) (p Point, ok bool, err error)`: `ok=false` when `s` is not coordinate-shaped (so it can be a city); `err` when it is shaped but out of range.
  - `func ParseRadius(s string) (float64, error)`
  - `type Place struct{ Name, Country string; Point Point; Population int }`
  - `func LookupCity(query string) (Place, error)`
  - `var ErrCityNotFound = errors.New("city not found")`

- [ ] **Step 1: Init module and fetch dependency**

Run:
```
go mod init github.com/Albatany/georotate
go get golang.org/x/sys@latest
```
Then set the `go` directive in go.mod to `go 1.24`. `.gitignore` covers: `/dist/`, `*.exe`, `/georotate`, `*.conf` (except under `testdata/`), `.env`, `coverage.out`.

- [ ] **Step 2: Write `tools/gencities/main.go`**

Usage: `go run ./tools/gencities <path/to/cities15000.txt> data/cities.tsv.gz`.
- Input: the GeoNames tab-separated columns. Use column 1 name, 2 asciiname, 8 country code, 4 lat, 5 lon, 14 population.
- Output: gzip of lines `name\tascii\tcc\tlat\tlon\tpop`. Leave `ascii` empty when it equals `name`.
- Run it on the already downloaded file at `C:\Users\EVALUA~1\AppData\Local\Temp\claude\s\431164781733\scratchpad\geonames\x\cities15000.txt`.
- Expect ≈ 34,268 rows and < 1 MB output.
- `NOTICE` gets the GeoNames CC BY 4.0 attribution (https://www.geonames.org/, "cities15000", retrieved 2026-12-06).

- [ ] **Step 3: Write the failing tests in `geo_test.go`**

```go
func TestHaversine(t *testing.T) {
	near := func(got, want, tol float64) bool { return math.Abs(got-want) <= tol }
	if d := Haversine(Point{51.5074, -0.1278}, Point{48.8566, 2.3522}); !near(d, 343.6, 0.5) { t.Errorf("London-Paris %.1f", d) }
	if d := Haversine(Point{-1.6101, 103.6131}, Point{1.293056, 103.855833}); !near(d, 324, 1) { t.Errorf("Jambi-Singapore %.1f", d) }
	if d := Haversine(Point{0, 0}, Point{0, 180}); !near(d, math.Pi*EarthRadiusKM, 0.01) { t.Errorf("antipode %.2f", d) }
	if d := Haversine(Point{10, 10}, Point{10, 10}); d != 0 { t.Errorf("same point %v", d) }
}

func TestParseCoords(t *testing.T) {
	p, ok, err := ParseCoords("-1.61, 103.61")
	if !ok || err != nil || p != (Point{-1.61, 103.61}) { t.Fatalf("got %v %v %v", p, ok, err) }
	if _, ok, _ := ParseCoords("Jambi"); ok { t.Error("city treated as coords") }
	for _, bad := range []string{"91,0", "0,181", "-91,0", "NaN,0"} {
		if _, ok, err := ParseCoords(bad); !ok || err == nil { t.Errorf("%q: want shaped+error", bad) }
	}
}

func TestParseRadius(t *testing.T) {
	good := map[string]float64{"500": 500, "500km": 500, "500 km": 500, "12.5": 12.5, "20038": 20038, "1000": 1000}
	for in, want := range good {
		if got, err := ParseRadius(in); err != nil || got != want { t.Errorf("%q: %v %v", in, got, err) }
	}
	for _, bad := range []string{"0", "-5", "20039", "abc", "", "NaN", "Inf", "1.000", "2.500", "1,000"} {
		if _, err := ParseRadius(bad); err == nil { t.Errorf("%q accepted", bad) }
	}
	if _, err := ParseRadius("1.000"); err == nil || !strings.Contains(err.Error(), "1000") { t.Errorf("no hint: %v", err) }
}

func TestLookupCity(t *testing.T) {
	p, err := LookupCity("Jambi")
	if err != nil || p.Country != "ID" || math.Abs(p.Point.Lat+1.6) > 0.1 || math.Abs(p.Point.Lon-103.6) > 0.1 { t.Fatalf("Jambi: %+v %v", p, err) }
	if p, _ := LookupCity("london"); p.Country != "GB" { t.Errorf("london -> %s", p.Country) }
	if p, _ := LookupCity("London, CA"); p.Country != "CA" { t.Errorf("London, CA -> %s", p.Country) }
	if _, err := LookupCity("Xqzzyville"); !errors.Is(err, ErrCityNotFound) { t.Errorf("want ErrCityNotFound, got %v", err) }
}
```

- [ ] **Step 4: Run tests to verify they fail**

Run: `go test -run 'Haversine|ParseCoords|ParseRadius|LookupCity' .`
Expected: FAIL (undefined: Haversine …)

- [ ] **Step 5: Implement `geo.go`**

- `ParseRadius`:
  - Trim; strip an optional trailing `km` (case-insensitive, optional space).
  - Reject any comma.
  - Reject `^\d+\.\d{3}$` with the message `ambiguous radius "1.000": write 1000 for one thousand, or 1.0 for one`.
  - `strconv.ParseFloat`.
  - Reject NaN, Inf, ≤ 0 and > MaxRadiusKM.
- `ParseCoords`: coordinate-shaped means exactly two comma-separated parts that each parse as a float (allow `NaN` to parse, then reject it).
- `LookupCity`:
  - Data: `//go:embed data/cities.tsv.gz`, decoded once (`sync.Once`).
  - Query `"Name, CC"` filters by a 2-letter country code.
  - Normalize: lowercase, trim, collapse spaces.
  - Exact match on name or ascii wins over word-prefix match: the name starts with `query + " "`, as in "Jambi" → "Jambi City".
  - Ties go to the highest population.

- [ ] **Step 6: Run tests to verify they pass**

Run: `go test -run 'Haversine|ParseCoords|ParseRadius|LookupCity' .`
Expected: PASS

- [ ] **Step 7: Commit**

```
git add go.mod go.sum .gitignore geo.go geo_test.go tools/gencities data/cities.tsv.gz NOTICE
git commit -m "feat: geography primitives and embedded city lookup"
```

---

### Task 2: Mullvad relay list

**Files:**
- Create: `relays.go`, `relays_test.go`, `testdata/relays_sample.json`

**Interfaces:**
- Consumes: `Point` (Task 1).
- Produces:
  - `type Relay struct{ Hostname, Location, City, Country, PublicKey, IPv4 string; Point Point; Active bool }`
  - `type RelayList struct{ Relays []Relay; Ports [][2]int; Gateway string; Fetched time.Time }` (JSON-serializable; this is the cache format)
  - `const RelaysURL = "https://api.mullvad.net/app/v1/relays"`
  - `func ParseRelays(r io.Reader) (*RelayList, error)`
  - `func LoadRelays(ctx context.Context, dir string, refresh bool, client *http.Client, url string) (*RelayList, []string, error)`: the `[]string` holds user-facing notes.
  - `func (l *RelayList) ByKey(pub string) (Relay, bool)`, `func (l *RelayList) ByHost(h string) (Relay, bool)`, `func (l *RelayList) PortAllowed(p int) bool`
  - `func validKey(s string) bool`: standard base64 that decodes to exactly 32 bytes.

- [ ] **Step 1: Create `testdata/relays_sample.json`**

Use the real API shape (§3):
- `locations`: `sg-sin` (Singapore, 1.293056, 103.855833), `id-jpu` (Jakarta, -6.2, 106.8), `my-kul` (Kuala Lumpur, 3.139, 101.687).
- `wireguard.relays`: `sg-sin-wg-001` (active), `sg-sin-wg-002` (active), `id-jpu-wg-001` (active), `my-kul-wg-001` (**inactive**), `bad-key-wg-001` (public_key `"short"`), `"evil\n[Peer]"` (bad hostname).
- `wireguard.port_ranges` `[[53,53],[123,123],[4000,33433],[33565,51820],[52001,60000]]`.
- `wireguard.ipv4_gateway` `"10.64.0.1"`.
- Keys are fake 32-byte values, e.g. `"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="`.

- [ ] **Step 2: Write the failing tests**

```go
func TestParseRelays(t *testing.T) {
	f, _ := os.Open("testdata/relays_sample.json"); defer f.Close()
	l, err := ParseRelays(f)
	if err != nil { t.Fatal(err) }
	if len(l.Relays) != 4 { t.Fatalf("want 4 valid relays (2 invalid dropped), got %d", len(l.Relays)) }
	sg, ok := l.ByHost("sg-sin-wg-001")
	if !ok || sg.City != "Singapore" || sg.Point.Lat != 1.293056 || !sg.Active { t.Errorf("%+v", sg) }
	if r, _ := l.ByHost("my-kul-wg-001"); r.Active { t.Error("inactive relay marked active") }
	if l.Gateway != "10.64.0.1" { t.Errorf("gateway %q", l.Gateway) }
	if !l.PortAllowed(53) || !l.PortAllowed(51820) || l.PortAllowed(51821) || l.PortAllowed(33500) { t.Error("port ranges") }
}

func TestLoadRelaysCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; http.ServeFile(w, r, "testdata/relays_sample.json") }))
	defer srv.Close()
	dir := t.TempDir()
	if _, _, err := LoadRelays(context.Background(), dir, false, srv.Client(), srv.URL); err != nil { t.Fatal(err) }
	if _, _, err := LoadRelays(context.Background(), dir, false, srv.Client(), srv.URL); err != nil || hits != 1 { t.Fatalf("fresh cache refetched: hits=%d err=%v", hits, err) }
	srv.Close()
	l, notes, err := LoadRelays(context.Background(), dir, true, http.DefaultClient, srv.URL)
	if err != nil || len(l.Relays) != 4 || len(notes) == 0 { t.Fatalf("offline refresh must fall back to cache with a note: %v %v", notes, err) }
}
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `go test -run 'ParseRelays|LoadRelays' .`
Expected: FAIL (undefined: ParseRelays)

- [ ] **Step 4: Implement `relays.go`**

- Decode into a private struct mirroring the API, then build `Relay` values.
- Drop (and count) relays that fail any of these checks:
  - `validKey`;
  - hostname `^[a-z0-9-]{1,64}$`;
  - IPv4 via `netip.ParseAddr(..).Is4()`;
  - location present in `locations` with lat in [-90,90] and lon in [-180,180].
- The gateway must parse as IPv4, else error.
- Error if zero valid relays.
- Cache file `dir/relays.json` is written with `writeAtomic` (Task 5; until then use a local helper, then switch). Max age 24 h.
- On fetch failure with a cache present: return the cache plus the note `relay list refresh failed; using cached list from <age>`.
- HTTP timeout 20 s. Response body limited to 8 MiB (`io.LimitReader`).

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test -run 'ParseRelays|LoadRelays' .`
Expected: PASS

- [ ] **Step 6: Commit**

```
git add relays.go relays_test.go testdata/relays_sample.json
git commit -m "feat: fetch, validate and cache the Mullvad relay list"
```

---

### Task 3: Radius filtering and exit-node selection

**Files:**
- Create: `select.go`, `select_test.go`

**Interfaces:**
- Consumes: `Relay`, `Point`, `Haversine`.
- Produces:
  - `type Candidate struct{ Relay Relay; DistanceKM float64; LatencyMS int }` (`LatencyMS = -1` when unknown)
  - `func InRadius(relays []Relay, center Point, radiusKM float64) []Candidate`: active relays only, sorted by distance ascending.
  - `func Nearest(relays []Relay, center Point) (Candidate, bool)`
  - `type Exclusions struct{ Current string; Failed map[string]time.Time; RecentIPs []string }`
  - `type SelectOpts struct{ Prefer string; MaxLatencyMS int; Ping func(ip string) (int, error); Rand *rand.Rand; Now time.Time }` (`rand` = `math/rand/v2`)
  - `var ErrNoCandidates`, `var ErrLatency`
  - `const FailCooldown = 10 * time.Minute`
  - `func Choose(cands []Candidate, ex Exclusions, o SelectOpts) (Candidate, []string, error)`: the `[]string` holds user-facing notes.

- [ ] **Step 1: Write the failing tests**

```go
func cand(host, ip string, km float64) Candidate { return Candidate{Relay: Relay{Hostname: host, IPv4: ip, Active: true}, DistanceKM: km, LatencyMS: -1} }

func TestInRadius(t *testing.T) {
	rs := []Relay{
		{Hostname: "far", Active: true, Point: Point{51.5, 0}},
		{Hostname: "sg", Active: true, Point: Point{1.293056, 103.855833}},
		{Hostname: "down", Active: false, Point: Point{1.3, 103.8}},
	}
	c := InRadius(rs, Point{-1.6101, 103.6131}, 500)
	if len(c) != 1 || c[0].Relay.Hostname != "sg" || math.Abs(c[0].DistanceKM-324) > 1 { t.Fatalf("%+v", c) }
	if len(InRadius(rs, Point{-1.6101, 103.6131}, 50)) != 0 { t.Error("50 km must be empty") }
	if n, ok := Nearest(rs, Point{-1.6101, 103.6131}); !ok || n.Relay.Hostname != "sg" { t.Error("nearest") }
}

func TestChooseExclusionsAndRelaxation(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	o := SelectOpts{Prefer: "random", Rand: rand.New(rand.NewPCG(1, 2)), Now: now}
	cs := []Candidate{cand("a", "1.1.1.1", 10), cand("b", "2.2.2.2", 20), cand("c", "3.3.3.3", 30)}
	ex := Exclusions{Current: "a", Failed: map[string]time.Time{"b": now.Add(-time.Minute)}, RecentIPs: []string{"9.9.9.9"}}
	for i := 0; i < 20; i++ {
		if got, _, err := Choose(cs, ex, o); err != nil || got.Relay.Hostname != "c" { t.Fatalf("want c, got %v %v", got.Relay.Hostname, err) }
	}
	ex.Failed["b"] = now.Add(-11 * time.Minute) // cooldown expired
	seen := map[string]bool{}
	for i := 0; i < 50; i++ { got, _, _ := Choose(cs, ex, o); seen[got.Relay.Hostname] = true }
	if !seen["b"] || !seen["c"] || seen["a"] { t.Errorf("seen %v", seen) }
	// only current left: returned with a note, never an error
	got, notes, err := Choose([]Candidate{cand("a", "1.1.1.1", 10)}, Exclusions{Current: "a"}, o)
	if err != nil || got.Relay.Hostname != "a" || len(notes) == 0 { t.Errorf("single node: %v %v %v", got.Relay.Hostname, notes, err) }
	// recent exit IP excluded before failures are relaxed
	got, _, _ = Choose([]Candidate{cand("x", "5.5.5.5", 1), cand("y", "6.6.6.6", 2)}, Exclusions{RecentIPs: []string{"5.5.5.5"}}, o)
	if got.Relay.Hostname != "y" { t.Errorf("recent IP not avoided: %s", got.Relay.Hostname) }
	if _, _, err := Choose(nil, Exclusions{}, o); !errors.Is(err, ErrNoCandidates) { t.Errorf("empty: %v", err) }
}

func TestChooseLatency(t *testing.T) {
	lat := map[string]int{"1.1.1.1": 80, "2.2.2.2": 15, "3.3.3.3": 40, "4.4.4.4": 200}
	o := SelectOpts{Prefer: "latency", Rand: rand.New(rand.NewPCG(3, 4)), Ping: func(ip string) (int, error) { return lat[ip], nil }}
	cs := []Candidate{cand("a", "1.1.1.1", 1), cand("b", "2.2.2.2", 2), cand("c", "3.3.3.3", 3), cand("d", "4.4.4.4", 4)}
	for i := 0; i < 30; i++ {
		got, _, _ := Choose(cs, Exclusions{}, o)
		if got.Relay.Hostname == "d" || got.LatencyMS < 0 { t.Fatalf("latency pref picked %s (%d ms)", got.Relay.Hostname, got.LatencyMS) }
	}
	o.Prefer, o.MaxLatencyMS = "random", 10
	if _, _, err := Choose(cs, Exclusions{}, o); !errors.Is(err, ErrLatency) { t.Errorf("want ErrLatency, got %v", err) }
	o.MaxLatencyMS = 20
	if got, _, err := Choose(cs, Exclusions{}, o); err != nil || got.Relay.Hostname != "b" { t.Errorf("max latency: %v %v", got.Relay.Hostname, err) }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'InRadius|Choose' .`
Expected: FAIL (undefined: InRadius)

- [ ] **Step 3: Implement `select.go`**

Selection algorithm (builder's reading of §5.4):
1. Build the pool by excluding `Current`, `Failed` within `FailCooldown` of `Now`, and relays whose `IPv4` is in `RecentIPs`.
2. If the pool is empty, relax in this order and add a note for each relaxation: RecentIPs, then Failed, then Current.
3. If the result equals `Current`, add the note `only one exit node in radius; the IP cannot change`.
4. Preferences:
   - `random`: uniform pick.
   - `latency`: ping all candidates with concurrency 16, drop errors, pick uniformly among the 3 lowest.
   - `MaxLatencyMS > 0`: iterate the pool in shuffled order, ping each, return the first ≤ the limit. If none qualifies, return `ErrLatency`.

Set `LatencyMS` on the returned candidate whenever it was pinged.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -run 'InRadius|Choose' .`
Expected: PASS

- [ ] **Step 5: Commit**

```
git add select.go select_test.go
git commit -m "feat: radius filtering and randomized exit-node selection"
```

---

### Task 4: WireGuard config import and rendering

**Files:**
- Create: `wgconf.go`, `wgconf_test.go`, `testdata/mullvad_sample.conf`

**Interfaces:**
- Consumes: `Relay`, `validKey`.
- Produces:
  - `const TunnelName = "georotate"`
  - `type Identity struct{ PrivateKey, Address string }`
  - `func ParseMullvadConf(data []byte, isMullvadKey func(string) bool) (Identity, []string, error)`: the `[]string` lists dropped directive names.
  - `type TunnelSpec struct{ ID Identity; DNS string; Peer Relay; Port int; KillSwitch, AllowLAN bool; GOOS string }`
  - `func RenderConf(s TunnelSpec) string`
  - `func AllowedIPs(killSwitch bool, goos string) string`
  - `func RenderIdentity(id Identity) string`, `func ReadIdentity(data []byte) (Identity, error)`: the stored identity file, an `[Interface]` section only.
  - `func Redact(conf string) string`

- [ ] **Step 1: Create `testdata/mullvad_sample.conf`**

A Mullvad-style file:
- `[Interface]` with a fake `PrivateKey`, `Address = 10.66.1.2/32,fc00:bbbb:bbbb:bb01::3:102/128`, `DNS = 10.64.0.1`, and a `PostUp = iptables …` line.
- `[Peer]` with `PublicKey` = the `sg-sin-wg-001` key from Task 2's sample, `AllowedIPs = 0.0.0.0/0,::0/0`, `Endpoint = 138.199.60.2:51820`.
- A header comment `# FAKE KEYS FOR TESTS`.

- [ ] **Step 2: Write the failing tests**

```go
func TestParseMullvadConf(t *testing.T) {
	data, _ := os.ReadFile("testdata/mullvad_sample.conf")
	known := func(k string) bool { return k == sgKey } // sgKey: const with the sample sg-sin-wg-001 key
	id, dropped, err := ParseMullvadConf(data, known)
	if err != nil || id.Address != "10.66.1.2/32,fc00:bbbb:bbbb:bb01::3:102/128" || !validKey(id.PrivateKey) { t.Fatalf("%+v %v", id, err) }
	if !slices.Contains(dropped, "PostUp") { t.Errorf("PostUp not reported as dropped: %v", dropped) }
	if _, _, err := ParseMullvadConf(data, func(string) bool { return false }); err == nil { t.Error("non-Mullvad peer accepted") }
	if _, _, err := ParseMullvadConf([]byte("[Interface]\nAddress = 10.0.0.2/32\n"), known); err == nil { t.Error("missing key accepted") }
	if _, _, err := ParseMullvadConf([]byte("[Interface]\nPrivateKey = "+sgKey+"\nAddress = 10.0.0.2/32\nAddress = x\n"), known); err == nil { t.Error("bad address accepted") }
}

func TestRenderConf(t *testing.T) {
	s := TunnelSpec{ID: Identity{PrivateKey: sgKey, Address: "10.66.1.2/32"}, DNS: "10.64.0.1", Peer: Relay{PublicKey: sgKey, IPv4: "138.199.60.2"}, Port: 51820, KillSwitch: true, GOOS: "windows"}
	w := RenderConf(s)
	for _, want := range []string{"DNS = 10.64.0.1", "Endpoint = 138.199.60.2:51820", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25"} {
		if !strings.Contains(w, want) { t.Errorf("windows+ks missing %q", want) }
	}
	if strings.Contains(w, "PostUp") { t.Error("windows conf must not contain scripts") }
	s.KillSwitch = false
	if !strings.Contains(RenderConf(s), "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1") { t.Error("windows no-ks halves") }
	s.GOOS, s.KillSwitch = "linux", true
	l := RenderConf(s)
	if !strings.Contains(l, "AllowedIPs = 0.0.0.0/0, ::/0") || strings.Count(l, "PostUp") < 2 || strings.Count(l, "PreDown") < 2 || !strings.Contains(l, "--comment georotate") { t.Errorf("linux ks:\n%s", l) }
	s.AllowLAN = true
	if !strings.Contains(RenderConf(s), "-d 192.168.0.0/16 -j ACCEPT") { t.Error("linux allow-lan rules") }
	if strings.Contains(Redact(w), sgKey+"\n") || !strings.Contains(Redact(w), "PrivateKey = (redacted)") { t.Error("redact") }
	id, err := ReadIdentity([]byte(RenderIdentity(s.ID)))
	if err != nil || id != s.ID { t.Errorf("identity round-trip %v %v", id, err) }
}
```

- [ ] **Step 3: Run tests to verify they fail**

Run: `go test -run 'MullvadConf|RenderConf' .`
Expected: FAIL (undefined: ParseMullvadConf)

- [ ] **Step 4: Implement `wgconf.go`**

- Parsing is line-based: `[Section]`, `Key = Value`, and `#` comments. Keys are case-insensitive.
- Keep only Interface `PrivateKey` and `Address` (joined with `,`, every prefix via `netip.ParsePrefix`), and Peer `PublicKey` (must satisfy `isMullvadKey`).
- Every other directive name goes into `dropped`.
- Linux kill-switch rules, per IP family, as `PostUp` and matching `PreDown` with `-D`:
  - `iptables -I OUTPUT ! -o %i -m mark ! --mark $(wg show %i fwmark) -m addrtype ! --dst-type LOCAL -m comment --comment georotate -j REJECT`, and the same with `ip6tables`.
  - With `AllowLAN`, insert ACCEPT rules **after** the REJECT insert (because `-I` prepends, they end up evaluated first), each with `-m comment --comment georotate`:
    - IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `224.0.0.0/4`;
    - IPv6: `fe80::/10`, `ff00::/8`.

- [ ] **Step 5: Run tests to verify they pass**

Run: `go test -run 'MullvadConf|RenderConf' .`
Expected: PASS

- [ ] **Step 6: Commit**

```
git add wgconf.go wgconf_test.go testdata/mullvad_sample.conf
git commit -m "feat: safe Mullvad config import and tunnel config rendering"
```

---

### Task 5: Settings, state, config files and locks

**Files:**
- Create: `state.go`, `state_test.go`, `lock_windows.go`, `lock_unix.go` (`//go:build !windows`)

**Interfaces:**
- Consumes: `Point`, `ParseRadius`, `TunnelName`.
- Produces:
  - `const MinInterval = 30 * time.Second`
  - `type Duration struct{ time.Duration }` (JSON as `"5m0s"`, accepts `"5m"`)
  - `type Settings struct{ Mode string; RadiusKM float64; Center string; Interval Duration; Prefer string; MaxLatencyMS int; Failover string; KillSwitch, AllowLAN bool; Persist string; Port int }`, with JSON snake_case tags matching `config.example.json` in Task 12.
  - `func DefaultSettings() Settings`: `session`, 500 km, `auto`, 0, `random`, 0, `""`, `true`, `false`, `session`, 51820.
  - `func (s Settings) EffectiveFailover() string`: `""` resolves to `same` for session/manual and `next` for auto.
  - `func (s Settings) Validate(goos string) error`
  - `func ParseInterval(s string) (time.Duration, error)`
  - `type Center struct{ Point Point; Label, Source string }` (Source ∈ `auto|initial|city|coords`)
  - `type State struct`, with fields:
    - `Active bool`, `Settings Settings`, `Center Center`
    - `Relay, RelayKey, RelayIPv4, RelayCity, RelayCountry string`
    - `DistanceKM float64`, `LatencyMS int`
    - `ExitIP, ExitCity, ExitCountry string`, `VerifiedAt time.Time`
    - `ConnectedAt, RotatedAt, NextRotation, NextRetry time.Time`
    - `Paused bool`, `RecentIPs []string`, `Failed map[string]time.Time`
    - `FailStreak int`, `Degraded string`, `IPv6, DNS string`
  - `func (st *State) PushExitIP(ip string)`: keeps the last 3.
  - `type Config struct{ Defaults Settings; InitialCenter *Center }`
  - `func DataDir() string`
  - `func LoadState(dir string) (State, error)`, `func SaveState(dir string, st State) error`
  - `func LoadConfig(dir string) (Config, error)`, `func SaveConfig(dir string, c Config) error`
  - `func writeAtomic(path string, data []byte, perm os.FileMode) error`
  - `func acquireLock(path string, wait time.Duration) (release func(), err error)`
  - `func lockHeld(path string) bool`: true if another process holds it.

- [ ] **Step 1: Write the failing tests**

```go
func TestSettingsValidate(t *testing.T) {
	s := DefaultSettings()
	if err := s.Validate("windows"); err != nil { t.Fatal(err) }
	if s.EffectiveFailover() != "same" { t.Error("session failover") }
	s.Mode = "auto"; s.Interval = Duration{10 * time.Second}
	if err := s.Validate("linux"); err == nil { t.Error("10s interval accepted") }
	s.Interval = Duration{30 * time.Second}
	if err := s.Validate("linux"); err != nil || s.EffectiveFailover() != "next" { t.Errorf("auto 30s: %v", err) }
	s = DefaultSettings(); s.AllowLAN = true
	if err := s.Validate("windows"); err == nil || !strings.Contains(err.Error(), "--kill-switch off") { t.Errorf("windows allow-lan+ks: %v", err) }
	if err := s.Validate("linux"); err != nil { t.Errorf("linux allow-lan: %v", err) }
	for _, mut := range []func(*Settings){
		func(s *Settings) { s.Mode = "turbo" }, func(s *Settings) { s.RadiusKM = 0 }, func(s *Settings) { s.Prefer = "x" },
		func(s *Settings) { s.Failover = "x" }, func(s *Settings) { s.Persist = "x" }, func(s *Settings) { s.Port = 70000 }, func(s *Settings) { s.MaxLatencyMS = -1 },
	} { s := DefaultSettings(); mut(&s); if s.Validate("linux") == nil { t.Errorf("invalid settings accepted: %+v", s) } }
	if d, err := ParseInterval("5m"); err != nil || d != 5*time.Minute { t.Error("5m") }
	if _, err := ParseInterval("29s"); err == nil { t.Error("29s accepted") }
}

func TestStateRoundTripAndCorruption(t *testing.T) {
	dir := t.TempDir()
	if st, err := LoadState(dir); err != nil || st.Active { t.Fatal("missing state must be zero, nil") }
	st := State{Active: true, Relay: "sg-sin-wg-001", Settings: DefaultSettings()}
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"} { st.PushExitIP(ip) }
	if len(st.RecentIPs) != 3 || st.RecentIPs[0] != "2.2.2.2" { t.Errorf("recent %v", st.RecentIPs) }
	if err := SaveState(dir, st); err != nil { t.Fatal(err) }
	got, err := LoadState(dir)
	if err != nil || got.Relay != st.Relay || got.Settings.Interval != st.Settings.Interval { t.Fatalf("%+v %v", got, err) }
	os.WriteFile(filepath.Join(dir, "state.json"), []byte("{trunc"), 0o644)
	if _, err := LoadState(dir); err == nil { t.Error("corrupt state must return an error") }
}

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	rel, err := acquireLock(p, 0)
	if err != nil { t.Fatal(err) }
	if _, err := acquireLock(p, 200*time.Millisecond); err == nil { t.Error("second lock acquired") }
	rel()
	if r2, err := acquireLock(p, 0); err != nil { t.Error("lock not released") } else { r2() }
}
```

`lockHeld` is cross-process. It is exercised in Task 10's watcher test, because within one process `LockFileEx`/`flock` semantics differ by OS.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'Settings|StateRoundTrip|Lock' .`
Expected: FAIL (undefined: DefaultSettings)

- [ ] **Step 3: Implement `state.go`, `lock_windows.go`, `lock_unix.go`**

- `writeAtomic`: write `path+".tmp"`, `Sync`, then `os.Rename`.
- `DataDir`: Windows `filepath.Join(os.Getenv("ProgramData"), "georotate")`, Linux `/var/lib/georotate`, `GEOROTATE_DIR` wins.
- Locks:
  - Windows: `windows.LockFileEx` with `LOCKFILE_EXCLUSIVE_LOCK|LOCKFILE_FAIL_IMMEDIATELY` in a retry loop until `wait` elapses (100 ms steps).
  - Unix: `unix.Flock(LOCK_EX|LOCK_NB)`, same loop.
  - The lock is tied to an open handle, so the OS releases it if the process dies.
- Check every x/sys signature with Context7 before writing it.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -run 'Settings|StateRoundTrip|Lock' .` then `GOOS=linux go vet .` and `GOOS=windows go vet .`
Expected: PASS, vet clean for both targets

- [ ] **Step 5: Commit**

```
git add state.go state_test.go lock_windows.go lock_unix.go
git commit -m "feat: settings validation, atomic state files and OS file locks"
```

---

### Task 6: Terminal output

**Files:**
- Create: `ui.go`, `ui_test.go`, `console_windows.go`, `console_other.go` (`//go:build !windows`)

**Interfaces:**
- Produces:
  - `type UI struct{ out io.Writer; in *bufio.Reader; color, fancy bool }`
  - `func NewUI(out *os.File, in io.Reader) *UI`: color = TTY && `NO_COLOR` unset && `TERM != "dumb"`. fancy = UTF-8 markers allowed (false only on a Windows console where VT cannot be enabled).
  - `func newTestUI(w io.Writer, in string) *UI`: color off, fancy on.
  - `func enableConsole(f *os.File) (vt bool)`: Windows sets `ENABLE_VIRTUAL_TERMINAL_PROCESSING` and output code page 65001. Others return `true`.
  - Methods:
    - `Header(cmd string)`, `Rule()`, `Row(label, value, note string)`
    - `Step(kind StepKind, label, value string)` with `StepOK|StepFail|StepWarn`
    - `Text(lines ...string)`, `Warn(msg string)`, `Error(msg string)`
    - `State(word string) string`: Connected→green, Degraded/Paused→yellow, Disconnected/LEAK→red.
    - `Ask(prompt, def string) string`, `Menu(title string, items []MenuItem, def int) int`
  - `type MenuItem struct{ Key, Label, Hint string }`
  - `func clean(s string) string`: drops C0/C1 control characters except none (remote text is single-line).

- [ ] **Step 1: Write the failing tests**

```go
func TestStatusLayout(t *testing.T) {
	var b bytes.Buffer
	u := newTestUI(&b, "")
	u.Header("status"); u.Row("Status", u.State("Connected"), ""); u.Row("Public IP", "138.199.60.41", "verified 2m ago"); u.Rule()
	want := "\n  georotate · status\n  " + strings.Repeat("─", 44) + "\n" +
		"  Status          ● Connected\n" +
		"  Public IP       138.199.60.41   verified 2m ago\n" +
		"  " + strings.Repeat("─", 44) + "\n"
	if b.String() != want { t.Errorf("got:\n%q\nwant:\n%q", b.String(), want) }
}

func TestStepMarkersAndClean(t *testing.T) {
	var b bytes.Buffer
	u := newTestUI(&b, ""); u.fancy = false
	u.Step(StepOK, "Tunnel", "up"); u.Step(StepFail, "Handshake", "timeout")
	if !strings.Contains(b.String(), "[ok] Tunnel") || !strings.Contains(b.String(), "[x] Handshake") { t.Errorf("ascii markers: %q", b.String()) }
	if got := clean("Evil\x1b[31mCorp\n\r\x07"); got != "Evil[31mCorp" { t.Errorf("clean %q", got) }
}

func TestMenu(t *testing.T) {
	var b bytes.Buffer
	items := []MenuItem{{"1", "Session", ""}, {"2", "Manual", ""}, {"3", "Auto", ""}}
	if got := newTestUI(&b, "\n").Menu("Mode", items, 0); got != 0 { t.Errorf("default %d", got) }
	if got := newTestUI(&b, "9\n3\n").Menu("Mode", items, 0); got != 2 { t.Errorf("retry then 3 -> %d", got) }
}
```

Layout rules:
- Labels are padded to 16 columns after the 2-space margin.
- The value is followed by 3 spaces before the note.
- When `fancy`:
  - the state dot is `●` and markers are `✓ ✗ !`;
  - the header joiner is `·`; the rule is `─`.
- When not fancy:
  - there is no dot, and markers are `[ok] [x] [!]`;
  - the header joiner is `-`; the rule is `-`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'StatusLayout|StepMarkers|Menu' .`
Expected: FAIL (undefined: newTestUI)

- [ ] **Step 3: Implement `ui.go`, `console_windows.go`, `console_other.go`**

ANSI codes: green `32`, yellow `33`, red `31`, dim `2`. Labels are dim when color is on. Notes are dim.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -run 'StatusLayout|StepMarkers|Menu' .`
Expected: PASS

- [ ] **Step 5: Commit**

```
git add ui.go ui_test.go console_windows.go console_other.go
git commit -m "feat: structured terminal output with color and ASCII fallbacks"
```

---

### Task 7: Tunnel control and platform layer

**Files:**
- Create: `tunnel.go`, `tunnel_test.go`, `platform_windows.go`, `platform_linux.go`

**Interfaces:**
- Consumes: `Relay`, `TunnelName`, `writeAtomic`.
- Produces:
  - `type Runner func(name string, args ...string) (string, error)`
  - `func execRunner(name string, args ...string) (string, error)`: combined output, trimmed. The error includes the output.
  - `func dryRunner(w io.Writer) Runner`: prints `  would run: <name> <args…>` and returns `"", nil`.
  - `type Tunnel struct{ Run Runner; WG string; Now func() time.Time; Sleep func(time.Duration); Trigger func(gateway string) error; HandshakeTimeout time.Duration }`
  - `func (t *Tunnel) SetPeer(pub, endpoint, allowed string) error`
  - `func (t *Tunnel) RemovePeer(pub string) error`
  - `func (t *Tunnel) Handshake(pub string) (time.Time, error)`: zero time when never.
  - `func (t *Tunnel) WaitHandshake(pub string, after time.Time) error`
  - `func (t *Tunnel) SwapPeer(oldPub string, next Relay, port int, gateway, allowed string) error`
  - `var ErrHandshakeTimeout = errors.New("no handshake with the new exit node")`
  - `type Platform struct`, with fields:
    - `Up func(run Runner, conf, persist string) error`
    - `Down func(run Runner) error`
    - `State func() (installed, running bool, err error)`
    - `Elevated func() bool`
    - `Spawn func(args ...string) error`
    - `Uplink func() (name, kind string)`
    - `Sweep func(run Runner) ([]string, error)`
    - `WGPath func() string`
    - `ConfPath func() string`
    - `SecretDir func() string`
    - `EnsureSecretDir func() error`
    - `Doctor func() []Check`
  - `var host Platform`, defined per OS.
  - `type Check struct{ Name string; OK bool; Detail, Fix string }`

- [ ] **Step 1: Write the failing tests**

```go
type fakeRun struct{ calls []string; hs map[string]int64 }
func (f *fakeRun) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if strings.Join(args, " ") == "show georotate latest-handshakes" {
		var b strings.Builder
		for k, v := range f.hs { fmt.Fprintf(&b, "%s\t%d\n", k, v) }
		return b.String(), nil
	}
	return "", nil
}

func TestSwapPeerSuccess(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeRun{hs: map[string]int64{"OLD": 900}}
	tn := &Tunnel{Run: f.run, WG: "wg", Now: func() time.Time { return now }, Sleep: func(time.Duration) {},
		Trigger: func(gw string) error { f.hs["NEW"] = 1001; return nil }, HandshakeTimeout: 10 * time.Second}
	err := tn.SwapPeer("OLD", Relay{PublicKey: "NEW", IPv4: "138.199.60.15"}, 51820, "10.64.0.1", "0.0.0.0/0,::/0")
	if err != nil { t.Fatal(err) }
	want := []string{
		"set georotate peer NEW endpoint 138.199.60.15:51820 allowed-ips 10.64.0.1/32 persistent-keepalive 25",
		"show georotate latest-handshakes",
		"set georotate peer NEW allowed-ips 0.0.0.0/0,::/0",
		"set georotate peer OLD remove",
	}
	if !slices.Equal(f.calls, want) { t.Errorf("calls:\n%s", strings.Join(f.calls, "\n")) }
}

func TestSwapPeerTimeoutRollsBack(t *testing.T) {
	clock := time.Unix(1000, 0)
	f := &fakeRun{hs: map[string]int64{"OLD": 900}}
	tn := &Tunnel{Run: f.run, WG: "wg", Now: func() time.Time { return clock }, Sleep: func(d time.Duration) { clock = clock.Add(d) },
		Trigger: func(string) error { return nil }, HandshakeTimeout: 2 * time.Second}
	err := tn.SwapPeer("OLD", Relay{PublicKey: "NEW", IPv4: "1.2.3.4"}, 51820, "10.64.0.1", "0.0.0.0/0,::/0")
	if !errors.Is(err, ErrHandshakeTimeout) { t.Fatalf("want timeout, got %v", err) }
	if last := f.calls[len(f.calls)-1]; last != "set georotate peer NEW remove" { t.Errorf("no rollback, last call %q", last) }
	for _, c := range f.calls { if strings.Contains(c, "peer OLD remove") || strings.Contains(c, "NEW allowed-ips 0.0.0.0/0") { t.Errorf("traffic moved despite failure: %q", c) } }
}

func TestDryRunner(t *testing.T) {
	var b bytes.Buffer
	out, err := dryRunner(&b)("wireguard.exe", "/installtunnelservice", `C:\x\georotate.conf`)
	if err != nil || out != "" || !strings.Contains(b.String(), `would run: wireguard.exe /installtunnelservice C:\x\georotate.conf`) { t.Errorf("%q", b.String()) }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'SwapPeer|DryRunner' .`
Expected: FAIL (undefined: Tunnel)

- [ ] **Step 3: Implement `tunnel.go`**

- `WaitHandshake` polls `Handshake` every 250 ms until `> after` or `HandshakeTimeout`.
- `SwapPeer` follows §5.6 exactly. Record `start := t.Now().Truncate(time.Second)` **before** `SetPeer`, and wait for a handshake strictly after `start - 1s`. The test fixes that clock.

- [ ] **Step 4: Implement `platform_windows.go`**

Use Context7 for x/sys signatures before writing.
- `WGPath`: `%ProgramFiles%\WireGuard\wg.exe`. The wireguard path is the same dir with `wireguard.exe`.
- `ConfPath`: `SecretDir()\georotate.conf`, where `SecretDir` is `DataDir()\secret`.
- `EnsureSecretDir`: create the dir, then set a protected DACL `D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)` via `windows.SecurityDescriptorFromString` + `windows.SetNamedSecurityInfo` **before** writing any file.
- `Up`:
  - `wireguard.exe /installtunnelservice <conf>`.
  - When `persist == "session"`, open `WireGuardTunnel$georotate` via `svc/mgr` and set `StartType = mgr.StartManual`.
  - Then poll for Running up to 15 s.
- `Down`: `wireguard.exe /uninstalltunnelservice georotate`, then poll until the service is gone (15 s).
- `State`: `OpenSCManager(SC_MANAGER_CONNECT)` + `OpenService(SERVICE_QUERY_STATUS)`, so it works unprivileged.
- `Elevated`: `windows.GetCurrentProcessToken().IsElevated()`.
- `Spawn`: `exec.Command(os.Executable(), args...)` with `SysProcAttr{CreationFlags: DETACHED_PROCESS|CREATE_NEW_PROCESS_GROUP, HideWindow: true}`.
- `Uplink`: `GetAdaptersAddresses` with `GAA_FLAG_INCLUDE_GATEWAYS`. Take the first adapter that is up, has a gateway and is not named `georotate`. Type 6 is `Ethernet`, 71 is `Wi-Fi`, anything else `Other`.
- `Sweep`: if the service exists while state says inactive, uninstall it. Return what was removed.
- `Doctor`:
  - WireGuard installed (`wg.exe --version`);
  - elevated;
  - service state;
  - SecretDir ACL readable only by SYSTEM/Admins.

- [ ] **Step 5: Implement `platform_linux.go`**

- `WGPath` `wg`; `ConfPath` `/etc/wireguard/georotate.conf`; `SecretDir` `DataDir()/secret` (0700).
- `Up`: `systemctl start wg-quick@georotate`, or `systemctl enable --now wg-quick@georotate` for `reboot`.
- `Down`: `systemctl disable --now wg-quick@georotate`.
- `State`: `systemctl is-enabled` / `is-active`.
- `Elevated`: `os.Geteuid() == 0`.
- `Spawn`: `SysProcAttr{Setsid: true}`, with stdio set to `/dev/null`.
- `Uplink`: parse `/proc/net/route` for destination `00000000`, skipping `georotate`. If `/sys/class/net/<if>/wireless` exists it is `Wi-Fi`, otherwise `Ethernet`.
- `Sweep`:
  - For each of `iptables` and `ip6tables`, run `-S OUTPUT`.
  - For every line containing `--comment georotate`, run the same rule with `-A` replaced by `-D`.
  - Also run `ip link delete georotate` if the link exists and the unit is inactive.
- `Doctor`: `wg`, `wg-quick`, `systemctl`, `iptables`, `ip6tables`, a resolvconf provider (`resolvconf` binary present, or `systemctl is-active systemd-resolved`), root. Each failing check carries its exact `apt install …` fix.

- [ ] **Step 6: Run tests and both cross-compiles**

Run: `go test -run 'SwapPeer|DryRunner' .`, then `GOOS=linux GOARCH=amd64 go build -o NUL .` and `GOOS=windows GOARCH=amd64 go build -o NUL .`
Expected: PASS; both builds succeed

- [ ] **Step 7: Commit**

```
git add tunnel.go tunnel_test.go platform_windows.go platform_linux.go
git commit -m "feat: live peer swap with pre-handshake and OS tunnel service control"
```

---

### Task 8: Verification and network probes

**Files:**
- Create: `verify.go`, `verify_test.go`

**Interfaces:**
- Produces:
  - `const CheckBase = "https://am.i.mullvad.net"`
  - `type IPInfo struct{ IP, City, Country, Organization string; Lat, Lon float64; MullvadExit bool }` with JSON tags `ip, city, country, organization, latitude, longitude, mullvad_exit_ip`
  - `type CheckConfig struct{ DNSLeakDomain, IPv4URL, IPv6URL string }` with tags `dns_leak_domain, ipv4_url, ipv6_url`
  - `type Resolver struct{ IP, Organization, Country string; MullvadDNS bool }` with tags `ip, organization, country, mullvad_dns`
  - `type Checker struct{ Client *http.Client; Base string; LeakURL func(id, domain string) string }`
  - `func NewChecker() Checker`: 10 s timeout. `LeakURL` returns `https://<id>.<domain>`.
  - `func (c Checker) Detect(ctx context.Context) (IPInfo, error)`: `GET Base/json`.
  - `type Report struct{ IPv4 *IPInfo; IPv4Err error; IPv6 *IPInfo; IPv6Err error; Resolvers []Resolver; DNSErr error }`
  - `func (c Checker) Verify(ctx context.Context) Report`
  - `func (r Report) IPv4Status() string` (`pass|fail|error`), `IPv6Status()` (`pass|leak|blocked`), `DNSStatus()` (`pass|leak|error`)
  - `func Ping(ip string, timeout time.Duration) (int, error)`: ms, stdlib raw `ip4:icmp`, needs admin/root.
  - `func TriggerDNS(gateway string) error`: sends one 17-byte root-NS DNS query over UDP to `gateway:53`. It does not wait for a reply.

- [ ] **Step 1: Write the failing tests**

```go
func TestVerifyStatuses(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"dns_leak_domain":"leak.test","ipv4_url":"%s/v4","ipv6_url":"%s/v6"}`, srv.URL, srv.URL)
	})
	mux.HandleFunc("/v4/json", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, `{"ip":"138.199.60.41","city":"Singapore","country":"Singapore","mullvad_exit_ip":true}`) })
	mux.HandleFunc("/v6/json", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) })
	leak := false
	mux.HandleFunc("/dns/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `[{"ip":"10.64.0.1","mullvad_dns":true,"organization":"Mullvad"}%s]`, map[bool]string{true: `,{"ip":"203.0.113.9","mullvad_dns":false,"organization":"ISP"}`}[leak])
	})
	srv = httptest.NewServer(mux); defer srv.Close()
	c := Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/dns/" + id }}
	r := c.Verify(context.Background())
	if r.IPv4Status() != "pass" || r.IPv6Status() != "blocked" || r.DNSStatus() != "pass" { t.Fatalf("%s %s %s", r.IPv4Status(), r.IPv6Status(), r.DNSStatus()) }
	leak = true
	if r := c.Verify(context.Background()); r.DNSStatus() != "leak" || len(r.Resolvers) != 2 { t.Errorf("leak not detected: %+v", r.Resolvers) }
}

func TestTriggerDNS(t *testing.T) {
	pc, _ := net.ListenPacket("udp", "127.0.0.1:0"); defer pc.Close()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	if err := triggerDNSAddr("127.0.0.1:" + port); err != nil { t.Fatal(err) }
	buf := make([]byte, 64); pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || n != 17 { t.Errorf("got %d bytes, %v", n, err) }
}
```

(`TriggerDNS(gw)` calls `triggerDNSAddr(gw+":53")`.)

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'VerifyStatuses|TriggerDNS' .`
Expected: FAIL (undefined: Checker)

- [ ] **Step 3: Implement `verify.go`**

- The DNS test makes 6 sequential requests with random 32-hex IDs (`crypto/rand`).
- De-duplicate resolvers by IP.
- Every response body is limited to 1 MiB.
- An IPv6 timeout or HTTP error results in `blocked`. A non-Mullvad IPv6 answer results in `leak`.
- Ping:
  - Echo request type 8 with id = pid&0xffff and seq 1.
  - Compute the checksum per RFC 1071.
  - Match the reply type 0 by id and seq.
  - Reads are stripped of the IPv4 header by `net.IPConn`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test -run 'VerifyStatuses|TriggerDNS' .`
Expected: PASS

- [ ] **Step 5: Commit**

```
git add verify.go verify_test.go
git commit -m "feat: IPv4/IPv6/DNS leak verification, ICMP ping and handshake trigger"
```

---

### Task 9: CLI commands

**Files:**
- Create: `main.go`, `commands.go`, `commands_test.go`

**Interfaces:**
- Consumes: everything above.
- Produces:
  - `var version = "dev"` (set with `-ldflags "-X main.version=…"`)
  - `type app struct{ ui *UI; dir string; dry bool; plat Platform; tun *Tunnel; chk Checker; http *http.Client; now func() time.Time; goos string }`
  - `func run(args []string, a *app) int`: exit codes 0 ok, 1 runtime error, 2 usage/validation, 3 no exit node in radius.
  - `func (a *app) resolveCenter(spec string, st State, cfg *Config) (Center, error)`
  - `func (a *app) connect(s Settings, c Center) error`
  - `func (a *app) rotate(reason string) error`: used by the `rotate` command and the watcher.
  - `func (a *app) teardown() error`
  - Command funcs: `cmdStart, cmdRotate, cmdStatus, cmdPause, cmdResume, cmdNodes, cmdConfig, cmdVerify, cmdStop, cmdRestore, cmdDoctor`, each `func(a *app, args []string) error`.
  - `type usageError struct{ msg string }`, mapped to exit 2.

Behavior pinned by the spec:
- **`start`** flags:
  - `--mode session|manual|auto|custom`, `--center`, `--radius`, `--interval`;
  - `--prefer`, `--max-latency`, `--failover`;
  - `--kill-switch on|off`, `--allow-lan`, `--persist`, `--port`;
  - `--dry-run`.

  Unset flags fall back to `Config.Defaults`. `custom` runs the wizard (Task 11).
  `--port` must satisfy `RelayList.PortAllowed`, else exit 2 listing the ranges.
  `--dry-run` is accepted by `start`, `rotate`, `stop` and `restore`. In
  dry-run no `Platform` function is called and no state is saved. Each
  planned step is printed (the conf is printed through `Redact`), and wg
  commands go through `dryRunner`.
- **`resolveCenter(spec)`:**
  - `auto`: if `plat.State()` reports running, return an error containing
    `while connected` plus a hint to use `--center initial` or a city.
    Otherwise `chk.Detect`, and the label is `"<city>, <country> (approx.)"`.
    If `cfg.InitialCenter` is nil, save this center there.
  - `initial`: `cfg.InitialCenter`, or an error if none was saved yet.
  - Coordinates: `ParseCoords` with `ok` set.
  - Otherwise `LookupCity`.

  The resolved center is printed and frozen in `State.Center` for the session.
  Changing it takes `config set center` plus `rotate`, or a new `start`.
- **Remote text:** every string that comes from Mullvad (city, country,
  organization, resolver names) is printed through `clean()`.
- **`verify`:** runs `chk.Verify`. It prints IPv4 (exit IP, city, Mullvad
  yes/no), IPv6 status, and DNS status with the resolver organizations. It
  saves only `State.IPv6`, `State.DNS` and `VerifiedAt`. Exit 1 on any `leak`.
- **`connect` sequence:**
  1. Identity.
  2. Relays (`LoadRelays`).
  3. `InRadius`. If empty, print the nearest relay and distance and exit 3.
  4. `Choose`.
  5. `EnsureSecretDir`, render and `writeAtomic` the conf (0600).
  6. `plat.Up`.
  7. `WaitHandshake`. If it fails, run `plat.Down`, clear state, print the hint `try --port 53 or --port 123 on restrictive Wi-Fi`, and exit 1.
  8. `chk.Detect` must report `MullvadExit`, otherwise warn.
  9. Save state, and print the step list.
  10. If the mode is auto or failover is `next`, call `ensureWatcher` (Task 10).
- **`rotate`:**
  - Requires an active state.
  - Windows + kill switch + live swap error: refuse (§5.6) and never restart.
  - On `ErrHandshakeTimeout`: mark the relay failed and either try one more candidate or stop, per `EffectiveFailover`.
  - On success: update state, `PushExitIP`, and verify.
- **`status`:** local only.
  - Service state via `plat.State`.
  - Handshake age via `tun.Handshake`, or `n/a (run elevated)` if that errors.
  - Last verified exit with its age, center, radius, distance, latency "at connect", kill switch, auto rotation, next rotation.
  - Final sentence per §5.12 and per mode.
- **`nodes`:** unprivileged. Lists the candidates in the radius as a table (host, city, km). Pings are added only when elevated. `--refresh` forces a fetch.
- **`config`:**
  - `show`: settings plus whether an identity is imported (never the key).
  - `import FILE`: `ParseMullvadConf`, `RenderIdentity`, written to `SecretDir/identity.conf`. Print the dropped directives and "delete the downloaded file now".
  - `set KEY VALUE`: keys match the JSON names. Validate before saving.
- **`stop`:** stop the watcher by setting `Active=false` in state, then `plat.Down`, then clear the session fields. It is a no-op with a message when inactive.
- **`restore`:** works with missing or corrupt state.
  1. `plat.Down` (errors ignored when not installed).
  2. `plat.Sweep`.
  3. Reset state.
  4. Report each item removed and "network restored".
- **`doctor`:** `plat.Doctor()`, plus checks for identity present, relay cache age, watcher liveness, leftovers (service installed while state inactive), and api.mullvad.net reachable (5 s).
- **Order** for mutating commands: parse flags, then validate, then check elevation, then take the global lock `dir/georotate.lock` (wait 30 s), then act.

- [ ] **Step 1: Write the failing tests**

Test helper in `commands_test.go`:
`func newTestApp(t *testing.T, elevated bool) (*app, *fakePlatform, func() string)`.
The third value returns the UI output written since the last call and then
resets it. The helper:
- Sets `dir := t.TempDir()` and `GEOROTATE_DIR=dir`.
- Writes `relays.json` from `testdata/relays_sample.json`, parsed and fresh.
- Writes `secret/identity.conf` with a fake identity.
- `type fakePlatform struct{ calls []string; elevated, running bool; hs map[string]int64 }`:
  - Records `"Up"`, `"Down"` and `"Sweep"`.
  - `Up` reads the peer `PublicKey` from the conf file and sets `hs[key]`
    to the current time + 1, so the first handshake succeeds.
  - `SecretDir` is `dir/secret`.
- Builds `Tunnel` on a fake runner that reads `hs` for `latest-handshakes`.
  Its `Trigger` marks the most recently `set … endpoint` peer as handshaken.
- Uses an httptest `Checker` whose `/json` returns `mullvad_exit_ip:true` with
  a different IP on each call.

```go
func TestStartValidationBeforeElevation(t *testing.T) {
	a, fp, out := newTestApp(t, false) // not elevated
	for _, args := range [][]string{{"start", "--radius", "-5"}, {"start", "--radius", "1.000"}, {"start", "--mode", "auto", "--interval", "10s"}, {"start", "--mode", "turbo"}} {
		if code := run(args, a); code != 2 { t.Errorf("%v: exit %d, want 2", args, code) }
	}
	if code := run([]string{"start"}, a); code != 1 || !strings.Contains(out(), "elevated") { t.Errorf("unelevated start: %d %q", code, out()) }
	if len(fp.calls) != 0 { t.Errorf("platform touched without elevation: %v", fp.calls) }
}

func TestStartNoNodesInRadius(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	if code := run([]string{"start", "--center", "-1.61,103.61", "--radius", "50"}, a); code != 3 { t.Fatalf("exit %d", code) }
	if !strings.Contains(out(), "Singapore") || !strings.Contains(out(), "324 km") || len(fp.calls) != 0 { t.Errorf("must name nearest relay, change nothing: %q %v", out(), fp.calls) }
}

func TestStartRotateStopLifecycle(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	if code := run([]string{"start", "--center", "-1.61,103.61", "--radius", "500"}, a); code != 0 { t.Fatalf("start: %d %s", code, out()) }
	st, _ := LoadState(a.dir)
	if !st.Active || st.Center.Source != "coords" || st.ExitIP == "" { t.Fatalf("%+v", st) }
	if code := run([]string{"start"}, a); code != 0 || !strings.Contains(out(), "already connected") { t.Error("second start must be a no-op") }
	first := st.Relay
	if code := run([]string{"rotate"}, a); code != 0 { t.Fatalf("rotate: %s", out()) }
	if st2, _ := LoadState(a.dir); st2.Relay == first || st2.Center != st.Center { t.Errorf("rotate must change relay and keep center: %s -> %s", first, st2.Relay) }
	if code := run([]string{"stop"}, a); code != 0 { t.Fatal("stop") }
	if code := run([]string{"stop"}, a); code != 0 || !strings.Contains(out(), "not connected") { t.Error("second stop must be a no-op") }
	if code := run([]string{"rotate"}, a); code != 1 { t.Error("rotate without session must exit 1") }
	_ = fp
}

func TestCenterAutoRefusedWhileConnected(t *testing.T) {
	a, fp, _ := newTestApp(t, true)
	fp.running = true
	_, err := a.resolveCenter("auto", State{Active: true}, &Config{})
	if err == nil || !strings.Contains(err.Error(), "while connected") { t.Errorf("got %v", err) }
}

func TestRestoreWithCorruptState(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	os.WriteFile(filepath.Join(a.dir, "state.json"), []byte("{bad"), 0o644)
	if code := run([]string{"restore"}, a); code != 0 { t.Fatalf("restore: %s", out()) }
	if !slices.Contains(fp.calls, "Down") || !slices.Contains(fp.calls, "Sweep") { t.Errorf("calls %v", fp.calls) }
}

func TestDryRunChangesNothing(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	if code := run([]string{"start", "--dry-run", "--center", "-1.61,103.61"}, a); code != 0 { t.Fatal(out()) }
	if len(fp.calls) != 0 || strings.Contains(out(), sgKey) || !strings.Contains(out(), "(redacted)") { t.Errorf("dry-run leaked or acted: %v", fp.calls) }
	if st, _ := LoadState(a.dir); st.Active { t.Error("dry-run saved state") }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'StartValidation|NoNodes|Lifecycle|CenterAuto|RestoreWithCorrupt|DryRun' .`
Expected: FAIL (undefined: run)

- [ ] **Step 3: Implement `main.go` and `commands.go`**

- `main()` builds the real `app` (`host` platform, `execRunner` or `dryRunner`, `NewChecker`, `time.Now`, `runtime.GOOS`). It calls `os.Exit(run(os.Args[1:], a))`.
- With no args and a TTY on stdin, it calls `interactive(a)` (Task 11). With no args and no TTY, it prints help.
- `--help` gives usage text listing every command from §5.9, with one example each. The help is part of `main.go`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./...`
Expected: PASS (all tasks so far)

- [ ] **Step 5: Commit**

```
git add main.go commands.go commands_test.go
git commit -m "feat: CLI commands with validation-first, elevation-checked mutations"
```

---

### Task 10: Watcher, auto rotation, pause/resume

**Files:**
- Create: `watch.go`, `watch_test.go`
- Modify: `commands.go`. `cmdPause`/`cmdResume` edit state only. `connect`/`cmdStop` call `ensureWatcher` and rely on the watcher exiting.

**Interfaces:**
- Consumes: `State`, `app.rotate`, `acquireLock`, `lockHeld`, `Platform.Spawn`, `Tunnel.Handshake`.
- Produces:
  - `type Action int`, with `ActNone, ActRotate, ActFailover, ActExit`
  - `func decide(st State, now time.Time, hsAge time.Duration, healthDue bool) Action`
  - `func backoff(streak int) time.Duration`
  - Constants:
    - `HealthEvery = 30 * time.Second`, `StaleAfter = 180 * time.Second`
    - `MaxFailStreak = 3`, `PollEvery = 5 * time.Second`
    - `maxLog = 256 << 10`
  - `func runWatcher(a *app) int`: hidden command `__watch`.
  - `func ensureWatcher(a *app) error`
  - `func watcherAlive(dir string) bool`
  - `func logEvent(dir, msg string)`

- [ ] **Step 1: Write the failing tests**

```go
func TestDecide(t *testing.T) {
	now := time.Unix(10_000, 0)
	auto := State{Active: true, Settings: Settings{Mode: "auto", Interval: Duration{5 * time.Minute}}, NextRotation: now.Add(-time.Second)}
	if decide(State{}, now, 0, false) != ActExit { t.Error("inactive must exit") }
	if decide(State{Active: true, Settings: Settings{Mode: "session"}}, now, 0, false) != ActExit { t.Error("session+same needs no watcher") }
	if decide(auto, now, time.Minute, false) != ActRotate { t.Error("due rotation") }
	p := auto; p.Paused = true
	if decide(p, now, time.Minute, false) != ActNone { t.Error("paused must not rotate") }
	stale := auto; stale.NextRotation = now.Add(time.Hour)
	if decide(stale, now, 4*time.Minute, true) != ActFailover { t.Error("stale handshake -> failover") }
	stale.NextRetry = now.Add(time.Minute)
	if decide(stale, now, 4*time.Minute, true) != ActNone { t.Error("backoff not respected") }
	stale.NextRetry, stale.FailStreak = time.Time{}, MaxFailStreak
	if decide(stale, now, 4*time.Minute, true) != ActNone { t.Error("degraded must stop switching") }
}

func TestBackoff(t *testing.T) {
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want { if got := backoff(i); got != w { t.Errorf("backoff(%d)=%v want %v", i, got, w) } }
}

func TestPauseResumeEditState(t *testing.T) {
	a, _, out := newTestApp(t, true)
	if code := run([]string{"pause"}, a); code != 0 || !strings.Contains(out(), "not in auto mode") { t.Error("pause outside auto") }
	SaveState(a.dir, State{Active: true, Settings: Settings{Mode: "auto", Interval: Duration{5 * time.Minute}}})
	run([]string{"pause"}, a)
	if st, _ := LoadState(a.dir); !st.Paused { t.Error("pause") }
	run([]string{"resume", "--interval", "10m"}, a)
	if st, _ := LoadState(a.dir); st.Paused || st.Settings.Interval.Duration != 10*time.Minute || st.NextRotation.IsZero() { t.Errorf("resume: %+v", st) }
}

func TestLogCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5000; i++ { logEvent(dir, strings.Repeat("x", 100)) }
	if fi, _ := os.Stat(filepath.Join(dir, "watcher.log")); fi.Size() > maxLog { t.Errorf("log %d bytes", fi.Size()) }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'Decide|Backoff|PauseResume|LogCap' .`
Expected: FAIL (undefined: decide)

- [ ] **Step 3: Implement `watch.go`**

- The watcher loop:
  - takes `watcher.lock` (exit 0 if it is already held);
  - re-reads state every `PollEvery`;
  - computes the handshake age every `HealthEvery`;
  - acts on `decide`, taking the global lock for `rotate`/failover.
- Failover:
  - success resets `FailStreak`;
  - failure increments it and sets `NextRetry = now + backoff(streak)`;
  - at `MaxFailStreak` it sets `Degraded` and logs the reason.
- After an auto rotation: `NextRotation = now + interval`.
- `logEvent` lines are RFC 3339 timestamp + message. If the file exceeds `maxLog`, keep the newest half.
- `ensureWatcher` is a no-op when `decide` would exit or when `watcherAlive`. Otherwise it calls `plat.Spawn("__watch")`.
- `status` shows the auto-rotation line as one of:
  - `On · every 5m · next in 3m12s`;
  - `Paused`;
  - `Stopped · run georotate resume`, when the state says auto but the watcher is not alive (for example after a reboot).

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./...`
Expected: PASS

- [ ] **Step 5: Commit**

```
git add watch.go watch_test.go commands.go
git commit -m "feat: detached watcher for auto rotation and next-node failover"
```

---

### Task 11: Interactive menu and custom wizard

**Files:**
- Create: `interactive.go`, `interactive_test.go`

**Interfaces:**
- Consumes: `UI.Menu`, `UI.Ask`, `ParseRadius`, `ParseInterval`, `Settings.Validate`, `cmdStart`/`cmdStatus`/`cmdRotate`/`cmdStop`.
- Produces:
  - `func interactive(a *app) int`
  - `func wizard(u *UI, base Settings, goos string, full bool) (Settings, error)`: `full=false` asks for mode, center, radius and (for auto) interval. `full=true` (custom) also asks for prefer, max latency, failover, kill switch (an off answer prints the exposure warning and asks for confirmation), allow LAN and persist.

Menu layout:
- Not connected: the header `georotate`, then a numbered menu `Start · Status · Nodes · Doctor · Quit`.
- Connected: the menu becomes `Rotate · Status · Stop · Quit`.
- Mode menu, with hints:
  - `1 Session · change once, keep until you stop (default)`
  - `2 Manual · change only when you run rotate`
  - `3 Auto · change every interval`
  - `4 Custom · set every option`
- Invalid answers are re-asked with the validation message. Defaults are shown in brackets.

- [ ] **Step 1: Write the failing tests**

```go
func TestWizardBasic(t *testing.T) {
	var b bytes.Buffer
	u := newTestUI(&b, "3\nJambi\n1.000\n1000\n5m\n") // auto, city, ambiguous radius re-asked, then 1000, 5m
	s, err := wizard(u, DefaultSettings(), "windows", false)
	if err != nil || s.Mode != "auto" || s.Center != "Jambi" || s.RadiusKM != 1000 || s.Interval.Duration != 5*time.Minute { t.Fatalf("%+v %v", s, err) }
	if !strings.Contains(b.String(), "write 1000") { t.Error("ambiguity hint not shown") }
}

func TestWizardKillSwitchOffNeedsConfirmation(t *testing.T) {
	var b bytes.Buffer
	// custom: mode 1, center default, radius default, prefer default, max latency default, failover default, kill switch "off", confirm "n" -> stays on
	u := newTestUI(&b, "1\n\n\n\n\n\noff\nn\n\n\n")
	s, err := wizard(u, DefaultSettings(), "linux", true)
	if err != nil || !s.KillSwitch || !strings.Contains(b.String(), "real IP") { t.Errorf("%+v %v %q", s, err, b.String()) }
}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `go test -run 'Wizard' .`
Expected: FAIL (undefined: wizard)

- [ ] **Step 3: Implement `interactive.go`**

- [ ] **Step 4: Run tests to verify they pass**

Run: `go test ./...`
Expected: PASS

- [ ] **Step 5: Commit**

```
git add interactive.go interactive_test.go
git commit -m "feat: interactive menu and custom-mode wizard"
```

---

### Task 12: Documentation, CI and release pipeline

**Files:**
- Create: `README.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `config.example.json`, `docs/testing.md`, `docs/release.md`, `.github/workflows/ci.yml`, `.github/workflows/release.yml`

**Interfaces:**
- Consumes: the command list and flags (Task 9), the JSON keys of `Settings` (Task 5).

Content pinned by the spec:
- **LICENSE:** MIT, `Copyright (c) 2026 Albatany`.
- **README:**
  - What it is, how it works (diagram in text), requirements (WireGuard for Windows MSI; Debian `apt install wireguard-tools iptables openresolv`), Mullvad setup (download one config, `config import`), install from Releases with checksum verification, quick start, all commands, modes table.
  - Kill switch / LAN / captive-portal notes (§5.7). Network compatibility and limitations (§5.7a).
  - The privacy statement and the "what this does not protect against" list (§6). Every network endpoint the tool contacts (§5.10).
  - Troubleshooting: no handshake → `--port 53`; locked out → `georotate restore`, or the manual commands from §5.9; 0 nodes in radius; DNS leak.
  - GeoNames attribution.
- **SECURITY.md:** reporting channel (GitHub private vulnerability reporting), supported versions, threat model summary, install-path guidance (§6).
- **CONTRIBUTING.md:** Go version, `go test ./...`, cross-compile checks, the English-only rule, and "no new dependencies without discussion".
- **CHANGELOG.md:** Keep a Changelog format, `## [0.1.0] - unreleased`.
- **config.example.json:** `DefaultSettings()` serialized.
- **docs/testing.md:**
  - Result table with buckets real / simulated / failed / not yet possible. It starts with automated results only.
  - The manual checklist for Windows real tests (§7), Debian, Wi-Fi and hotspot.
- **docs/release.md:** exact commands, **not executed**:
  - `gh repo create Albatany/georotate --public --source . --remote origin`
  - `git push -u origin main`
  - `git tag -a v0.1.0 -m "georotate v0.1.0"`, then `git push origin v0.1.0`
  - Then review the draft release in GitHub and publish it.
- **ci.yml:** on push/PR.
  - Matrix jobs `windows-latest` and `ubuntu-latest`, with `actions/setup-go` (`go-version-file: go.mod`), then `go vet ./...` and `go test ./...`.
  - Job `debian` in container `debian:stable`: install `golang` or download Go, then run the tests.
  - Cross-build step for 4 targets.
  - Permissions `contents: read`. Pin actions by full commit SHA.
- **release.yml:** on tag `v*`.
  - Build `windows/amd64`, `windows/arm64`, `linux/amd64`, `linux/arm64` with `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${tag}"`.
  - Name artifacts `georotate_<ver>_<os>_<arch>[.exe]` and generate `SHA256SUMS`.
  - Run `gh release create "$tag" --draft --verify-tag --notes-file …` with all artifacts.
  - Permissions `contents: write`.

- [ ] **Step 1: Write all files above**
- [ ] **Step 2: Verify locally**

Run, from Git Bash:
```
go vet ./...
go test ./...
for t in windows/amd64 windows/arm64 linux/amd64 linux/arm64; do GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 go build -trimpath -o /dev/null . || exit 1; done
```
Expected: all pass. `config.example.json` decodes into `Settings` and validates (add `TestExampleConfigValid` in `state_test.go`).

- [ ] **Step 3: Commit**

```
git add README.md LICENSE SECURITY.md CONTRIBUTING.md CHANGELOG.md config.example.json docs/testing.md docs/release.md .github state_test.go
git commit -m "docs: README, policies, testing record, CI and release workflows"
```

---

### Task 13: Real-environment validation (gated on the user)

**Precondition:** the user has installed WireGuard for Windows and has an active Mullvad account with a downloaded config, and has explicitly approved network-changing tests in this session. If not, skip and leave every item below marked "not yet possible" in `docs/testing.md`.

- [ ] **Step 1: Rollback first.** Build `georotate.exe`. Confirm `georotate restore --dry-run` and the manual fallback `wireguard /uninstalltunnelservice georotate` are known and printed to the user. Snapshot `route print`, `Get-DnsClientServerAddress` and `Get-NetAdapter` to the scratchpad.
- [ ] **Step 2:** `doctor`, `config import`, `nodes`, `start --dry-run`.
- [ ] **Step 3:** `start`, then `verify` (IPv4 pass, DNS pass, IPv6 shows blocked/unavailable on this network). Record the exit IP change and the real distance.
- [ ] **Step 4 (H5/H4):** close the terminal, reopen, `status`. The tunnel is still active.
- [ ] **Step 5 (H1–H3):** `rotate` ×3. Measure the switch time by timestamping a 100 ms-interval `curl` loop against `am.i.mullvad.net/json`. Confirm the WFP filters stay (a request with the kill switch on never shows the real IP).
- [ ] **Step 6:** `start --mode auto --interval 30s` for 3+ cycles, then `pause`, `resume --interval 1m`. Sample watcher CPU/RAM with `Get-Process`.
- [ ] **Step 7:** Kill switch: set a bogus endpoint with `wg set`. Requests must fail rather than reveal the real IP. Then `rotate` to recover.
- [ ] **Step 8:** `stop`, `restore`. Diff against the Step 1 snapshots. Then `verify`, which shows the real IP and `mullvad_exit_ip=false`.
- [ ] **Step 9:** Record every result in `docs/testing.md` under the correct bucket, then commit `docs/testing.md`.
