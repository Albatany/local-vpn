package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakePlatform struct {
	mu        sync.Mutex
	calls     []string
	elevated  bool
	running   bool
	hs        map[string]int64
	lastAdded string
	dir       string
	upErr     error // simulate a failing tunnel start (e.g. a PostUp error)
	downErr   error // simulate a stuck tunnel service
	noHS      bool  // the exit node never answers (blocked port, expired account)
	wgCalls   []string
	keyFileOK bool // every private-key file named in a wg call existed and held a key
}

func (f *fakePlatform) record(c string) { f.mu.Lock(); f.calls = append(f.calls, c); f.mu.Unlock() }

var peerKeyRe = regexp.MustCompile(`(?m)^PublicKey = (\S+)$`)

func (f *fakePlatform) platform() Platform {
	conf := filepath.Join(f.dir, "secret", TunnelName+".conf")
	return Platform{
		Up: func(run Runner, path, persist string) error {
			f.record("Up")
			if f.upErr != nil {
				return f.upErr
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if m := peerKeyRe.FindSubmatch(data); m != nil && !f.noHS {
				f.hs[string(m[1])] = time.Now().Unix() + 1
			}
			f.running = true
			return nil
		},
		Down: func(Runner) error {
			f.record("Down")
			if f.downErr != nil {
				return f.downErr
			}
			f.running = false
			return nil
		},
		State:           func() (bool, bool, error) { return f.running, f.running, nil },
		Elevated:        func() bool { return f.elevated },
		Spawn:           func(...string) error { f.record("Spawn"); return nil },
		Uplink:          func() (string, string) { return "Ethernet 2", "Ethernet" },
		Sweep:           func(Runner) ([]string, error) { f.record("Sweep"); return nil, nil },
		WGPath:          func() string { return "wg" },
		ConfPath:        func() string { return conf },
		SecretDir:       func() string { return filepath.Join(f.dir, "secret") },
		EnsureSecretDir: func() error { return os.MkdirAll(filepath.Join(f.dir, "secret"), 0o700) },
		EnsureDataDir:   func() error { return os.MkdirAll(f.dir, 0o755) },
		Doctor:          func() []Check { return nil },
	}
}

// fakeWG answers `wg show … latest-handshakes` from the platform's handshake table.
func (f *fakePlatform) wg(name string, args ...string) (string, error) {
	joined := strings.Join(args, " ")
	if joined == "show georotate latest-handshakes" {
		var b strings.Builder
		for k, v := range f.hs {
			fmt.Fprintf(&b, "%s\t%d\n", k, v)
		}
		return b.String(), nil
	}
	f.wgCalls = append(f.wgCalls, joined)
	for i, a := range args {
		switch {
		case a == "endpoint" && i > 0:
			f.lastAdded = args[i-1]
			if args[2] == "private-key" && !f.noHS { // pool switch: the new peer answers
				f.hs[args[i-1]] = time.Now().Unix() + 1
			}
		case a == "private-key" && i+1 < len(args):
			b, err := os.ReadFile(args[i+1])
			f.keyFileOK = err == nil && validKey(strings.TrimSpace(string(b)))
		}
	}
	return "", nil
}

func newTestApp(t *testing.T, elevated bool) (*app, *fakePlatform, func() string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("GEOROTATE_DIR", dir)
	f, err := os.Open("testdata/relays_sample.json")
	if err != nil {
		t.Fatal(err)
	}
	l, err := ParseRelays(f)
	f.Close()
	if err != nil {
		t.Fatal(err)
	}
	l.Fetched = time.Now()
	data, _ := json.Marshal(l)
	os.WriteFile(filepath.Join(dir, "relays.json"), data, 0o644)
	os.MkdirAll(filepath.Join(dir, "secret"), 0o700)
	os.WriteFile(filepath.Join(dir, "secret", "identity.conf"), []byte(RenderIdentity(Identity{PrivateKey: privKey, Address: "10.66.1.2/32"})), 0o600)

	fp := &fakePlatform{elevated: elevated, hs: map[string]int64{}, dir: dir}
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		fmt.Fprintf(w, `{"ip":"185.65.134.%d","city":"Singapore","country":"Singapore","organization":"Org %d","mullvad_exit_ip":true}`, n, n)
	}))
	t.Cleanup(srv.Close)

	var buf bytes.Buffer
	a := &app{
		ui: newTestUI(&buf, ""), dir: dir, plat: fp.platform(), goos: "linux",
		chk:  Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/" + id }},
		http: srv.Client(), now: time.Now,
		ping: func(string) (int, error) { return 20, nil },
	}
	a.tun = &Tunnel{Run: fp.wg, WG: "wg", Now: time.Now, Sleep: func(time.Duration) {}, HandshakeTimeout: time.Second,
		Trigger: func(string) error { fp.hs[fp.lastAdded] = time.Now().Unix() + 1; return nil }}
	out := func() string { s := buf.String(); buf.Reset(); return s }
	return a, fp, out
}

func TestStartValidationBeforeElevation(t *testing.T) {
	a, fp, out := newTestApp(t, false) // not elevated
	for _, args := range [][]string{{"start", "--radius", "-5"}, {"start", "--radius", "1.000"}, {"start", "--mode", "auto", "--interval", "10s"}, {"start", "--mode", "turbo"}} {
		if code := run(args, a); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	out()
	if code := run([]string{"start"}, a); code != 1 || !strings.Contains(out(), "elevated") {
		t.Errorf("unelevated start: %d", code)
	}
	if len(fp.calls) != 0 {
		t.Errorf("platform touched without elevation: %v", fp.calls)
	}
}

// Found by the real Mullvad run: an account without paid time fails exactly
// like a blocked port (no handshake), so the hint must name both causes.
func TestStartHandshakeFailureNamesLikelyCauses(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	fp.noHS = true
	if code := run([]string{"start", "--center", "Singapore", "--radius", "50"}, a); code != 1 {
		t.Fatalf("exit %d: %s", code, out())
	}
	o := out()
	for _, want := range []string{"no answer", "--port 53", "account", "mullvad.net"} {
		if !strings.Contains(o, want) {
			t.Errorf("missing %q in:\n%s", want, o)
		}
	}
	if fp.running {
		t.Error("the tunnel must be removed after a failed handshake")
	}
	if st, _ := LoadState(a.dir); st.Active {
		t.Error("the session must not stay active")
	}
}

// Found with the real Mullvad download: the account page hands out a .zip of
// per-server configs (all with the same key), so import takes it as-is.
func TestConfigImportAcceptsMullvadZip(t *testing.T) {
	a, _, out := newTestApp(t, true)
	conf, err := os.ReadFile("testdata/mullvad_sample.conf")
	if err != nil {
		t.Fatal(err)
	}
	mkzip := func(name string, files map[string][]byte) string {
		p := filepath.Join(t.TempDir(), name)
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		zw := zip.NewWriter(f)
		for n, b := range files {
			w, _ := zw.Create(n)
			w.Write(b)
		}
		zw.Close()
		f.Close()
		return p
	}
	idPath := filepath.Join(a.dir, "secret", "identity.conf")
	os.Remove(idPath)

	ok := mkzip("mullvad_wireguard_windows_sg_sin.zip", map[string][]byte{"sg-sin-wg-001.conf": conf})
	if code := run([]string{"config", "import", ok}, a); code != 0 {
		t.Fatalf("zip import: exit %d: %s", code, out())
	}
	data, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := ReadIdentity(data); err != nil || id.PrivateKey != privKey {
		t.Errorf("identity from zip = %+v, %v", id, err)
	}

	empty := mkzip("empty.zip", map[string][]byte{"readme.txt": []byte("hi")})
	if code := run([]string{"config", "import", empty}, a); code != 2 || !strings.Contains(out(), ".conf") {
		t.Errorf("a zip without a .conf must be a usage error naming .conf (exit %d)", code)
	}
}

// configImport had a dry-run branch the CLI could not reach. Validating a
// config needs no elevation and must save nothing.
func TestConfigImportDryRunValidatesUnelevated(t *testing.T) {
	a, _, out := newTestApp(t, false) // not elevated
	idPath := filepath.Join(a.dir, "secret", "identity.conf")
	os.Remove(idPath)
	if code := run([]string{"config", "import", "--dry-run", "testdata/mullvad_sample.conf"}, a); code != 0 {
		t.Fatalf("exit %d: %s", code, out())
	}
	if o := out(); !strings.Contains(o, "valid") || !strings.Contains(o, "nothing was saved") {
		t.Errorf("dry-run output: %q", o)
	}
	if _, err := os.Stat(idPath); !errors.Is(err, os.ErrNotExist) {
		t.Error("dry-run must not save the identity")
	}
}

// savePoolFixture puts the Proton sample (and optionally more entries) in the pool.
func savePoolFixture(t *testing.T, a *app, extra ...PoolEntry) PoolEntry {
	t.Helper()
	e, priv, _, err := ParsePoolConf(protonConf(t, nil), "nl.conf", "")
	if err != nil {
		t.Fatal(err)
	}
	es := append([]PoolEntry{e}, extra...)
	keys := map[string]string{}
	for _, x := range es {
		keys[x.PeerKey] = priv
	}
	if err := SavePool(a.dir, es); err != nil {
		t.Fatal(err)
	}
	if err := SavePoolKeys(filepath.Join(a.dir, "secret"), keys); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestProviderAutoRule(t *testing.T) {
	a, _, _ := newTestApp(t, true)
	s := DefaultSettings()
	if s.Provider != "auto" {
		t.Errorf("default provider = %q, want auto", s.Provider)
	}
	if p := a.providerFor(s); p != "mullvad" {
		t.Errorf("empty pool: auto = %s, want mullvad", p)
	}
	savePoolFixture(t, a)
	if p := a.providerFor(s); p != "pool" {
		t.Errorf("pool with entries: auto = %s, want pool", p)
	}
	s.Provider = "mullvad"
	if p := a.providerFor(s); p != "mullvad" {
		t.Errorf("explicit mullvad = %s", p)
	}
	s.Provider = "bogus"
	if err := s.Validate("linux"); err == nil {
		t.Error("an unknown provider must be refused")
	}
}

func TestConfigImportRoutesProtonToPool(t *testing.T) {
	a, fp, out := newTestApp(t, false) // unelevated: dry-run only
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "a-NL-FREE-223.conf"), protonConf(t, nil), 0o644)
	os.WriteFile(filepath.Join(src, "b.conf"), protonConf(t, func(s string) string {
		s = strings.Replace(s, protonPeer, protonPeer2, 1)
		return strings.Replace(s, "# NL-FREE#223", "# JP-FREE#7", 1)
	}), 0o644)
	mv, err := os.ReadFile("testdata/mullvad_sample.conf")
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(src, "mullvad.conf"), mv, 0o644)
	os.WriteFile(filepath.Join(src, "notes.txt"), []byte("not a config"), 0o644)
	idPath := filepath.Join(a.dir, "secret", "identity.conf")
	os.Remove(idPath)

	if code := run([]string{"config", "import", "--dry-run", src}, a); code != 0 {
		t.Fatalf("dry-run: exit %d: %s", code, out())
	}
	o := out()
	for _, want := range []string{"NL-FREE#223", "JP-FREE#7", "Mullvad", "nothing was saved"} {
		if !strings.Contains(o, want) {
			t.Errorf("dry-run output misses %q:\n%s", want, o)
		}
	}
	if es, _ := LoadPool(a.dir); len(es) != 0 {
		t.Error("dry-run saved the pool")
	}

	fp.elevated = true
	if code := run([]string{"config", "import", src}, a); code != 0 {
		t.Fatalf("import: exit %d: %s", code, out())
	}
	o = out()
	if es, err := LoadPool(a.dir); err != nil || len(es) != 2 {
		t.Fatalf("pool = %+v, %v; want 2 entries", es, err)
	}
	if keys, _ := LoadPoolKeys(filepath.Join(a.dir, "secret")); keys[protonPeer] != protonPriv || keys[protonPeer2] != protonPriv {
		t.Error("pool keys not saved")
	}
	if _, err := os.Stat(idPath); err != nil {
		t.Error("the Mullvad config must still go to the Mullvad identity")
	}
	if strings.Contains(o, protonPriv) || strings.Contains(o, privKey) {
		t.Error("import output shows a private key")
	}
}

func TestConfigPoolClear(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	if code := run([]string{"config", "pool", "clear"}, a); code != 0 {
		t.Fatalf("exit %d: %s", code, out())
	}
	if es, _ := LoadPool(a.dir); len(es) != 0 {
		t.Error("pool not cleared")
	}
	if k, _ := LoadPoolKeys(filepath.Join(a.dir, "secret")); len(k) != 0 {
		t.Error("pool keys not cleared")
	}
}

func TestPoolAutoIntervalFloor(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	savePoolFixture(t, a)
	code := run([]string{"start", "--mode", "auto", "--interval", "1m", "--center", "Rotterdam", "--radius", "100"}, a)
	if o := out(); code != 2 || !strings.Contains(o, "5m") {
		t.Errorf("pool + auto 1m: exit %d, want 2 naming 5m: %s", code, o)
	}
	if len(fp.calls) != 0 {
		t.Errorf("nothing may change: %v", fp.calls)
	}
}

func TestStartPoolConnects(t *testing.T) {
	a, _, out := newTestApp(t, true)
	e := savePoolFixture(t, a)
	if code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("exit %d: %s", code, out())
	}
	conf, _ := os.ReadFile(filepath.Join(a.dir, "secret", TunnelName+".conf"))
	for _, want := range []string{"PrivateKey = " + protonPriv, "Address = 10.2.0.2/32", "DNS = 10.2.0.1",
		"PublicKey = " + protonPeer, "Endpoint = 185.132.133.79:51820"} {
		if !strings.Contains(string(conf), want) {
			t.Errorf("tunnel config misses %q:\n%s", want, conf)
		}
	}
	st, _ := LoadState(a.dir)
	if st.Provider != "pool" || st.Relay != e.Name || st.ExitIP != "185.65.134.2" || st.ExitOrg != "Org 2" || st.RealIPMAC == "" || st.RealOrgMAC == "" {
		t.Errorf("state = provider %q relay %q exit %q org %q mac %q/%q", st.Provider, st.Relay, st.ExitIP, st.ExitOrg, st.RealIPMAC, st.RealOrgMAC)
	}
	// Review focus 2: the baseline (the real IP, request 1) is never stored in plain text.
	if raw, _ := os.ReadFile(filepath.Join(a.dir, "state.json")); strings.Contains(string(raw), `185.65.134.1"`) || strings.Contains(string(raw), `"Org 1"`) {
		t.Errorf("real IP or ISP stored in plain text:\n%s", raw)
	}
}

func TestStartPoolRealIPExitIsNotStored(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"203.0.113.7","city":"Jambi","country":"Indonesia","organization":"Home ISP","mullvad_exit_ip":false}`)
	}))
	t.Cleanup(srv.Close)
	a.chk = Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/" + id }}
	code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a)
	if o := out(); code != 1 || !strings.Contains(o, "real IP") {
		t.Errorf("exit %d, want 1 naming the real IP:\n%s", code, o)
	}
	st, _ := LoadState(a.dir)
	if st.ExitIP != "" {
		t.Errorf("the real IP was stored as the exit: %q", st.ExitIP)
	}
	if raw, _ := os.ReadFile(filepath.Join(a.dir, "state.json")); strings.Contains(string(raw), "203.0.113.7") || strings.Contains(string(raw), "Home ISP") {
		t.Errorf("real IP or ISP stored in plain text:\n%s", raw)
	}
}

func TestStartPoolBaselineFailureChangesNothing(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	savePoolFixture(t, a)
	a.chk = Checker{Client: &http.Client{Timeout: 2 * time.Second}, Base: "http://127.0.0.1:1", LeakURL: func(id, d string) string { return "http://127.0.0.1:1/" + id }}
	code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a)
	if o := out(); code == 0 || !strings.Contains(o, "baseline") {
		t.Errorf("exit %d, want a failure naming the baseline:\n%s", code, o)
	}
	if slices.Contains(fp.calls, "Up") {
		t.Errorf("no change may happen without a baseline: %v", fp.calls)
	}
}

func TestPoolSessionGuards(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	if code := run([]string{"start", "--mode", "auto", "--interval", "10m", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	out()
	if code := run([]string{"resume", "--interval", "1m"}, a); code != 2 || !strings.Contains(out(), "5m") {
		t.Errorf("resume --interval 1m on a pool session: exit %d, want 2", code)
	}
	if code := run([]string{"config", "pool", "clear"}, a); code == 0 {
		t.Error("clearing the pool during a pool session must be refused")
	}
	if es, _ := LoadPool(a.dir); len(es) == 0 {
		t.Error("the pool was cleared during a session")
	}
}

// poolEntry2 is a second Proton server; edit can change more fields.
func poolEntry2(t *testing.T, edit func(string) string) PoolEntry {
	t.Helper()
	e, _, _, err := ParsePoolConf(protonConf(t, func(s string) string {
		s = strings.Replace(s, protonPeer, protonPeer2, 1)
		s = strings.Replace(s, "# NL-FREE#223", "# NL-FREE#224", 1)
		s = strings.Replace(s, "185.132.133.79", "185.132.133.80", 1)
		if edit != nil {
			s = edit(s)
		}
		return s
	}), "nl2.conf", "")
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRotatePoolSwitchesKeyAndPeer(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	savePoolFixture(t, a, poolEntry2(t, nil))
	if code := run([]string{"start", "--mode", "manual", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	st0, _ := LoadState(a.dir)
	fp.wgCalls = nil
	if code := run([]string{"rotate"}, a); code != 0 {
		t.Fatalf("rotate: exit %d: %s", code, out())
	}
	st1, _ := LoadState(a.dir)
	if st1.RelayKey == st0.RelayKey || st1.Relay == st0.Relay || st1.ExitIP == "" {
		t.Errorf("rotation did not move: %s -> %s (exit %q)", st0.Relay, st1.Relay, st1.ExitIP)
	}
	switched := false
	for _, c := range fp.wgCalls {
		if strings.HasPrefix(c, "set georotate private-key ") && strings.Contains(c, "peer "+st0.RelayKey+" remove peer "+st1.RelayKey+" endpoint ") {
			switched = true
		}
	}
	if !switched || !fp.keyFileOK {
		t.Errorf("no single key+peer switch with a real key file: %v (key file ok=%v)", fp.wgCalls, fp.keyFileOK)
	}
	if conf, _ := os.ReadFile(filepath.Join(a.dir, "secret", TunnelName+".conf")); !strings.Contains(string(conf), "PublicKey = "+st1.RelayKey) {
		t.Error("the tunnel config must follow the new node (a restart lands there)")
	}
	// Review focus 4: temporary private-key files never stay behind.
	ents, _ := os.ReadDir(filepath.Join(a.dir, "secret"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".key-") {
			t.Errorf("temporary key file left: %s", e.Name())
		}
	}
}

func TestRotatePoolSkipsDifferentAddress(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	savePoolFixture(t, a, poolEntry2(t, func(s string) string { return strings.Replace(s, "10.2.0.2/32", "10.2.0.3/32", 1) }))
	if code := run([]string{"start", "--mode", "manual", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	st0, _ := LoadState(a.dir)
	fp.wgCalls = nil
	code := run([]string{"rotate"}, a)
	st1, _ := LoadState(a.dir)
	if code != 0 || st1.RelayKey != st0.RelayKey {
		t.Errorf("exit %d; relay %s -> %s: a different tunnel address cannot be switched live", code, st0.Relay, st1.Relay)
	}
	for _, c := range fp.wgCalls {
		if strings.Contains(c, "private-key") {
			t.Errorf("unexpected switch: %s", c)
		}
	}
}

func TestVerifyPoolSession(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	if code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	st, _ := LoadState(a.dir) // exit 185.65.134.2, org "Org 2"
	routes := func(ip string, dnsOrg string) map[string]string {
		return map[string]string{
			"/config":  `{"dns_leak_domain":"x","ipv4_url":"SRV/v4","ipv6_url":"SRV/v6"}`,
			"/v4/json": `{"ip":"` + ip + `","organization":"Org 2","mullvad_exit_ip":false}`,
			"/dns/":    `[{"ip":"198.51.100.9","organization":"` + dnsOrg + `","mullvad_dns":false}]`,
		}
	}
	out()
	a.chk = checkerOn(checkServer(t, routes(st.ExitIP, "Org 2")))
	if code := run([]string{"verify"}, a); code != 0 {
		t.Errorf("positive match must pass (exit %d):\n%s", code, out())
	} else if o := out(); !strings.Contains(o, "All checks passed") || strings.Contains(o, "Mullvad exit") {
		t.Errorf("pool verify output:\n%s", o)
	}
	a.chk = checkerOn(checkServer(t, routes("185.65.134.99", "Org 2")))
	if code := run([]string{"verify"}, a); code != 1 || !strings.Contains(out(), "Unverified") {
		t.Errorf("a different IP must be unverified, not pass (exit %d)", code)
	}
}

func TestNodesAndDoctorShowPool(t *testing.T) {
	a, _, out := newTestApp(t, false) // read-only commands work unelevated
	savePoolFixture(t, a, poolEntry2(t, nil))
	if code := run([]string{"nodes", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("nodes: exit %d: %s", code, out())
	}
	if o := out(); !strings.Contains(o, "NL-FREE#223") || !strings.Contains(o, "NL-FREE#224") || !strings.Contains(o, "≈ Rotterdam") {
		t.Errorf("nodes must list the pool:\n%s", o)
	}
	run([]string{"doctor"}, a)
	if o := out(); !strings.Contains(o, "pool") || !strings.Contains(o, "2 server") {
		t.Errorf("doctor must show the pool:\n%s", o)
	}
}

// Found in the real Proton run: the first check right after the handshake
// failed, so no exit was recorded. The exit check retries.
func TestStartPoolRetriesExitCheck(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		// The real rotation showed new requests failing for ~2-3 s after a
		// switch: requests 2-4 (the first three through the new tunnel) fail.
		if n >= 2 && n <= 4 {
			w.WriteHeader(502)
			return
		}
		if n == 1 { // the baseline: the user's real connection and ISP
			fmt.Fprint(w, `{"ip":"203.0.113.7","organization":"Home ISP","mullvad_exit_ip":false}`)
			return
		}
		fmt.Fprintf(w, `{"ip":"185.132.133.%d","organization":"WorldStream B.V.","mullvad_exit_ip":false}`, 100+n)
	}))
	t.Cleanup(srv.Close)
	a.chk = Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/" + id }}
	if code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("exit %d: %s", code, out())
	}
	if st, _ := LoadState(a.dir); st.ExitIP != "185.132.133.105" || st.ExitOrg != "WorldStream B.V." {
		t.Errorf("exit = %q (%q), want the retried check's answer", st.ExitIP, st.ExitOrg)
	}
}

// With no exit recorded, an elevated verify adopts the current exit if it is
// provably not the real IP (the same rule as start); unelevated cannot tell.
func TestVerifyPoolAdoptsExitWhenMissing(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	if code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	st, _ := LoadState(a.dir)
	st.ExitIP, st.ExitOrg = "", ""
	SaveState(a.dir, st)
	routes := map[string]string{
		"/config":  `{"dns_leak_domain":"x","ipv4_url":"SRV/v4","ipv6_url":"SRV/v6"}`,
		"/v4/json": `{"ip":"185.132.133.110","organization":"WorldStream B.V.","mullvad_exit_ip":false}`,
		"/dns/":    `[{"ip":"198.51.100.9","organization":"WorldStream B.V.","mullvad_dns":false}]`,
	}
	out()
	a.chk = checkerOn(checkServer(t, routes))
	keyPath := filepath.Join(a.dir, "secret", "baseline.key")
	key, _ := os.ReadFile(keyPath)
	os.Remove(keyPath) // unelevated: the baseline key is unreadable
	if code := run([]string{"verify"}, a); code != 1 {
		t.Errorf("without the baseline key a missing exit cannot pass (exit %d)", code)
	}
	if st, _ := LoadState(a.dir); st.ExitIP != "" {
		t.Error("an exit was adopted without the baseline")
	}
	os.WriteFile(keyPath, key, 0o600)
	out()
	if code := run([]string{"verify"}, a); code != 0 {
		t.Errorf("elevated verify must adopt a non-real exit and pass (exit %d):\n%s", code, out())
	}
	if st, _ := LoadState(a.dir); st.ExitIP != "185.132.133.110" || st.ExitOrg != "WorldStream B.V." {
		t.Errorf("adopted exit = %q (%q)", st.ExitIP, st.ExitOrg)
	}
}

// Final review #1: the interactive menu calls startWith directly.
func TestStartWithEnforcesPoolFloor(t *testing.T) {
	a, fp, _ := newTestApp(t, true)
	savePoolFixture(t, a)
	s := DefaultSettings()
	s.Mode, s.Interval, s.Center, s.RadiusKM = "auto", Duration{30 * time.Second}, "Rotterdam", 100
	err := a.startWith(s, Config{})
	if err == nil || !strings.Contains(err.Error(), "5m") || slices.Contains(fp.calls, "Up") {
		t.Errorf("auto 30s on the pool via the menu: err=%v calls=%v", err, fp.calls)
	}
}

// Final review #2: the pool rule must not hide the other validation rules.
func TestValidatePoolKeepsOtherRules(t *testing.T) {
	s := DefaultSettings()
	s.Provider, s.AllowLAN, s.KillSwitch = "pool", true, true
	if err := s.Validate("windows"); err == nil || !strings.Contains(err.Error(), "--kill-switch off") {
		t.Errorf("provider pool skipped the allow-lan rule: %v", err)
	}
}

// Final review #3: leftover temporary key files (a killed process) are swept.
func TestStopSweepsLeftoverKeyFiles(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	if code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	stale := filepath.Join(a.dir, "secret", ".key-12345")
	os.WriteFile(stale, []byte(protonPriv+"\n"), 0o600)
	run([]string{"stop"}, a)
	if _, err := os.Stat(stale); !errors.Is(err, os.ErrNotExist) {
		t.Error("stop must remove leftover temporary key files")
	}
}

// Final review #4: an exit in the user's own ISP is not accepted either.
func TestStartPoolRefusesExitInRealISP(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a)
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++ // the ISP gave a new IP: the address differs, the organization does not
		fmt.Fprintf(w, `{"ip":"203.0.113.%d","organization":"Home ISP","mullvad_exit_ip":false}`, n)
	}))
	t.Cleanup(srv.Close)
	a.chk = Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/" + id }}
	code := run([]string{"start", "--center", "Rotterdam", "--radius", "100"}, a)
	if st, _ := LoadState(a.dir); code != 1 || st.ExitIP != "" {
		t.Errorf("exit in the real ISP: exit %d, stored %q:\n%s", code, st.ExitIP, out())
	}
}

// Final review #7: a different DNS server cannot be switched live either.
func TestRotatePoolSkipsDifferentDNS(t *testing.T) {
	a, _, out := newTestApp(t, true)
	savePoolFixture(t, a, poolEntry2(t, func(s string) string { return strings.Replace(s, "DNS = 10.2.0.1", "DNS = 10.2.0.9", 1) }))
	if code := run([]string{"start", "--mode", "manual", "--center", "Rotterdam", "--radius", "100"}, a); code != 0 {
		t.Fatalf("start: exit %d: %s", code, out())
	}
	st0, _ := LoadState(a.dir)
	run([]string{"rotate"}, a)
	if st1, _ := LoadState(a.dir); st1.RelayKey != st0.RelayKey {
		t.Errorf("switched to a server with another DNS: %s -> %s", st0.Relay, st1.Relay)
	}
}

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("blocked")
}

// Final review #8: Proton-only imports work without api.mullvad.net; doctor
// does not flag the Mullvad relay cache for pool users.
func TestPoolWorksWithoutMullvadAPI(t *testing.T) {
	a, _, out := newTestApp(t, true)
	os.Remove(filepath.Join(a.dir, "relays.json"))
	a.http = &http.Client{Transport: failingTransport{}}
	src := t.TempDir()
	os.WriteFile(filepath.Join(src, "nl.conf"), protonConf(t, nil), 0o644)
	if code := run([]string{"config", "import", src}, a); code != 0 {
		t.Fatalf("import without the relay list: exit %d: %s", code, out())
	}
	if es, _ := LoadPool(a.dir); len(es) != 1 {
		t.Errorf("pool = %d entries, want 1", len(es))
	}
	out()
	run([]string{"doctor"}, a)
	if o := out(); strings.Contains(o, "Relay list cache") {
		t.Errorf("doctor checks the Mullvad relay cache for a pool user:\n%s", o)
	}
}

// Found on the real Debian laptop: a fresh install's doctor only pointed to a
// paid Mullvad config. It names the free Proton route too.
func TestDoctorFreshInstallSuggestsProton(t *testing.T) {
	a, _, out := newTestApp(t, true)
	os.Remove(filepath.Join(a.dir, "secret", "identity.conf"))
	run([]string{"doctor"}, a)
	if o := out(); !strings.Contains(o, "Proton VPN Free") {
		t.Errorf("doctor on a fresh install must mention the free Proton route:\n%s", o)
	}
}

func TestStartNoNodesInRadius(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	if code := run([]string{"start", "--center", "-1.61,103.61", "--radius", "50"}, a); code != 3 {
		t.Fatalf("exit %d: %s", code, out())
	}
	if o := out(); !strings.Contains(o, "Singapore") || !strings.Contains(o, "324 km") || len(fp.calls) != 0 {
		t.Errorf("must name nearest relay, change nothing: %q %v", o, fp.calls)
	}
}

func TestStartRotateStopLifecycle(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	if code := run([]string{"start", "--center", "-1.61,103.61", "--radius", "500"}, a); code != 0 {
		t.Fatalf("start: %d %s", code, out())
	}
	st, _ := LoadState(a.dir)
	if !st.Active || st.Center.Source != "coords" || st.ExitIP == "" {
		t.Fatalf("%+v", st)
	}
	out()
	if code := run([]string{"start"}, a); code != 0 || !strings.Contains(out(), "already connected") {
		t.Error("second start must be a no-op")
	}
	first := st.Relay
	if code := run([]string{"rotate"}, a); code != 0 {
		t.Fatalf("rotate: %s", out())
	}
	if st2, _ := LoadState(a.dir); st2.Relay == first || st2.Center != st.Center || st2.ExitIP == st.ExitIP {
		t.Errorf("rotate must change relay and exit IP and keep center: %s -> %s", first, st2.Relay)
	}
	if code := run([]string{"stop"}, a); code != 0 {
		t.Fatal("stop")
	}
	out()
	if code := run([]string{"stop"}, a); code != 0 || !strings.Contains(out(), "not connected") {
		t.Error("second stop must be a no-op")
	}
	if code := run([]string{"rotate"}, a); code != 1 {
		t.Error("rotate without session must exit 1")
	}
	if !slices.Contains(fp.calls, "Up") || !slices.Contains(fp.calls, "Down") {
		t.Errorf("calls %v", fp.calls)
	}
}

func TestCenterAutoRefusedWhileConnected(t *testing.T) {
	a, fp, _ := newTestApp(t, true)
	fp.running = true
	_, err := a.resolveCenter("auto", State{Active: true}, &Config{})
	if err == nil || !strings.Contains(err.Error(), "while connected") {
		t.Errorf("got %v", err)
	}
}

func TestRestoreWithCorruptState(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	os.WriteFile(filepath.Join(a.dir, "state.json"), []byte("{bad"), 0o644)
	if code := run([]string{"restore"}, a); code != 0 {
		t.Fatalf("restore: %s", out())
	}
	if !slices.Contains(fp.calls, "Down") || !slices.Contains(fp.calls, "Sweep") {
		t.Errorf("calls %v", fp.calls)
	}
	if _, err := LoadState(a.dir); err != nil {
		t.Errorf("restore must leave a readable state: %v", err)
	}
}

func TestDryRunChangesNothing(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	if code := run([]string{"start", "--dry-run", "--center", "-1.61,103.61"}, a); code != 0 {
		t.Fatal(out())
	}
	if o := out(); len(fp.calls) != 0 || strings.Contains(o, privKey) || !strings.Contains(o, "(redacted)") {
		t.Errorf("dry-run leaked or acted: %v\n%s", fp.calls, o)
	}
	if st, _ := LoadState(a.dir); st.Active {
		t.Error("dry-run saved state")
	}
}

func TestStatusShowsSession(t *testing.T) {
	a, _, out := newTestApp(t, true)
	run([]string{"start", "--center", "-1.61,103.61"}, a)
	out()
	if code := run([]string{"status"}, a); code != 0 {
		t.Fatal(out())
	}
	o := out()
	for _, want := range []string{"Connected", "Session", "Ethernet", "185.65.134.", "Singapore", "500 km", "324 km", "Kill switch", "until"} {
		if !strings.Contains(o, want) {
			t.Errorf("status missing %q:\n%s", want, o)
		}
	}
}

func TestNetworkLabel(t *testing.T) {
	cases := map[[2]string]string{
		{"Ethernet", "Ethernet"}: "Ethernet",
		{"Wi-Fi 2", "Wi-Fi"}:     "Wi-Fi (Wi-Fi 2)",
		{"", "None"}:             "None",
	}
	for in, want := range cases {
		if got := networkLabel(in[0], in[1]); got != want {
			t.Errorf("networkLabel(%q, %q) = %q, want %q", in[0], in[1], got, want)
		}
	}
}

// Review I2: a non-Mullvad exit is never stored (it is likely the real IP)
// and never reported as an active, protected connection.
func TestStartNonMullvadExitIsNotStored(t *testing.T) {
	a, _, out := newTestApp(t, true)
	a.chk = checkerOn(checkServer(t, map[string]string{"/json": `{"ip":"203.0.113.77","city":"Jambi","country":"Indonesia","mullvad_exit_ip":false}`}))
	code := run([]string{"start", "--center", "-1.61,103.61"}, a)
	o := out()
	if code == 0 || strings.Contains(o, "Connection active") {
		t.Errorf("non-Mullvad exit reported as success (exit %d):\n%s", code, o)
	}
	st, _ := LoadState(a.dir)
	if st.ExitIP == "203.0.113.77" || slices.Contains(st.RecentIPs, "203.0.113.77") {
		t.Errorf("possible real IP stored: %+v", st)
	}
}

// Review I3: a DNS test that could not run is not "all checks passed", and a
// failed IPv4 check does not refresh the verified exit.
func TestVerifyFailuresAreNotPasses(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	fp.running = true
	t0 := time.Now().Add(-time.Hour).UTC().Truncate(time.Second)
	SaveState(a.dir, State{Active: true, Relay: "sg-sin-wg-001", ExitIP: "185.65.134.1", VerifiedAt: t0, Settings: DefaultSettings()})
	a.chk = checkerOn(checkServer(t, map[string]string{
		"/config":  `{"dns_leak_domain":"x","ipv4_url":"SRV/v4","ipv6_url":"SRV/v6"}`,
		"/v4/json": `{"ip":"185.65.134.9","mullvad_exit_ip":true}`,
	}))
	if code := run([]string{"verify"}, a); code != 1 || strings.Contains(out(), "All checks passed") {
		t.Errorf("DNS error treated as pass (exit %d)", code)
	}
	a.chk = checkerOn(checkServer(t, map[string]string{
		"/config":  `{"dns_leak_domain":"x","ipv4_url":"SRV/v4","ipv6_url":"SRV/v6"}`,
		"/v4/json": `{"ip":"203.0.113.77","mullvad_exit_ip":false}`,
		"/dns/":    `[{"ip":"10.64.0.1","mullvad_dns":true}]`,
	}))
	SaveState(a.dir, State{Active: true, Relay: "sg-sin-wg-001", ExitIP: "185.65.134.1", VerifiedAt: t0, Settings: DefaultSettings()})
	run([]string{"verify"}, a)
	if st, _ := LoadState(a.dir); !st.VerifiedAt.Equal(t0) || st.ExitIP != "185.65.134.1" {
		t.Errorf("failed check refreshed the verified exit: %v %s", st.VerifiedAt, st.ExitIP)
	}
}

// Review I4: restore must not claim success when the tunnel could not be removed.
func TestRestoreIncompleteOnFailure(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	fp.running, fp.downErr = true, errors.New("service stuck")
	code := run([]string{"restore"}, a)
	o := out()
	if code != 1 || !strings.Contains(o, "incomplete") || !strings.Contains(o, "wg-quick down") || strings.Contains(o, "Network restored") {
		t.Errorf("exit %d:\n%s", code, o)
	}
}

// Review I10: a failed tunnel start sweeps leftovers (a PostUp REJECT rule).
func TestFailedStartSweepsLeftovers(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	fp.upErr = errors.New("ip6tables: PostUp failed")
	code := run([]string{"start", "--center", "-1.61,103.61"}, a)
	if code != 1 || !slices.Contains(fp.calls, "Sweep") || !strings.Contains(out(), "georotate restore") {
		t.Errorf("exit %d, calls %v", code, fp.calls)
	}
}

// Review M1 (spec §5.4.6): warn when only one exit node is in the radius.
func TestStartWarnsSingleNode(t *testing.T) {
	a, _, out := newTestApp(t, true)
	if code := run([]string{"start", "--mode", "auto", "--interval", "5m", "--center", "-6.2,106.8", "--radius", "10"}, a); code != 0 {
		t.Fatal(out())
	}
	if o := out(); !strings.Contains(o, "only one exit node") || strings.Contains(o, "changes every") {
		t.Errorf("single node not explained:\n%s", o)
	}
}

// Review M3: after a reboot the session record is stale; commands say so.
func TestStaleSessionAfterReboot(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	fp.running = false
	SaveState(a.dir, State{Active: true, Relay: "sg-sin-wg-001", RelayKey: sgKey, Center: Center{Point: Point{-1.61, 103.61}},
		Settings: Settings{Mode: "auto", RadiusKM: 500, Interval: Duration{5 * time.Minute}, Prefer: "random", Port: 51820, KillSwitch: true, Persist: "session"}})
	if code := run([]string{"rotate"}, a); code != 1 || !strings.Contains(out(), "session ended") {
		t.Errorf("rotate on a stale session: exit %d", code)
	}
	SaveState(a.dir, State{Active: true, Settings: Settings{Mode: "auto", Interval: Duration{5 * time.Minute}}})
	run([]string{"resume"}, a)
	if o := out(); !strings.Contains(o, "session ended") || slices.Contains(fp.calls, "Spawn") {
		t.Errorf("resume on a stale session:\n%s %v", o, fp.calls)
	}
}
