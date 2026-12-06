package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Fake keys in the layout of a real Proton VPN Free download (testdata).
// NL resolves to Rotterdam: it is the most populous NL city in the embedded
// GeoNames data (868k vs Amsterdam 742k).
const (
	protonPriv  = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="
	protonPeer  = "CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAg="
	protonPeer2 = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="
)

func protonConf(t *testing.T, edit func(string) string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/proton_sample.conf")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ReplaceAll(string(b), "\r\n", "\n")
	if edit != nil {
		s = edit(s)
	}
	return []byte(s)
}

func TestParsePoolConfProton(t *testing.T) {
	e, priv, dropped, err := ParsePoolConf(protonConf(t, nil), "albatany-NL-FREE-223.conf", "")
	if err != nil {
		t.Fatal(err)
	}
	if e.Name != "NL-FREE#223" || e.Country != "NL" || e.City != "Rotterdam" || !e.Approx {
		t.Errorf("name/location = %q %q %q approx=%v", e.Name, e.City, e.Country, e.Approx)
	}
	if e.Endpoint != "185.132.133.79" || e.Port != 51820 || e.DNS != "10.2.0.1" || e.Address != "10.2.0.2/32" || e.PeerKey != protonPeer {
		t.Errorf("entry = %+v", e)
	}
	if priv != protonPriv {
		t.Error("private key not returned")
	}
	if len(dropped) != 0 {
		t.Errorf("dropped %v; PersistentKeepalive is regenerated, not dropped", dropped)
	}
	r := e.Relay()
	if r.Hostname != e.Name || r.IPv4 != e.Endpoint || r.Port != 51820 || r.PublicKey != protonPeer || !r.Active || r.Point != e.Point {
		t.Errorf("Relay() = %+v", r)
	}
}

// Review focus 1: anything that could leak or bypass the kill switch is refused.
func TestParsePoolConfRejects(t *testing.T) {
	cases := map[string]func(string) string{
		"hostname endpoint": func(s string) string {
			return strings.Replace(s, "Endpoint = 185.132.133.79:51820", "Endpoint = node-nl-223.protonvpn.net:51820", 1)
		},
		"endpoint without port": func(s string) string { return strings.Replace(s, "185.132.133.79:51820", "185.132.133.79", 1) },
		"split tunnel": func(s string) string {
			return strings.Replace(s, "AllowedIPs = 0.0.0.0/0, ::/0", "AllowedIPs = 10.0.0.0/8", 1)
		},
		"no DNS":          func(s string) string { return strings.Replace(s, "DNS = 10.2.0.1\n", "", 1) },
		"IPv6 DNS only":   func(s string) string { return strings.Replace(s, "DNS = 10.2.0.1", "DNS = 2001:db8::1", 1) },
		"address not /32": func(s string) string { return strings.Replace(s, "10.2.0.2/32", "10.2.0.0/24", 1) },
		"bad private key": func(s string) string { return strings.Replace(s, "PrivateKey = "+protonPriv, "PrivateKey = nope", 1) },
		"two peers": func(s string) string {
			return s + "\n[Peer]\nPublicKey = " + protonPeer2 + "\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n"
		},
		"no location": func(s string) string { return strings.Replace(s, "# NL-FREE#223\n", "", 1) },
	}
	for name, edit := range cases {
		if _, _, _, err := ParsePoolConf(protonConf(t, edit), "server.conf", ""); err == nil {
			t.Errorf("%s: accepted", name)
		} else if name == "no location" && !strings.Contains(err.Error(), "--city") {
			t.Errorf("no location: error should point to --city: %v", err)
		}
	}
}

func TestParsePoolConfCityOverride(t *testing.T) {
	noComment := func(s string) string { return strings.Replace(s, "# NL-FREE#223\n", "", 1) }
	e, _, _, err := ParsePoolConf(protonConf(t, noComment), "my-server.conf", "Singapore")
	if err != nil {
		t.Fatal(err)
	}
	if e.City != "Singapore" || e.Country != "SG" || e.Approx || e.Name != "my-server" {
		t.Errorf("entry = %+v", e)
	}
	// --city wins over the country code in the name.
	if e, _, _, _ = ParsePoolConf(protonConf(t, nil), "x.conf", "Rotterdam, NL"); e.City != "Rotterdam" || e.Approx {
		t.Errorf("override ignored: %+v", e)
	}
}

// Global constraint: pool.json holds no secrets; keys live only in secret/.
func TestPoolStorageSplit(t *testing.T) {
	dir := t.TempDir()
	sec := filepath.Join(dir, "secret")
	os.MkdirAll(sec, 0o700)
	e, priv, _, err := ParsePoolConf(protonConf(t, nil), "nl.conf", "")
	if err != nil {
		t.Fatal(err)
	}
	merged, err := MergePool(nil, []PoolEntry{e})
	if err != nil {
		t.Fatal(err)
	}
	if err := SavePool(dir, merged); err != nil {
		t.Fatal(err)
	}
	if err := SavePoolKeys(sec, map[string]string{e.PeerKey: priv}); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(filepath.Join(dir, "pool.json")); strings.Contains(string(raw), priv) {
		t.Fatal("pool.json contains the private key")
	}
	if keys, err := LoadPoolKeys(sec); err != nil || keys[e.PeerKey] != priv {
		t.Fatalf("keys = %v, %v", keys, err)
	}
	if got, err := LoadPool(dir); err != nil || len(got) != 1 || got[0] != e {
		t.Fatalf("LoadPool = %+v, %v", got, err)
	}

	e2 := e
	e2.Name = "NL-FREE#999"
	if merged, _ = MergePool(merged, []PoolEntry{e2}); len(merged) != 1 || merged[0].Name != "NL-FREE#999" {
		t.Errorf("same peer key must replace: %+v", merged)
	}
	var many []PoolEntry
	for i := range 65 {
		x := e
		x.Name = fmt.Sprintf("NL-FREE#%d", i)
		x.PeerKey = fmt.Sprintf("%043d=", i)
		many = append(many, x)
	}
	if _, err := MergePool(nil, many); err == nil {
		t.Error("65 entries must be refused")
	}
	if es, err := LoadPool(t.TempDir()); err != nil || len(es) != 0 {
		t.Errorf("missing pool.json = %v, %v; want empty, nil", es, err)
	}
	// Final review #6: every field written into a tunnel config is re-checked.
	bad := e
	bad.Address = "10.2.0.2/32\nPostUp = calc.exe"
	SavePool(dir, []PoolEntry{bad})
	if _, err := LoadPool(dir); err == nil {
		t.Error("an Address carrying a PostUp line must be refused")
	}
	os.WriteFile(filepath.Join(dir, "pool.json"), []byte(`[{"name":"x","endpoint":"evil.example","port":1}]`), 0o644)
	if _, err := LoadPool(dir); err == nil {
		t.Error("an invalid entry in pool.json must be refused")
	}
}

// Design §5.6: pass needs a positive match with the session exit; leak only on
// a baseline match; anything else is unverified, never pass by elimination.
func TestPoolStatuses(t *testing.T) {
	const realIP, realOrg = "203.0.113.7", "Home ISP"
	isReal := func(v string) bool { return v == realIP || v == realOrg }
	ip := func(v, org string) *IPInfo { return &IPInfo{IP: v, Organization: org} }
	res := func(orgs ...string) []Resolver {
		var rs []Resolver
		for _, o := range orgs {
			rs = append(rs, Resolver{IP: "198.51.100.9", Organization: o})
		}
		return rs
	}
	cases := []struct {
		name         string
		r            Report
		real         func(string) bool
		v4, v6, dnsS string
	}{
		{"through the tunnel", Report{IPv4: ip("185.1.1.1", "Datacamp"), Resolvers: res("Datacamp")}, isReal, "pass", "blocked", "pass"},
		{"real connection", Report{IPv4: ip(realIP, realOrg), Resolvers: res(realOrg)}, isReal, "leak", "blocked", "leak"},
		{"other exit, unelevated", Report{IPv4: ip("185.9.9.9", "Other"), Resolvers: res("Google")}, nil, "unverified", "blocked", "unverified"},
		{"third-party DNS", Report{IPv4: ip("185.1.1.1", "Datacamp"), Resolvers: res("Datacamp", "Google")}, isReal, "pass", "blocked", "unverified"},
		{"IPv6 leak", Report{IPv4: ip("185.1.1.1", "Datacamp"), IPv6: ip("2001:db8::1", realOrg), Resolvers: res("Datacamp")}, isReal, "pass", "leak", "pass"},
		{"IPv6 through the tunnel", Report{IPv4: ip("185.1.1.1", "Datacamp"), IPv6: ip("2a01:db8::1", "Datacamp"), Resolvers: res("Datacamp")}, isReal, "pass", "pass", "pass"},
		{"checks failed", Report{CfgErr: errors.New("down")}, isReal, "error", "error", "error"},
	}
	for _, c := range cases {
		v4, v6, dnsS := PoolStatuses(c.r, "185.1.1.1", "Datacamp", c.real)
		if v4 != c.v4 || v6 != c.v6 || dnsS != c.dnsS {
			t.Errorf("%s: got %s/%s/%s, want %s/%s/%s", c.name, v4, v6, dnsS, c.v4, c.v6, c.dnsS)
		}
	}
}
