package main

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseRelays(t *testing.T) {
	f, err := os.Open("testdata/relays_sample.json")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	l, err := ParseRelays(f)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Relays) != 4 {
		t.Fatalf("want 4 valid relays (2 invalid dropped), got %d", len(l.Relays))
	}
	sg, ok := l.ByHost("sg-sin-wg-001")
	if !ok || sg.City != "Singapore" || sg.Point.Lat != 1.293056 || !sg.Active {
		t.Errorf("%+v", sg)
	}
	if r, _ := l.ByHost("my-kul-wg-001"); r.Active {
		t.Error("inactive relay marked active")
	}
	if l.Gateway != "10.64.0.1" {
		t.Errorf("gateway %q", l.Gateway)
	}
	if !l.PortAllowed(53) || !l.PortAllowed(51820) || l.PortAllowed(51821) || l.PortAllowed(33500) {
		t.Error("port ranges")
	}
	if r, ok := l.ByKey("AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="); !ok || r.Hostname != "id-jpu-wg-001" {
		t.Errorf("ByKey: %+v %v", r, ok)
	}
}

func TestLoadRelaysCache(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.ServeFile(w, r, "testdata/relays_sample.json")
	}))
	defer srv.Close()
	dir := t.TempDir()
	if _, _, err := LoadRelays(context.Background(), dir, false, srv.Client(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadRelays(context.Background(), dir, false, srv.Client(), srv.URL); err != nil || hits != 1 {
		t.Fatalf("fresh cache refetched: hits=%d err=%v", hits, err)
	}
	srv.Close()
	l, notes, err := LoadRelays(context.Background(), dir, true, http.DefaultClient, srv.URL)
	if err != nil || len(l.Relays) != 4 || len(notes) == 0 {
		t.Fatalf("offline refresh must fall back to cache with a note: %v %v", notes, err)
	}
}

// TestLiveRelayAPI guards against API drift. Opt-in: GEOROTATE_LIVE=1.
func TestLiveRelayAPI(t *testing.T) {
	if os.Getenv("GEOROTATE_LIVE") == "" {
		t.Skip("set GEOROTATE_LIVE=1 to query api.mullvad.net")
	}
	l, err := fetchRelays(context.Background(), http.DefaultClient, RelaysURL)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Relays) < 100 || l.Gateway != "10.64.0.1" || !l.PortAllowed(51820) {
		t.Errorf("unexpected live list: %d relays, gateway %s", len(l.Relays), l.Gateway)
	}
	t.Logf("live: %d valid relays", len(l.Relays))
}

// Review I1: the cache file is re-validated; a tampered entry never reaches a config.
func TestRelayCacheIsRevalidated(t *testing.T) {
	dir := t.TempDir()
	bad := RelayList{Gateway: "10.64.0.1", Ports: [][2]int{{51820, 51820}}, Fetched: time.Now(), Relays: []Relay{
		{Hostname: "sg-sin-wg-001", City: "Singapore", Country: "Singapore", PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", IPv4: "138.199.60.2", Active: true, Point: Point{1.29, 103.85}},
		{Hostname: "evil-wg-001", City: "X", Country: "Y", PublicKey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=", IPv4: "1.2.3.4\nDNS = 6.6.6.6", Active: true},
	}}
	data, _ := json.Marshal(bad)
	os.WriteFile(filepath.Join(dir, "relays.json"), data, 0o644)
	l, _, err := LoadRelays(context.Background(), dir, false, http.DefaultClient, "http://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := l.ByHost("evil-wg-001"); ok || len(l.Relays) != 1 {
		t.Errorf("tampered cache entry accepted: %+v", l.Relays)
	}
}

// Review I8: relay text with control characters is dropped at the trust boundary.
func TestParseRelaysDropsControlCharsInText(t *testing.T) {
	js := `{"locations":{
	  "sg-sin":{"country":"Singapore","city":"Sin\u001b]8;;x\u0007gapore","latitude":1.29,"longitude":103.85},
	  "id-jpu":{"country":"Indonesia","city":"Jakarta","latitude":-6.2,"longitude":106.8}},
	 "wireguard":{"relays":[
	  {"hostname":"sg-sin-wg-001","location":"sg-sin","active":true,"ipv4_addr_in":"138.199.60.2","public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="},
	  {"hostname":"id-jpu-wg-001","location":"id-jpu","active":true,"ipv4_addr_in":"185.248.13.2","public_key":"AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="}],
	  "port_ranges":[[51820,51820]],"ipv4_gateway":"10.64.0.1"}}`
	l, err := ParseRelays(strings.NewReader(js))
	if err != nil || len(l.Relays) != 1 || l.Relays[0].City != "Jakarta" {
		t.Errorf("relay with control characters kept: %+v %v", l, err)
	}
}

// Review I1: unelevated commands must not create the data directory.
func TestLoadRelaysDoesNotCreateDataDir(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.ServeFile(w, r, "testdata/relays_sample.json") }))
	defer srv.Close()
	dir := filepath.Join(t.TempDir(), "missing")
	l, notes, err := LoadRelays(context.Background(), dir, false, srv.Client(), srv.URL)
	if err != nil || len(l.Relays) != 4 {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, fs.ErrNotExist) {
		t.Error("LoadRelays created the data directory")
	}
	if len(notes) != 0 {
		t.Errorf("skipping the cache must be silent: %v", notes)
	}
}
