package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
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
