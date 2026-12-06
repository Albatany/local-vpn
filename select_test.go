package main

import (
	"errors"
	"math"
	"math/rand/v2"
	"testing"
	"time"
)

func cand(host, ip string, km float64) Candidate {
	return Candidate{Relay: Relay{Hostname: host, IPv4: ip, Active: true}, DistanceKM: km, LatencyMS: -1}
}

func TestInRadius(t *testing.T) {
	rs := []Relay{
		{Hostname: "far", Active: true, Point: Point{51.5, 0}},
		{Hostname: "sg", Active: true, Point: Point{1.293056, 103.855833}},
		{Hostname: "down", Active: false, Point: Point{1.3, 103.8}},
	}
	c := InRadius(rs, Point{-1.6101, 103.6131}, 500)
	if len(c) != 1 || c[0].Relay.Hostname != "sg" || math.Abs(c[0].DistanceKM-324) > 1 {
		t.Fatalf("%+v", c)
	}
	if len(InRadius(rs, Point{-1.6101, 103.6131}, 50)) != 0 {
		t.Error("50 km must be empty")
	}
	if n, ok := Nearest(rs, Point{-1.6101, 103.6131}); !ok || n.Relay.Hostname != "sg" {
		t.Error("nearest")
	}
}

func TestChooseExclusionsAndRelaxation(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	o := SelectOpts{Prefer: "random", Rand: rand.New(rand.NewPCG(1, 2)), Now: now}
	cs := []Candidate{cand("a", "1.1.1.1", 10), cand("b", "2.2.2.2", 20), cand("c", "3.3.3.3", 30)}
	ex := Exclusions{Current: "a", Failed: map[string]time.Time{"b": now.Add(-time.Minute)}, RecentIPs: []string{"9.9.9.9"}}
	for i := 0; i < 20; i++ {
		if got, _, err := Choose(cs, ex, o); err != nil || got.Relay.Hostname != "c" {
			t.Fatalf("want c, got %v %v", got.Relay.Hostname, err)
		}
	}
	ex.Failed["b"] = now.Add(-11 * time.Minute) // cooldown expired
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		got, _, _ := Choose(cs, ex, o)
		seen[got.Relay.Hostname] = true
	}
	if !seen["b"] || !seen["c"] || seen["a"] {
		t.Errorf("seen %v", seen)
	}
	got, notes, err := Choose([]Candidate{cand("a", "1.1.1.1", 10)}, Exclusions{Current: "a"}, o)
	if err != nil || got.Relay.Hostname != "a" || len(notes) == 0 {
		t.Errorf("single node: %v %v %v", got.Relay.Hostname, notes, err)
	}
	got, _, _ = Choose([]Candidate{cand("x", "5.5.5.5", 1), cand("y", "6.6.6.6", 2)}, Exclusions{RecentIPs: []string{"5.5.5.5"}}, o)
	if got.Relay.Hostname != "y" {
		t.Errorf("recent IP not avoided: %s", got.Relay.Hostname)
	}
	if _, _, err := Choose(nil, Exclusions{}, o); !errors.Is(err, ErrNoCandidates) {
		t.Errorf("empty: %v", err)
	}
}

func TestChooseLatency(t *testing.T) {
	lat := map[string]int{"1.1.1.1": 80, "2.2.2.2": 15, "3.3.3.3": 40, "4.4.4.4": 200}
	o := SelectOpts{Prefer: "latency", Rand: rand.New(rand.NewPCG(3, 4)), Ping: func(ip string) (int, error) { return lat[ip], nil }}
	cs := []Candidate{cand("a", "1.1.1.1", 1), cand("b", "2.2.2.2", 2), cand("c", "3.3.3.3", 3), cand("d", "4.4.4.4", 4)}
	for i := 0; i < 30; i++ {
		got, _, _ := Choose(cs, Exclusions{}, o)
		if got.Relay.Hostname == "d" || got.LatencyMS < 0 {
			t.Fatalf("latency pref picked %s (%d ms)", got.Relay.Hostname, got.LatencyMS)
		}
	}
	o.Prefer, o.MaxLatencyMS = "random", 10
	if _, _, err := Choose(cs, Exclusions{}, o); !errors.Is(err, ErrLatency) {
		t.Errorf("want ErrLatency, got %v", err)
	}
	o.MaxLatencyMS = 20
	if got, _, err := Choose(cs, Exclusions{}, o); err != nil || got.Relay.Hostname != "b" {
		t.Errorf("max latency: %v %v", got.Relay.Hostname, err)
	}
}

// Review I9: when no candidate can be measured (pings travel through a dead
// relay during failover), selection falls back to random with a note.
func TestChooseFallsBackWhenLatencyUnmeasurable(t *testing.T) {
	cs := []Candidate{cand("a", "1.1.1.1", 1), cand("b", "2.2.2.2", 2)}
	dead := func(string) (int, error) { return 0, errors.New("timeout") }
	for _, o := range []SelectOpts{
		{Prefer: "random", MaxLatencyMS: 50, Ping: dead, Rand: rand.New(rand.NewPCG(5, 6))},
		{Prefer: "latency", Ping: dead, Rand: rand.New(rand.NewPCG(7, 8))},
	} {
		got, notes, err := Choose(cs, Exclusions{}, o)
		if err != nil || got.Relay.Hostname == "" || len(notes) == 0 {
			t.Errorf("prefer=%s max=%d: %v %v %v", o.Prefer, o.MaxLatencyMS, got.Relay.Hostname, notes, err)
		}
	}
}
