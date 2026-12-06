package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSettingsValidate(t *testing.T) {
	s := DefaultSettings()
	if err := s.Validate("windows"); err != nil {
		t.Fatal(err)
	}
	if s.EffectiveFailover() != "same" {
		t.Error("session failover")
	}
	s.Mode = "auto"
	s.Interval = Duration{10 * time.Second}
	if err := s.Validate("linux"); err == nil {
		t.Error("10s interval accepted")
	}
	s.Interval = Duration{30 * time.Second}
	if err := s.Validate("linux"); err != nil || s.EffectiveFailover() != "next" {
		t.Errorf("auto 30s: %v", err)
	}
	s = DefaultSettings()
	s.AllowLAN = true
	if err := s.Validate("windows"); err == nil || !strings.Contains(err.Error(), "--kill-switch off") {
		t.Errorf("windows allow-lan+ks: %v", err)
	}
	if err := s.Validate("linux"); err != nil {
		t.Errorf("linux allow-lan: %v", err)
	}
	for _, mut := range []func(*Settings){
		func(s *Settings) { s.Mode = "turbo" }, func(s *Settings) { s.RadiusKM = 0 }, func(s *Settings) { s.Prefer = "x" },
		func(s *Settings) { s.Failover = "x" }, func(s *Settings) { s.Persist = "x" }, func(s *Settings) { s.Port = 70000 },
		func(s *Settings) { s.MaxLatencyMS = -1 },
	} {
		s := DefaultSettings()
		mut(&s)
		if s.Validate("linux") == nil {
			t.Errorf("invalid settings accepted: %+v", s)
		}
	}
	if d, err := ParseInterval("5m"); err != nil || d != 5*time.Minute {
		t.Error("5m")
	}
	if _, err := ParseInterval("29s"); err == nil {
		t.Error("29s accepted")
	}
}

func TestStateRoundTripAndCorruption(t *testing.T) {
	dir := t.TempDir()
	if st, err := LoadState(dir); err != nil || st.Active {
		t.Fatal("missing state must be zero, nil")
	}
	st := State{Active: true, Relay: "sg-sin-wg-001", Settings: DefaultSettings()}
	st.Settings.Interval = Duration{5 * time.Minute}
	for _, ip := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"} {
		st.PushExitIP(ip)
	}
	if len(st.RecentIPs) != 3 || st.RecentIPs[0] != "2.2.2.2" {
		t.Errorf("recent %v", st.RecentIPs)
	}
	if err := SaveState(dir, st); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(dir)
	if err != nil || got.Relay != st.Relay || got.Settings.Interval != st.Settings.Interval {
		t.Fatalf("%+v %v", got, err)
	}
	os.WriteFile(filepath.Join(dir, "state.json"), []byte("{trunc"), 0o644)
	if _, err := LoadState(dir); err == nil {
		t.Error("corrupt state must return an error")
	}
}

func TestLock(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.lock")
	rel, err := acquireLock(p, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLock(p, 200*time.Millisecond); err == nil {
		t.Error("second lock acquired")
	}
	rel()
	if r2, err := acquireLock(p, 0); err != nil {
		t.Error("lock not released")
	} else {
		r2()
	}
}

func TestExampleConfigValid(t *testing.T) {
	data, err := os.ReadFile("config.example.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "config.json"), data, 0o644)
	c, err := LoadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"windows", "linux"} {
		if err := c.Defaults.Validate(goos); err != nil {
			t.Errorf("%s: %v", goos, err)
		}
	}
	if c.Defaults != DefaultSettings() {
		t.Errorf("example differs from DefaultSettings():\n%+v\n%+v", c.Defaults, DefaultSettings())
	}
}
