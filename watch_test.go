package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestDecide(t *testing.T) {
	now := time.Unix(10_000, 0)
	auto := State{Active: true, Settings: Settings{Mode: "auto", Interval: Duration{5 * time.Minute}}, NextRotation: now.Add(-time.Second)}
	if decide(State{}, now, 0, false) != ActExit {
		t.Error("inactive must exit")
	}
	if decide(State{Active: true, Settings: Settings{Mode: "session"}}, now, 0, false) != ActExit {
		t.Error("session+same needs no watcher")
	}
	if decide(auto, now, time.Minute, false) != ActRotate {
		t.Error("due rotation")
	}
	p := auto
	p.Paused = true
	if decide(p, now, time.Minute, false) != ActNone {
		t.Error("paused must not rotate")
	}
	stale := auto
	stale.NextRotation = now.Add(time.Hour)
	if decide(stale, now, 4*time.Minute, true) != ActFailover {
		t.Error("stale handshake -> failover")
	}
	stale.NextRetry = now.Add(time.Minute)
	if decide(stale, now, 4*time.Minute, true) != ActNone {
		t.Error("backoff not respected")
	}
	stale.NextRetry, stale.FailStreak = time.Time{}, MaxFailStreak
	if decide(stale, now, 4*time.Minute, true) != ActNone {
		t.Error("degraded must stop switching")
	}
}

func TestBackoff(t *testing.T) {
	want := []time.Duration{time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		if got := backoff(i); got != w {
			t.Errorf("backoff(%d)=%v want %v", i, got, w)
		}
	}
}

func TestPauseResumeEditState(t *testing.T) {
	a, fp, out := newTestApp(t, true)
	fp.running = true // an active session has a running tunnel
	if code := run([]string{"pause"}, a); code != 0 || !strings.Contains(out(), "not in auto mode") {
		t.Error("pause outside auto")
	}
	SaveState(a.dir, State{Active: true, Settings: Settings{Mode: "auto", Interval: Duration{5 * time.Minute}}})
	run([]string{"pause"}, a)
	if st, _ := LoadState(a.dir); !st.Paused {
		t.Error("pause")
	}
	run([]string{"resume", "--interval", "10m"}, a)
	if st, _ := LoadState(a.dir); st.Paused || st.Settings.Interval.Duration != 10*time.Minute || st.NextRotation.IsZero() {
		t.Errorf("resume: %+v", st)
	}
	if !slices.Contains(fp.calls, "Spawn") {
		t.Error("resume must make sure the watcher runs")
	}
	if code := run([]string{"resume", "--interval", "5s"}, a); code != 2 {
		t.Error("resume with too-short interval must be a usage error")
	}
}

func TestAutoRotateSingleNodeAdvancesSchedule(t *testing.T) {
	a, fp, _ := newTestApp(t, true)
	fp.running = true // an active session has a running tunnel
	now := time.Now()
	SaveState(a.dir, State{Active: true, Relay: "id-jpu-wg-001", RelayKey: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
		Center: Center{Point: Point{-6.2, 106.8}}, NextRotation: now.Add(-time.Second),
		Settings: Settings{Mode: "auto", RadiusKM: 10, Interval: Duration{5 * time.Minute}, Prefer: "random", Port: 51820, KillSwitch: true}})
	if err := a.rotate("auto rotation"); err != nil {
		t.Fatal(err)
	}
	if st, _ := LoadState(a.dir); !st.NextRotation.After(now) {
		t.Errorf("single-node auto rotation must push the schedule forward, got %v", st.NextRotation)
	}
}

func TestLogCap(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 5000; i++ {
		logEvent(dir, strings.Repeat("x", 100))
	}
	fi, err := os.Stat(filepath.Join(dir, "watcher.log"))
	if err != nil || fi.Size() > maxLog {
		t.Errorf("log %v bytes, err %v", fi.Size(), err)
	}
}
