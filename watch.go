package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

// Action is what the watcher does on one tick.
type Action int

const (
	ActNone Action = iota
	ActRotate
	ActFailover
	ActExit
)

const (
	HealthEvery   = 30 * time.Second  // local `wg show` read, no network traffic
	StaleAfter    = 180 * time.Second // with a 25 s keepalive WireGuard rehandshakes every ~2 min
	MaxFailStreak = 3
	PollEvery     = 5 * time.Second
	maxLog        = 256 << 10
)

// decide is the watcher's pure policy: what to do given the session state.
func decide(st State, now time.Time, hsAge time.Duration, healthDue bool) Action {
	if !st.Active {
		return ActExit
	}
	auto := st.Settings.Mode == "auto"
	next := st.Settings.EffectiveFailover() == "next"
	if !auto && !next {
		return ActExit // session/manual with failover=same: WireGuard itself keeps retrying
	}
	if healthDue && next && hsAge > StaleAfter {
		if st.FailStreak >= MaxFailStreak || now.Before(st.NextRetry) {
			return ActNone // never switch aggressively while everything is failing
		}
		return ActFailover
	}
	if auto && !st.Paused && !st.NextRotation.IsZero() && !now.Before(st.NextRotation) {
		return ActRotate
	}
	return ActNone
}

// backoff is 1, 2, 4, 8, then 15 minutes.
func backoff(streak int) time.Duration {
	d := time.Minute << min(streak, 4)
	return min(d, 15*time.Minute)
}

func watcherAlive(dir string) bool { return lockHeld(filepath.Join(dir, "watcher.lock")) }

// ensureWatcher starts the detached watcher when the session needs one.
func ensureWatcher(a *app) error {
	st, err := LoadState(a.dir)
	if err != nil || decide(st, a.now(), 0, false) == ActExit || watcherAlive(a.dir) {
		return nil
	}
	return a.plat.Spawn("__watch")
}

// runWatcher is the hidden `georotate __watch` process. It holds watcher.lock
// for its lifetime (so status can check liveness) and exits by itself when
// the session ends or no longer needs it.
func runWatcher(a *app) int {
	release, err := acquireLock(filepath.Join(a.dir, "watcher.lock"), 0)
	if err != nil {
		return 0 // another watcher is already running
	}
	defer release()
	a.ui = &UI{out: io.Discard}
	logEvent(a.dir, "watcher started")
	var lastHealth time.Time
	for {
		st, err := LoadState(a.dir)
		if err != nil {
			logEvent(a.dir, "state unreadable, watcher exiting: "+err.Error())
			return 1
		}
		now := a.now()
		healthDue := now.Sub(lastHealth) >= HealthEvery
		var hsAge time.Duration
		if healthDue {
			lastHealth = now
			if hs, err := a.tun.Handshake(st.RelayKey); err == nil {
				if hs.IsZero() {
					hs = st.RotatedAt
				}
				hsAge = now.Sub(hs)
			}
		}
		switch decide(st, now, hsAge, healthDue) {
		case ActExit:
			logEvent(a.dir, "watcher stopped: session ended or no longer needs it")
			return 0
		case ActRotate:
			a.watchRotate("auto rotation")
		case ActFailover:
			a.watchRotate(fmt.Sprintf("failover: no handshake for %s", hsAge.Round(time.Second)))
		}
		time.Sleep(PollEvery)
	}
}

// watchRotate rotates under the global lock and applies backoff on failure.
func (a *app) watchRotate(reason string) {
	release, err := acquireLock(filepath.Join(a.dir, "georotate.lock"), 30*time.Second)
	if err != nil {
		logEvent(a.dir, reason+": skipped, "+err.Error())
		return
	}
	defer release()
	err = a.rotate(reason)
	if errors.Is(err, errSessionEnded) {
		logEvent(a.dir, reason+": tunnel is not running; session ended")
		return // state was cleared, so the watcher exits on its next tick
	}
	st, lerr := LoadState(a.dir)
	if lerr != nil {
		return
	}
	if err == nil {
		logEvent(a.dir, reason+": now on "+st.Relay)
		return
	}
	now := a.now()
	st.FailStreak++
	st.NextRetry = now.Add(backoff(st.FailStreak - 1))
	if st.Settings.Mode == "auto" && st.NextRotation.Before(st.NextRetry) {
		st.NextRotation = st.NextRetry
	}
	if st.FailStreak >= MaxFailStreak {
		st.Degraded = "exit nodes keep failing; check your network (kill switch still on)"
	}
	SaveState(a.dir, st)
	logEvent(a.dir, fmt.Sprintf("%s: failed (%v); retry in %s", reason, err, backoff(st.FailStreak-1)))
}

// logEvent appends one line to watcher.log, keeping the file under maxLog.
// Only rotation events are logged: never traffic, sites or the real IP.
func logEvent(dir, msg string) {
	path := filepath.Join(dir, "watcher.log")
	line := []byte(time.Now().UTC().Format(time.RFC3339) + " " + msg + "\n")
	if fi, err := os.Stat(path); err == nil && fi.Size()+int64(len(line)) > maxLog {
		if data, err := os.ReadFile(path); err == nil {
			data = data[len(data)/2:]
			if i := bytes.IndexByte(data, '\n'); i >= 0 {
				data = data[i+1:]
			}
			writeAtomic(path, append(data, line...), 0o644)
			return
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	f.Write(line)
	f.Close()
}

// ---- pause / resume --------------------------------------------------------

func cmdPause(a *app, args []string) error {
	if err := parseFlags(newFlags("pause"), args); err != nil {
		return err
	}
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	if !st.Active || st.Settings.Mode != "auto" {
		a.ui.Text("You are not in auto mode: nothing to pause.")
		return nil
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	if _, running, _ := a.plat.State(); !running {
		return a.endStaleSession()
	}
	st.Paused = true
	if err := SaveState(a.dir, st); err != nil {
		return err
	}
	a.ui.Text("Auto rotation paused. Your current IP is kept until you resume.")
	return nil
}

func cmdResume(a *app, args []string) error {
	fs := newFlags("resume")
	interval := fs.String("interval", "", "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	if !st.Active || st.Settings.Mode != "auto" {
		a.ui.Text("You are not in auto mode: nothing to resume.", "Start it with: georotate start --mode auto --interval 5m")
		return nil
	}
	if *interval != "" {
		d, err := ParseInterval(*interval)
		if err != nil {
			return usageError{err.Error()}
		}
		st.Settings.Interval = Duration{d}
		if st.Provider == "pool" {
			if err := poolIntervalErr(st.Settings); err != nil {
				return usageError{err.Error()}
			}
		}
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	if _, running, _ := a.plat.State(); !running {
		return a.endStaleSession()
	}
	st.Paused = false
	st.NextRotation = a.now().Add(st.Settings.Interval.Duration)
	if err := SaveState(a.dir, st); err != nil {
		return err
	}
	if err := ensureWatcher(a); err != nil {
		return fmt.Errorf("could not start the background watcher: %w", err)
	}
	a.ui.Text(fmt.Sprintf("Auto rotation resumed: every %s, next in %s.", shortDur(st.Settings.Interval.Duration), shortDur(st.Settings.Interval.Duration)))
	return nil
}
