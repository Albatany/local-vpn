package main

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

var (
	errNotConnected = errors.New("not connected; run: georotate start")
	errSessionEnded = errors.New("the session ended (the tunnel is not running, e.g. after a reboot); run: georotate start")
)

// endStaleSession clears a session record whose tunnel is gone. The caller
// holds the global lock (or is a dry run, which changes nothing).
func (a *app) endStaleSession() error {
	if !a.dry {
		SaveState(a.dir, State{})
	}
	return errSessionEnded
}

// newFlags returns a FlagSet whose errors become usage errors (exit 2).
func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	return nil
}

// begin runs after input validation: it requires elevation and takes the
// global lock, so no command changes anything before both checks pass.
func (a *app) begin() (func(), error) {
	if a.dry {
		return func() {}, nil
	}
	if !a.plat.Elevated() {
		if a.goos == "windows" {
			return nil, errors.New("this command changes network settings: run it in an elevated terminal (Run as administrator)")
		}
		return nil, errors.New("this command changes network settings: run it with elevated rights (sudo)")
	}
	if err := a.plat.EnsureDataDir(); err != nil {
		return nil, fmt.Errorf("data directory %s: %w", a.dir, err)
	}
	return acquireLock(filepath.Join(a.dir, "georotate.lock"), 30*time.Second)
}

func (a *app) runner() Runner {
	if a.dry {
		return dryRunner(a.ui.out)
	}
	return a.tun.Run
}

func (a *app) identity() (Identity, error) {
	data, err := os.ReadFile(filepath.Join(a.plat.SecretDir(), "identity.conf"))
	if err != nil {
		if a.dry {
			return Identity{PrivateKey: "(unreadable without elevation)", Address: "(your Mullvad tunnel address)"}, nil
		}
		return Identity{}, errors.New("no Mullvad config imported; run: georotate config import <file.conf>")
	}
	return ReadIdentity(data)
}

// providerFor resolves the provider setting: auto uses the pool when it has
// entries (the free path), otherwise Mullvad.
func (a *app) providerFor(s Settings) string {
	if s.Provider == "mullvad" || s.Provider == "pool" {
		return s.Provider
	}
	if es, err := LoadPool(a.dir); err == nil && len(es) > 0 {
		return "pool"
	}
	return "mullvad"
}

// poolIntervalErr enforces the pool's slower auto-rotation floor.
func poolIntervalErr(s Settings) error {
	if s.Mode == "auto" && s.Interval.Duration < PoolMinInterval {
		return fmt.Errorf("the pool (Proton VPN Free) needs an auto interval of at least %s: its limits for free accounts are unknown", shortDur(PoolMinInterval))
	}
	return nil
}

func (a *app) relays(refresh bool) (*RelayList, error) {
	l, notes, err := LoadRelays(context.Background(), a.dir, refresh, a.http, RelaysURL)
	for _, n := range notes {
		a.ui.Warn(n)
	}
	return l, err
}

func (a *app) selectOpts(s Settings) SelectOpts {
	o := SelectOpts{Prefer: s.Prefer, MaxLatencyMS: s.MaxLatencyMS, Now: a.now()}
	if a.plat.Elevated() {
		o.Ping = a.ping
	}
	return o
}

func fmtKM(km float64) string {
	if km < 10 {
		return fmt.Sprintf("%.1f km", km)
	}
	return fmt.Sprintf("%.0f km", km)
}

func shortDur(d time.Duration) string {
	switch {
	case d >= time.Hour && d%time.Hour == 0:
		return fmt.Sprintf("%dh", d/time.Hour)
	case d >= time.Minute && d%time.Minute == 0:
		return fmt.Sprintf("%dm", d/time.Minute)
	default:
		return d.Round(time.Second).String()
	}
}

func fmtAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s ago", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm ago", int(d.Minutes()))
	default:
		return fmt.Sprintf("%dh ago", int(d.Hours()))
	}
}

func title(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func onOff(b bool) string {
	if b {
		return "On"
	}
	return "Off"
}

// resolveCenter turns a center spec into a fixed point for the session.
func (a *app) resolveCenter(spec string, st State, cfg *Config) (Center, error) {
	switch spec {
	case "", "auto":
		if _, running, _ := a.plat.State(); running || st.Active {
			return Center{}, errors.New("cannot detect your location while connected (it would detect the VPN exit); use --center initial, a city, or \"lat,lon\"")
		}
		info, err := a.chk.Detect(context.Background())
		if err != nil {
			return Center{}, fmt.Errorf("could not detect your approximate location: %w; use --center \"City\" or \"lat,lon\"", err)
		}
		c := Center{Point: Point{info.Lat, info.Lon}, Source: "auto",
			Label: fmt.Sprintf("%s, %s (approx.)", clean(info.City), clean(info.Country))}
		if cfg.InitialCenter == nil {
			ic := c
			ic.Source = "initial"
			cfg.InitialCenter = &ic
		}
		return c, nil
	case "initial":
		if cfg.InitialCenter == nil {
			return Center{}, errors.New("no initial location saved yet; start once with --center auto")
		}
		return *cfg.InitialCenter, nil
	}
	if p, ok, err := ParseCoords(spec); ok {
		if err != nil {
			return Center{}, usageError{err.Error()}
		}
		return Center{Point: p, Source: "coords", Label: fmt.Sprintf("%.4f, %.4f", p.Lat, p.Lon)}, nil
	}
	pl, err := LookupCity(spec)
	if err != nil {
		return Center{}, usageError{err.Error()}
	}
	return Center{Point: pl.Point, Source: "city", Label: fmt.Sprintf("%s, %s", pl.Name, pl.Country)}, nil
}

// ---- start -----------------------------------------------------------------

func cmdStart(a *app, args []string) error {
	cfg, err := LoadConfig(a.dir)
	if err != nil {
		a.ui.Warn(err.Error() + "; using defaults")
	}
	s := cfg.Defaults
	fs := newFlags("start")
	mode := fs.String("mode", s.Mode, "")
	center := fs.String("center", s.Center, "")
	radius := fs.String("radius", "", "")
	interval := fs.String("interval", "", "")
	prefer := fs.String("prefer", s.Prefer, "")
	maxLat := fs.Int("max-latency", s.MaxLatencyMS, "")
	failover := fs.String("failover", s.Failover, "")
	ks := fs.String("kill-switch", onOff(s.KillSwitch), "")
	allowLAN := fs.Bool("allow-lan", s.AllowLAN, "")
	persist := fs.String("persist", s.Persist, "")
	port := fs.Int("port", s.Port, "")
	provider := fs.String("provider", s.Provider, "")
	fs.BoolVar(&a.dry, "dry-run", false, "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	s.Mode, s.Center, s.Prefer, s.MaxLatencyMS, s.Failover = *mode, *center, *prefer, *maxLat, *failover
	s.AllowLAN, s.Persist, s.Port, s.Provider = *allowLAN, *persist, *port, *provider
	switch strings.ToLower(*ks) {
	case "on", "true":
		s.KillSwitch = true
	case "off", "false":
		s.KillSwitch = false
	default:
		return usageError{fmt.Sprintf("invalid --kill-switch %q: use on or off", *ks)}
	}
	if *radius != "" {
		if s.RadiusKM, err = ParseRadius(*radius); err != nil {
			return usageError{err.Error()}
		}
	}
	if *interval != "" {
		d, err := ParseInterval(*interval)
		if err != nil {
			return usageError{err.Error()}
		}
		s.Interval = Duration{d}
	} else if s.Mode == "auto" && s.Interval.Duration == 0 {
		s.Interval = Duration{5 * time.Minute}
	}
	if s.Mode == "custom" {
		if !a.tty {
			return usageError{"custom mode is interactive: run it in a terminal, or pass each option as a flag"}
		}
		base := s
		base.Mode = cfg.Defaults.Mode
		if s, err = wizard(a.ui, base, a.goos, true); err != nil {
			return err
		}
	}
	if err := s.Validate(a.goos); err != nil {
		return usageError{err.Error()}
	}
	return a.startWith(s, cfg)
}

// startWith connects with already-validated settings (CLI flags or the wizard).
func (a *app) startWith(s Settings, cfg Config) error {
	if a.providerFor(s) == "pool" {
		if err := poolIntervalErr(s); err != nil {
			return usageError{err.Error()}
		}
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	if st.Active {
		if _, running, _ := a.plat.State(); running {
			a.ui.Text(fmt.Sprintf("You are already connected to %s (%s). Use georotate rotate, or georotate stop first.", st.Relay, st.RelayCity))
			return nil
		}
		st = State{} // stale session (e.g. ended by a reboot)
	}
	c, err := a.resolveCenter(s.Center, st, &cfg)
	if err != nil {
		return err
	}
	if err := a.connect(s, c); err != nil {
		return err
	}
	if !a.dry && cfg.InitialCenter != nil {
		SaveConfig(a.dir, cfg)
	}
	return nil
}

func (a *app) connect(s Settings, c Center) error {
	provider := a.providerFor(s)
	src, err := a.loadSource(provider)
	if err != nil {
		return err
	}
	if !src.pool && !src.list.PortAllowed(s.Port) {
		return usageError{fmt.Sprintf("port %d is not accepted by Mullvad relays; allowed ranges: %v", s.Port, src.list.Ports)}
	}
	a.ui.Header("start")
	a.ui.Step(StepOK, "Center", fmt.Sprintf("%s  (%.2f, %.2f)", c.Label, c.Point.Lat, c.Point.Lon))
	label := map[bool]string{false: "Relays", true: "Pool"}[src.pool]
	cands := InRadius(src.relays, c.Point, s.RadiusKM)
	if len(cands) == 0 {
		a.ui.Step(StepFail, label, "none within "+fmtKM(s.RadiusKM))
		if n, ok := Nearest(src.relays, c.Point); ok {
			a.ui.Text(fmt.Sprintf("Nearest exit node: %s, %s at %s (%s).", n.Relay.City, n.Relay.Country, fmtKM(n.DistanceKM), n.Relay.Hostname),
				fmt.Sprintf("georotate never widens the radius by itself. To use it: --radius %.0f", n.DistanceKM+1))
		}
		return exitError{code: 3}
	}
	active := 0
	for _, r := range src.relays {
		if r.Active {
			active++
		}
	}
	a.ui.Step(StepOK, label, fmt.Sprintf("%d active · %d within %s", active, len(cands), fmtKM(s.RadiusKM)))
	pick, notes, err := Choose(cands, Exclusions{}, a.selectOpts(s))
	for _, n := range notes {
		a.ui.Warn(n)
	}
	if err != nil {
		return err
	}
	if pick.LatencyMS < 0 && a.plat.Elevated() && !a.dry {
		if ms, err := a.ping(pick.Relay.IPv4); err == nil {
			pick.LatencyMS = ms
		}
	}
	a.ui.Step(StepOK, "Selected", fmt.Sprintf("%s · %s · %s%s", pick.Relay.Hostname, pick.Relay.City, fmtKM(pick.DistanceKM), latencyNote(pick.LatencyMS)))
	sp, err := src.spec(pick.Relay, s, a.goos, a.dry)
	if err != nil {
		return err
	}
	conf := RenderConf(sp)
	if !s.KillSwitch {
		a.ui.Warn("kill switch is off: if the tunnel stops, traffic uses your real IP")
	}
	if a.dry {
		a.ui.Rule()
		a.ui.Text("Dry run: nothing was changed. Config that would be written to", a.plat.ConfPath()+":", "")
		for _, l := range strings.Split(strings.TrimSpace(Redact(conf)), "\n") {
			a.ui.Text("    " + l)
		}
		a.ui.Text("", "Then the tunnel service would start with persistence: "+s.Persist)
		return nil
	}
	// Pool: record the real connection before any change, as HMACs only, so a
	// later check can tell the tunnel's exit from the real IP (spec §5.4).
	var key []byte
	var realIP, realOrg string
	if src.pool {
		info, err := a.chk.Detect(context.Background())
		if err != nil {
			return fmt.Errorf("could not record your connection's baseline (needed to verify the exit); nothing was changed: %w", err)
		}
		if key, err = a.baselineKey(); err != nil {
			return err
		}
		realIP, realOrg = macOf(key, info.IP), macOf(key, clean(info.Organization))
	}
	if err := a.plat.EnsureSecretDir(); err != nil {
		return err
	}
	if err := writeAtomic(a.plat.ConfPath(), []byte(conf), 0o600); err != nil {
		return err
	}
	t0 := a.now()
	if err := a.plat.Up(a.tun.Run, a.plat.ConfPath(), s.Persist); err != nil {
		// A partly applied start can leave a kill-switch rule behind (wg-quick
		// does not run PreDown when a later PostUp fails), so sweep as well.
		a.plat.Down(a.tun.Run)
		a.plat.Sweep(a.tun.Run)
		a.ui.Step(StepFail, "Tunnel", "could not start")
		a.ui.Text("If you have no internet now, run: georotate restore")
		return fmt.Errorf("could not start the tunnel: %w", err)
	}
	a.ui.Step(StepOK, "Tunnel", "up · persistence "+s.Persist)
	if err := a.tun.WaitHandshake(pick.Relay.PublicKey, time.Time{}); err != nil {
		a.plat.Down(a.tun.Run)
		SaveState(a.dir, State{})
		a.ui.Step(StepFail, "Handshake", "no answer from "+pick.Relay.Hostname)
		a.ui.Text("The tunnel was removed and your normal connection is back.", "Likely causes:")
		if src.pool {
			a.ui.Text("  · the server is busy or down (free servers fill up): try again",
				"  · the network blocks UDP to this server's port",
				"  · the config was revoked in your account: download it again")
		} else {
			a.ui.Text("  · the network blocks the port: georotate start --port 53 (or --port 123)",
				"  · the Mullvad account has no time left or this key was removed:",
				"    check the account at mullvad.net, then import a new config")
		}
		return exitError{code: 1}
	}
	a.ui.Step(StepOK, "Handshake", fmt.Sprintf("%.1f s", a.now().Sub(t0).Seconds()))
	now := a.now()
	st := State{Active: true, Settings: s, Center: c, ConnectedAt: now, RotatedAt: now, Failed: map[string]time.Time{},
		Provider: provider, RealIPMAC: realIP, RealOrgMAC: realOrg}
	st.setRelay(pick)
	confirmed := a.verifyExit(&st, key)
	if s.Mode == "auto" {
		st.NextRotation = now.Add(s.Interval.Duration)
	}
	if err := SaveState(a.dir, st); err != nil {
		return err
	}
	if err := ensureWatcher(a); err != nil {
		a.ui.Warn("could not start the background watcher: " + err.Error())
	}
	a.ui.Rule()
	if !confirmed {
		return notConfirmed(provider)
	}
	if len(cands) == 1 {
		a.ui.Warn("only one exit node in this radius: rotation cannot change the IP")
		a.ui.Text("Connection active on the only exit node in this radius.", "Widen --radius to allow rotation.")
		return nil
	}
	a.ui.Text(closingText(st)...)
	return nil
}

// notConfirmed reports a tunnel whose traffic is not confirmed to leave
// through it; the session stays so stop/restore/verify keep working.
func notConfirmed(provider string) error {
	through := "Mullvad"
	if provider == "pool" {
		through = "the tunnel"
	}
	return exitError{1, "traffic is not confirmed to leave through " + through + ". Check with: georotate verify; undo with: georotate restore"}
}

func latencyNote(ms int) string {
	if ms < 0 {
		return ""
	}
	return fmt.Sprintf(" · %d ms", ms)
}

func (st *State) setRelay(c Candidate) {
	st.Relay, st.RelayKey, st.RelayIPv4 = c.Relay.Hostname, c.Relay.PublicKey, c.Relay.IPv4
	st.RelayCity, st.RelayCountry = c.Relay.City, c.Relay.Country
	st.DistanceKM, st.LatencyMS = c.DistanceKM, c.LatencyMS
}

// verifyExit asks am.i.mullvad.net, through the tunnel, which IP the world
// sees. Only a confirmed Mullvad exit is stored: anything else may be the
// user's real IP, which georotate never stores. It returns false only when the
// check answered and the exit is not Mullvad (an unreachable check is a warning).
func (a *app) verifyExit(st *State, key []byte) bool {
	info, err := a.chk.Detect(context.Background())
	for try := 1; err != nil && try < 5; try++ {
		a.tun.Sleep(time.Second) // new requests can fail for ~2-3 s after a switch (seen on Proton)
		info, err = a.chk.Detect(context.Background())
	}
	if err != nil {
		a.ui.Step(StepWarn, "Verified", "could not reach the check service; run georotate verify later")
		return true
	}
	if st.Provider == "pool" {
		switch {
		case key == nil:
			a.ui.Step(StepWarn, "Verified", "cannot compare with the baseline without elevation")
			return true
		case macOf(key, info.IP) == st.RealIPMAC:
			a.ui.Step(StepFail, "Verified", "the exit shows your real IP: traffic is NOT going through the tunnel")
			return false
		case st.RealOrgMAC != "" && macOf(key, clean(info.Organization)) == st.RealOrgMAC:
			a.ui.Step(StepFail, "Verified", "the exit belongs to your own ISP: traffic is NOT confirmed to go through the tunnel")
			return false
		}
		st.ExitIP, st.ExitOrg, st.ExitCity, st.ExitCountry, st.VerifiedAt = info.IP, clean(info.Organization), clean(info.City), clean(info.Country), a.now()
		st.PushExitIP(info.IP)
		a.ui.Step(StepOK, "Verified", fmt.Sprintf("exit %s · %s, %s · not your real IP", info.IP, st.ExitCity, st.ExitCountry))
		return true
	}
	if !info.MullvadExit {
		a.ui.Step(StepFail, "Verified", "the exit is NOT reported as Mullvad")
		return false
	}
	st.ExitIP, st.ExitCity, st.ExitCountry, st.VerifiedAt = info.IP, clean(info.City), clean(info.Country), a.now()
	st.PushExitIP(info.IP)
	a.ui.Step(StepOK, "Verified", fmt.Sprintf("exit %s · %s, %s · Mullvad", info.IP, st.ExitCity, st.ExitCountry))
	return true
}

func closingText(st State) []string {
	switch st.Settings.Mode {
	case "manual":
		return []string{"Connection active. Your IP changes only when", "you run: georotate rotate"}
	case "auto":
		return []string{fmt.Sprintf("Connection active. Your IP changes every %s.", shortDur(st.Settings.Interval.Duration)),
			"Pause with: georotate pause"}
	default:
		return []string{"Connection active. Your IP stays the same until", "you rotate or end the session."}
	}
}

// ---- rotate ----------------------------------------------------------------

func cmdRotate(a *app, args []string) error {
	fs := newFlags("rotate")
	fs.BoolVar(&a.dry, "dry-run", false, "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	if !st.Active {
		return errNotConnected
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	return a.rotate("manual")
}

// rotate moves the active session to another exit node in its radius. The
// caller holds the global lock. reason is logged by the watcher.
func (a *app) rotate(reason string) error {
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	if !st.Active {
		return errNotConnected
	}
	if _, running, _ := a.plat.State(); !running {
		return a.endStaleSession()
	}
	if st.Failed == nil {
		st.Failed = map[string]time.Time{}
	}
	provider := st.Provider
	if provider == "" {
		provider = "mullvad"
	}
	src, err := a.loadSource(provider)
	if err != nil {
		return err
	}
	a.ui.Header("rotate")
	cands := InRadius(src.relays, st.Center.Point, st.Settings.RadiusKM)
	if src.pool {
		cur, ok := src.entries[st.RelayKey]
		if !ok {
			return errors.New("the current server is no longer in the pool; run georotate stop, then georotate start")
		}
		// Only entries with the same tunnel address can be switched live.
		cands = slices.DeleteFunc(cands, func(c Candidate) bool {
			e := src.entries[c.Relay.PublicKey]
			return e.Address != cur.Address || e.DNS != cur.DNS
		})
	}
	allowed := strings.ReplaceAll(AllowedIPs(st.Settings.KillSwitch, a.goos), " ", "")
	attempts := 1
	if st.Settings.EffectiveFailover() == "next" {
		attempts = 2
	}
	for try := 1; ; try++ {
		pick, notes, err := Choose(cands, Exclusions{Current: st.Relay, Failed: st.Failed, RecentIPs: st.RecentIPs}, a.selectOpts(st.Settings))
		for _, n := range notes {
			a.ui.Warn(n)
		}
		if errors.Is(err, ErrNoCandidates) {
			return exitError{3, "no exit node left inside the radius"}
		}
		if err != nil {
			return err
		}
		if pick.Relay.Hostname == st.Relay {
			a.ui.Text("Kept " + st.Relay + ": there is no other exit node in this radius.")
			if st.Settings.Mode == "auto" && !a.dry {
				// Push the schedule so the watcher does not retry every poll.
				st.NextRotation = a.now().Add(st.Settings.Interval.Duration)
				return SaveState(a.dir, st)
			}
			return nil
		}
		a.ui.Step(StepOK, "Selected", fmt.Sprintf("%s · %s · %s", pick.Relay.Hostname, pick.Relay.City, fmtKM(pick.DistanceKM)))
		if a.dry {
			run := dryRunner(a.ui.out)
			if src.pool {
				run(a.tun.WG, "set", TunnelName, "private-key", "(temporary key file)", "peer", st.RelayKey, "remove", "peer", pick.Relay.PublicKey,
					"endpoint", fmt.Sprintf("%s:%d", pick.Relay.IPv4, pick.Relay.Port), "allowed-ips", allowed, "persistent-keepalive", "25")
				return nil
			}
			run(a.tun.WG, "set", TunnelName, "peer", pick.Relay.PublicKey, "endpoint", fmt.Sprintf("%s:%d", pick.Relay.IPv4, st.Settings.Port), "allowed-ips", src.list.Gateway+"/32", "persistent-keepalive", "25")
			a.ui.Text("  would send one DNS query to " + src.list.Gateway + " to trigger the handshake")
			run(a.tun.WG, "set", TunnelName, "peer", pick.Relay.PublicKey, "allowed-ips", allowed)
			run(a.tun.WG, "set", TunnelName, "peer", st.RelayKey, "remove")
			return nil
		}
		sp, err := src.spec(pick.Relay, st.Settings, a.goos, false)
		if err != nil {
			return err
		}
		conf := RenderConf(sp)
		old, _ := os.ReadFile(a.plat.ConfPath())
		if err := writeAtomic(a.plat.ConfPath(), []byte(conf), 0o600); err != nil {
			return err
		}
		t0 := a.now()
		if src.pool {
			err = a.switchPool(st, pick, src, allowed)
		} else {
			err = a.tun.SwapPeer(st.RelayKey, pick.Relay, st.Settings.Port, src.list.Gateway, allowed)
		}
		if err == nil {
			a.ui.Step(StepOK, "Switched", fmt.Sprintf("handshake in %.1f s · previous node removed", a.now().Sub(t0).Seconds()))
			now := a.now()
			st.setRelay(pick)
			st.RotatedAt, st.FailStreak, st.Degraded, st.NextRetry = now, 0, "", time.Time{}
			st.ExitIP, st.ExitOrg, st.VerifiedAt = "", "", time.Time{} // never show the previous exit as current
			var key []byte
			if src.pool {
				key = a.readBaselineKey()
			}
			confirmed := a.verifyExit(&st, key)
			if st.Settings.Mode == "auto" {
				st.NextRotation = now.Add(st.Settings.Interval.Duration)
			}
			if err := SaveState(a.dir, st); err != nil {
				return err
			}
			a.ui.Rule()
			if !confirmed {
				return notConfirmed(provider)
			}
			a.ui.Text("Existing connections (downloads, calls) may have dropped:", "your public IP just changed.")
			return nil
		}
		if len(old) > 0 {
			writeAtomic(a.plat.ConfPath(), old, 0o600) // a restart must land on the node still in use
		}
		if errors.Is(err, errRollbackFailed) {
			st.Degraded = "the last rotation could not restore the previous node; run georotate restore"
			SaveState(a.dir, st)
			return exitError{1, "rotation failed and " + err.Error() + "; your traffic is blocked by the kill switch. Run: georotate restore"}
		}
		if !errors.Is(err, ErrHandshakeTimeout) {
			if a.goos == "windows" && st.Settings.KillSwitch {
				return fmt.Errorf("live exit-node change failed (%v). With the kill switch on, georotate will not restart the tunnel because that would briefly expose your real IP; your current exit node is unchanged", err)
			}
			return fmt.Errorf("live exit-node change failed: %w", err)
		}
		st.Failed[pick.Relay.Hostname] = a.now()
		a.ui.Step(StepFail, "Handshake", "no answer from "+pick.Relay.Hostname+"; still on "+st.Relay)
		if try >= attempts {
			SaveState(a.dir, st)
			return exitError{1, "rotation failed; your current exit node is unchanged"}
		}
	}
}

// switchPool runs the pool switch with both private keys in temporary files
// inside the administrator-only folder, deleted on every path.
func (a *app) switchPool(st State, pick Candidate, src *exitSource, allowed string) error {
	a.sweepKeyFiles()
	old, ok := src.entries[st.RelayKey]
	if !ok {
		return errors.New("the current server is no longer in the pool")
	}
	oldFile, rmOld, err := a.keyFile(src.keys[old.PeerKey])
	if err != nil {
		return err
	}
	defer rmOld()
	newFile, rmNew, err := a.keyFile(src.keys[pick.Relay.PublicKey])
	if err != nil {
		return err
	}
	defer rmNew()
	return a.tun.SwitchPeer(old.Relay(), oldFile, pick.Relay, newFile, allowed)
}

// sweepKeyFiles removes temporary key files a killed process left behind.
func (a *app) sweepKeyFiles() {
	if m, err := filepath.Glob(filepath.Join(a.plat.SecretDir(), ".key-*")); err == nil {
		for _, f := range m {
			os.Remove(f)
		}
	}
}

func (a *app) keyFile(priv string) (string, func(), error) {
	if !validKey(priv) {
		return "", nil, errors.New("a pool private key is missing; import the configs again")
	}
	f, err := os.CreateTemp(a.plat.SecretDir(), ".key-*")
	if err != nil {
		return "", nil, err
	}
	name := f.Name()
	rm := func() { os.Remove(name) }
	if _, err := f.WriteString(priv + "\n"); err != nil {
		f.Close()
		rm()
		return "", nil, err
	}
	if err := f.Close(); err != nil {
		rm()
		return "", nil, err
	}
	return name, rm, nil
}

// ---- status ----------------------------------------------------------------

func cmdStatus(a *app, args []string) error {
	if err := parseFlags(newFlags("status"), args); err != nil {
		return err
	}
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	_, running, _ := a.plat.State()
	network := networkLabel(a.plat.Uplink())
	a.ui.Header("status")
	if !st.Active || !running {
		a.ui.Row("Status", a.ui.State("Disconnected"), "")
		a.ui.Row("Network", network, "")
		a.ui.Rule()
		switch {
		case st.Active:
			a.ui.Text("The session ended (tunnel not running, e.g. after a reboot).", "Run georotate start to connect again.")
		case running:
			a.ui.Text("A georotate tunnel is running without a session record.", "Run georotate restore to clean up.")
		default:
			a.ui.Text("Not connected. Run georotate start to connect.")
		}
		return nil
	}
	word := "Connected"
	if st.Degraded != "" {
		word = "Degraded"
	}
	now := a.now()
	a.ui.Row("Status", a.ui.State(word), st.Degraded)
	a.ui.Row("Mode", title(st.Settings.Mode), "")
	a.ui.Row("Network", network, "")
	if st.ExitIP != "" {
		a.ui.Row("Public IP", st.ExitIP, "verified "+fmtAgo(now.Sub(st.VerifiedAt)))
	} else {
		a.ui.Row("Public IP", "unknown", "run georotate verify")
	}
	loc := fmt.Sprintf("%s, %s", st.RelayCity, st.RelayCountry)
	if st.Provider == "pool" {
		a.ui.Row("Provider", "pool", "your own WireGuard configs")
		if es, err := LoadPool(a.dir); err == nil {
			for _, e := range es {
				if e.PeerKey == st.RelayKey && e.Approx {
					loc = "≈ " + loc
				}
			}
		}
	}
	a.ui.Row("Exit location", loc, st.Relay)
	a.ui.Row("Center", st.Center.Label, fmt.Sprintf("%.2f, %.2f", st.Center.Point.Lat, st.Center.Point.Lon))
	a.ui.Row("Radius", fmtKM(st.Settings.RadiusKM), "")
	a.ui.Row("Distance", fmtKM(st.DistanceKM), "")
	if st.LatencyMS >= 0 && st.LatencyMS != 0 {
		a.ui.Row("Latency", fmt.Sprintf("%d ms", st.LatencyMS), "at connect")
	} else {
		a.ui.Row("Latency", "not measured", "")
	}
	if hs, err := a.tun.Handshake(st.RelayKey); err != nil {
		a.ui.Row("Handshake", "n/a", "run elevated to read")
	} else if hs.IsZero() {
		a.ui.Row("Handshake", "none yet", "")
	} else {
		a.ui.Row("Handshake", fmtAgo(now.Sub(hs)), "")
	}
	a.ui.Row("Kill switch", a.ui.State(onOff(st.Settings.KillSwitch)), "")
	auto, next := "Off", "Manual · georotate rotate"
	if st.Settings.Mode == "auto" {
		auto = "On · every " + shortDur(st.Settings.Interval.Duration)
		next = "in " + shortDur(max(0, st.NextRotation.Sub(now)).Round(time.Second))
		switch {
		case st.Paused:
			auto, next = "Paused", "paused · georotate resume"
		case !watcherAlive(a.dir):
			auto, next = "Stopped", "watcher not running · georotate resume"
		}
	}
	a.ui.Row("Auto rotation", auto, "")
	a.ui.Row("Next rotation", next, "")
	if st.DNS != "" || st.IPv6 != "" {
		a.ui.Row("Leak check", fmt.Sprintf("DNS %s · IPv6 %s", st.DNS, st.IPv6), "last verify")
	}
	a.ui.Rule()
	a.ui.Text(closingText(st)...)
	return nil
}

// networkLabel shows the uplink kind, plus the adapter name when it adds information.
func networkLabel(name, kind string) string {
	if name == "" || name == kind {
		return kind
	}
	return fmt.Sprintf("%s (%s)", kind, name)
}

// ---- stop / restore --------------------------------------------------------

func cmdStop(a *app, args []string) error {
	fs := newFlags("stop")
	fs.BoolVar(&a.dry, "dry-run", false, "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	st, err := LoadState(a.dir)
	if err != nil {
		return err
	}
	installed, _, _ := a.plat.State()
	if !st.Active && !installed {
		a.ui.Text("You are not connected: nothing to stop.")
		return nil
	}
	if a.dry {
		a.ui.Text("Dry run: would end the session and remove the georotate tunnel service.")
		return nil
	}
	a.sweepKeyFiles()
	st.Active = false
	SaveState(a.dir, st) // lets a running watcher exit before the tunnel goes away
	if err := a.plat.Down(a.tun.Run); err != nil {
		return fmt.Errorf("could not stop the tunnel: %w; try: georotate restore", err)
	}
	if err := SaveState(a.dir, State{}); err != nil {
		return err
	}
	a.ui.Header("stop")
	a.ui.Step(StepOK, "Session", "ended")
	a.ui.Step(StepOK, "Tunnel", "removed · normal connection restored")
	return nil
}

func cmdRestore(a *app, args []string) error {
	fs := newFlags("restore")
	fs.BoolVar(&a.dry, "dry-run", false, "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	a.ui.Header("restore")
	if a.dry {
		a.ui.Text("Dry run: would remove the georotate tunnel service, sweep",
			"georotate-tagged firewall rules and a stale interface, and reset",
			"the session. Other network settings are never touched.")
		return nil
	}
	a.sweepKeyFiles()
	if st, err := LoadState(a.dir); err == nil && st.Active {
		st.Active = false
		SaveState(a.dir, st)
	}
	if err := a.plat.Down(a.tun.Run); err != nil {
		// The tunnel may still be up: leave its kill switch alone (sweeping it
		// while the tunnel stays would only weaken protection) and say so.
		a.ui.Step(StepFail, "Tunnel", "could not be removed: "+err.Error())
		return a.restoreIncomplete()
	}
	a.ui.Step(StepOK, "Tunnel", "not running")
	removed, err := a.plat.Sweep(a.tun.Run)
	for _, r := range removed {
		a.ui.Step(StepOK, "Removed", r)
	}
	if err != nil {
		a.ui.Step(StepFail, "Leftovers", err.Error())
		return a.restoreIncomplete()
	}
	if len(removed) == 0 {
		a.ui.Step(StepOK, "Leftovers", "none found")
	}
	if err := SaveState(a.dir, State{}); err != nil {
		return err
	}
	a.ui.Step(StepOK, "Session", "reset")
	a.ui.Rule()
	a.ui.Text("Network restored. Confirm with: georotate verify")
	return nil
}

// restoreIncomplete prints the manual fallback; restore never claims success it did not achieve.
func (a *app) restoreIncomplete() error {
	a.ui.Rule()
	a.ui.Text("Restore incomplete. Remove the tunnel manually:")
	if a.goos == "windows" {
		a.ui.Text(`    "%ProgramFiles%\WireGuard\wireguard.exe" /uninstalltunnelservice georotate`)
	} else {
		a.ui.Text("    sudo wg-quick down georotate && sudo systemctl disable wg-quick@georotate")
	}
	a.ui.Text("Then run georotate restore again.")
	return exitError{code: 1}
}

// ---- nodes -----------------------------------------------------------------

func cmdNodes(a *app, args []string) error {
	cfg, _ := LoadConfig(a.dir)
	st, _ := LoadState(a.dir)
	fs := newFlags("nodes")
	center := fs.String("center", "", "")
	radius := fs.String("radius", "", "")
	refresh := fs.Bool("refresh", false, "")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	r := cfg.Defaults.RadiusKM
	if st.Active {
		r = st.Settings.RadiusKM
	}
	if *radius != "" {
		var err error
		if r, err = ParseRadius(*radius); err != nil {
			return usageError{err.Error()}
		}
	}
	var c Center
	var err error
	if *center == "" && st.Active {
		c = st.Center
	} else {
		spec := *center
		if spec == "" {
			spec = cfg.Defaults.Center
		}
		if c, err = a.resolveCenter(spec, st, &cfg); err != nil {
			return err
		}
	}
	provider := a.providerFor(cfg.Defaults)
	if st.Active && st.Provider != "" {
		provider = st.Provider
	}
	var list []Relay
	approx := map[string]bool{}
	if provider == "pool" {
		es, err := LoadPool(a.dir)
		if err != nil {
			return err
		}
		for _, e := range es {
			list = append(list, e.Relay())
			approx[e.PeerKey] = e.Approx
		}
	} else {
		relays, err := a.relays(*refresh)
		if err != nil {
			return err
		}
		list = relays.Relays
	}
	cands := InRadius(list, c.Point, r)
	a.ui.Header("nodes")
	a.ui.Row("Center", c.Label, fmt.Sprintf("%.2f, %.2f", c.Point.Lat, c.Point.Lon))
	a.ui.Row("Radius", fmtKM(r), fmt.Sprintf("%d exit nodes", len(cands)))
	a.ui.Rule()
	if len(cands) == 0 {
		if n, ok := Nearest(list, c.Point); ok {
			a.ui.Text(fmt.Sprintf("No exit node within %s. Nearest: %s, %s at %s.", fmtKM(r), n.Relay.City, n.Relay.Country, fmtKM(n.DistanceKM)))
		}
		return nil
	}
	ping := a.plat.Elevated()
	a.ui.Text(a.ui.paint("2", fmt.Sprintf("  %s%s%8s  %s", pad("Exit node", 16), pad("City", 16), "Distance", map[bool]string{true: "Latency", false: ""}[ping])))
	for _, cd := range cands {
		lat := ""
		if ping {
			if ms, err := a.ping(cd.Relay.IPv4); err == nil {
				lat = fmt.Sprintf("%d ms", ms)
			} else {
				lat = "no reply"
			}
		}
		mark := " "
		if cd.Relay.Hostname == st.Relay && st.Active {
			mark = "*"
		}
		city := cd.Relay.City
		if approx[cd.Relay.PublicKey] {
			city = "≈ " + city
		}
		a.ui.Text(fmt.Sprintf("%s %s%s%8s  %s", mark, pad(cd.Relay.Hostname, 16), pad(city, 16), fmtKM(cd.DistanceKM), lat))
	}
	if !ping {
		a.ui.Text("", "Latency is measured when run elevated (administrator/sudo).")
	}
	if len(cands) == 1 {
		a.ui.Warn("only one exit node in this radius: rotation cannot change the IP")
	}
	return nil
}

// ---- config ----------------------------------------------------------------

func cmdConfig(a *app, args []string) error {
	if len(args) == 0 || args[0] == "show" {
		return configShow(a)
	}
	switch args[0] {
	case "import":
		fs := newFlags("config import")
		fs.BoolVar(&a.dry, "dry-run", false, "")
		city := fs.String("city", "", "")
		if err := parseFlags(fs, args[1:]); err != nil {
			return err
		}
		if fs.NArg() < 1 {
			return usageError{"usage: georotate config import [--dry-run] [--city \"City[, CC]\"] <file.conf|file.zip|folder>..."}
		}
		return configImport(a, fs.Args(), *city)
	case "pool":
		if len(args) != 2 || args[1] != "clear" {
			return usageError{"usage: georotate config pool clear"}
		}
		return configPoolClear(a)
	case "set":
		if len(args) != 3 {
			return usageError{"usage: georotate config set <key> <value>"}
		}
		return configSet(a, args[1], args[2])
	}
	return usageError{fmt.Sprintf("unknown config action %q: use show, import, pool clear or set", args[0])}
}

func configShow(a *app) error {
	cfg, err := LoadConfig(a.dir)
	if err != nil {
		a.ui.Warn(err.Error())
	}
	d := cfg.Defaults
	a.ui.Header("config")
	_, statErr := os.Stat(filepath.Join(a.plat.SecretDir(), "identity.conf"))
	switch {
	case statErr == nil:
		a.ui.Row("Mullvad config", a.ui.State("On"), "imported")
	case errors.Is(statErr, fs.ErrNotExist):
		a.ui.Row("Mullvad config", "not imported", "georotate config import <file.conf>")
	default:
		a.ui.Row("Mullvad config", "cannot check", "run elevated")
	}
	prov := d.Provider
	if prov == "" {
		prov = "auto"
	}
	a.ui.Row("provider", prov, "in use: "+a.providerFor(d))
	switch pool, err := LoadPool(a.dir); {
	case err != nil:
		a.ui.Row("Pool", "unreadable", err.Error())
	case len(pool) == 0:
		a.ui.Row("Pool", "empty", "georotate config import <proton.conf>")
	default:
		a.ui.Row("Pool", fmt.Sprintf("%d server(s)", len(pool)), "")
		for _, e := range pool {
			a.ui.Text(fmt.Sprintf("    %s%s%s:%d", pad(e.Name, 16), pad(poolLocation(e), 24), e.Endpoint, e.Port))
		}
	}
	a.ui.Row("mode", d.Mode, "")
	a.ui.Row("radius_km", strconv.FormatFloat(d.RadiusKM, 'f', -1, 64), "")
	a.ui.Row("center", d.Center, "")
	a.ui.Row("interval", shortDur(d.Interval.Duration), "auto mode")
	a.ui.Row("prefer", d.Prefer, "")
	a.ui.Row("max_latency_ms", strconv.Itoa(d.MaxLatencyMS), "0 = no limit")
	a.ui.Row("failover", d.EffectiveFailover(), "")
	a.ui.Row("kill_switch", onOff(d.KillSwitch), "")
	a.ui.Row("allow_lan", onOff(d.AllowLAN), "")
	a.ui.Row("persist", d.Persist, "")
	a.ui.Row("port", strconv.Itoa(d.Port), "")
	if cfg.InitialCenter != nil {
		a.ui.Row("initial center", cfg.InitialCenter.Label, "")
	}
	a.ui.Rule()
	a.ui.Text("Data directory: " + a.dir)
	return nil
}

type confFile struct {
	name string
	data []byte
}

// readConfFiles reads a WireGuard config, every .conf in a .zip (Mullvad and
// Proton downloads), or every .conf in a folder. Each file is size-capped.
func readConfFiles(path string) ([]confFile, error) {
	const maxConf, maxZip = 64 << 10, 8 << 20
	tooLarge := errors.New("file is too large to be a WireGuard config")
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		ents, err := os.ReadDir(path)
		if err != nil {
			return nil, err
		}
		var out []confFile
		for _, e := range ents {
			if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".conf") {
				continue
			}
			fs, err := readConfFiles(filepath.Join(path, e.Name()))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", e.Name(), err)
			}
			out = append(out, fs...)
		}
		if len(out) == 0 {
			return nil, errors.New("the folder contains no .conf file")
		}
		return out, nil
	}
	if fi.Size() > maxZip {
		return nil, tooLarge
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(data, []byte("PK")) {
		if len(data) > maxConf {
			return nil, tooLarge
		}
		return []confFile{{filepath.Base(path), data}}, nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("not a readable zip: %w", err)
	}
	var out []confFile
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".conf") || f.UncompressedSize64 > maxConf {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxConf+1)) // the header size can lie
		rc.Close()
		if err != nil {
			return nil, err
		}
		if len(b) <= maxConf {
			out = append(out, confFile{filepath.Base(f.Name), b})
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the zip contains no WireGuard .conf file")
	}
	return out, nil
}

// confPeerKey returns the [Peer] PublicKey of a config, or "".
func confPeerKey(data []byte) string {
	entries, err := parseConf(data)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.section == "peer" && strings.EqualFold(e.key, "publickey") {
			return e.value
		}
	}
	return ""
}

func poolLocation(e PoolEntry) string {
	loc := e.City + ", " + e.Country
	if e.Approx {
		loc = "≈ " + loc
	}
	return loc
}

// configImport routes each config: a Mullvad relay peer goes to the Mullvad
// identity (all Mullvad configs share one key), anything else to the pool.
func configImport(a *app, paths []string, city string) error {
	var files []confFile
	for _, p := range paths {
		fs, err := readConfFiles(p)
		if err != nil {
			return usageError{fmt.Sprintf("%s: %v", p, err)}
		}
		files = append(files, fs...)
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	isMullvad := func(string) bool { return false }
	if relays, err := a.relays(false); err != nil {
		a.ui.Warn("the Mullvad relay list is unavailable (" + err.Error() + "); every config goes to the pool")
	} else {
		isMullvad = func(k string) bool { _, ok := relays.ByKey(k); return ok }
	}
	var id *Identity
	var dropped, added []string
	var add []PoolEntry
	keys := map[string]string{}
	for _, f := range files {
		if isMullvad(confPeerKey(f.data)) {
			if id != nil {
				continue // the same key and address as the first one
			}
			x, d, err := ParseMullvadConf(f.data, isMullvad)
			if err != nil {
				return usageError{f.name + ": " + err.Error()}
			}
			id, dropped = &x, append(dropped, d...)
			continue
		}
		e, priv, d, err := ParsePoolConf(f.data, f.name, city)
		if err != nil {
			return usageError{f.name + ": " + err.Error()}
		}
		add, dropped = append(add, e), append(dropped, d...)
		keys[e.PeerKey] = priv
		added = append(added, fmt.Sprintf("%s%s%s:%d", pad(e.Name, 16), pad(poolLocation(e), 24), e.Endpoint, e.Port))
	}
	old, err := LoadPool(a.dir)
	if err != nil {
		return err
	}
	merged, err := MergePool(old, add)
	if err != nil {
		return usageError{err.Error()}
	}
	a.ui.Header("config import")
	if id != nil {
		a.ui.Step(StepOK, "Mullvad", "config valid · address "+id.Address)
	}
	if len(add) > 0 {
		a.ui.Step(StepOK, "Pool", fmt.Sprintf("%d server(s)", len(add)))
		for _, l := range added {
			a.ui.Text("    " + l)
		}
	}
	if len(dropped) > 0 {
		a.ui.Step(StepWarn, "Ignored", strings.Join(dropped, ", ")+" (scripts are never imported)")
	}
	if a.dry {
		a.ui.Rule()
		a.ui.Text("Dry run: the config is valid; nothing was saved.")
		return nil
	}
	if err := a.plat.EnsureSecretDir(); err != nil {
		return err
	}
	if id != nil {
		if err := writeAtomic(filepath.Join(a.plat.SecretDir(), "identity.conf"), []byte(RenderIdentity(*id)), 0o600); err != nil {
			return err
		}
	}
	if len(add) > 0 {
		ks, err := LoadPoolKeys(a.plat.SecretDir())
		if err != nil {
			return err
		}
		for k, v := range keys {
			ks[k] = v
		}
		// Keys first: the pool must never name a server without its key.
		if err := SavePoolKeys(a.plat.SecretDir(), ks); err != nil {
			return err
		}
		if err := SavePool(a.dir, merged); err != nil {
			return err
		}
	}
	a.ui.Step(StepOK, "Saved", "keys readable by administrator/root only")
	a.ui.Rule()
	if len(add) > 0 {
		a.ui.Text(fmt.Sprintf("The pool now has %d server(s); georotate uses it automatically.", len(merged)))
	}
	a.ui.Text("Delete the downloaded files now: they contain your private key.")
	return nil
}

func configPoolClear(a *app) error {
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	if st, err := LoadState(a.dir); err == nil && st.Active && st.Provider == "pool" {
		return usageError{"a pool session is active: run georotate stop first"}
	}
	for _, p := range []string{filepath.Join(a.dir, "pool.json"), filepath.Join(a.plat.SecretDir(), "pool-keys.json")} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	a.ui.Text("The pool is empty.")
	return nil
}

func configSet(a *app, key, value string) error {
	cfg, err := LoadConfig(a.dir)
	if err != nil {
		return err
	}
	d := &cfg.Defaults
	bad := func(err error) error { return usageError{err.Error()} }
	switch key {
	case "mode":
		d.Mode = value
	case "radius", "radius_km":
		if d.RadiusKM, err = ParseRadius(value); err != nil {
			return bad(err)
		}
	case "center":
		if _, ok, err := ParseCoords(value); ok && err != nil {
			return bad(err)
		}
		d.Center = value
	case "interval":
		v, err := ParseInterval(value)
		if err != nil {
			return bad(err)
		}
		d.Interval = Duration{v}
	case "prefer":
		d.Prefer = value
	case "max_latency_ms":
		if d.MaxLatencyMS, err = strconv.Atoi(value); err != nil {
			return bad(fmt.Errorf("max_latency_ms must be a whole number"))
		}
	case "failover":
		d.Failover = value
	case "provider":
		d.Provider = value
	case "kill_switch", "allow_lan":
		var b bool
		switch strings.ToLower(value) {
		case "on", "true":
			b = true
		case "off", "false":
		default:
			return bad(fmt.Errorf("%s must be on or off", key))
		}
		if key == "kill_switch" {
			d.KillSwitch = b
		} else {
			d.AllowLAN = b
		}
	case "persist":
		d.Persist = value
	case "port":
		if d.Port, err = strconv.Atoi(value); err != nil {
			return bad(fmt.Errorf("port must be a number"))
		}
	default:
		return usageError{fmt.Sprintf("unknown key %q", key)}
	}
	check := *d
	if check.Mode == "auto" && check.Interval.Duration == 0 {
		check.Interval = Duration{5 * time.Minute}
	}
	if err := check.Validate(a.goos); err != nil {
		return bad(err)
	}
	release, err := a.begin()
	if err != nil {
		return err
	}
	defer release()
	if err := SaveConfig(a.dir, cfg); err != nil {
		return err
	}
	a.ui.Text(fmt.Sprintf("Saved %s = %s.", key, value))
	if st, err := LoadState(a.dir); err == nil && st.Active && (key == "center" || key == "radius" || key == "radius_km") {
		switch key {
		case "center":
			c, err := a.resolveCenter(value, st, &cfg)
			if err != nil {
				return err
			}
			st.Center = c
		default:
			st.Settings.RadiusKM = d.RadiusKM
		}
		if err := SaveState(a.dir, st); err != nil {
			return err
		}
		a.ui.Text("Applied to the current session: takes effect on the next rotation.")
	}
	return nil
}

// ---- verify ----------------------------------------------------------------

func cmdVerify(a *app, args []string) error {
	if err := parseFlags(newFlags("verify"), args); err != nil {
		return err
	}
	st, _ := LoadState(a.dir)
	a.ui.Header("verify")
	r := a.chk.Verify(context.Background())
	if st.Active && st.Provider == "pool" {
		return a.verifyPool(st, r)
	}
	switch {
	case r.IPv4 == nil:
		a.ui.Row("IPv4", a.ui.State("Failed"), errString(r.IPv4Err))
	case r.IPv4.MullvadExit:
		a.ui.Row("IPv4", a.ui.State("Pass"), r.IPv4.IP+" · Mullvad exit")
	default:
		a.ui.Row("IPv4", a.ui.State("Off"), r.IPv4.IP+" · not a Mullvad exit (your real IP)")
	}
	if r.IPv4 != nil {
		a.ui.Row("Location", fmt.Sprintf("%s, %s", clean(r.IPv4.City), clean(r.IPv4.Country)), "as seen by websites (GeoIP)")
	}
	switch r.IPv6Status() {
	case "pass":
		a.ui.Row("IPv6", a.ui.State("Pass"), r.IPv6.IP)
	case "leak":
		a.ui.Row("IPv6", a.ui.State("LEAK"), r.IPv6.IP+" · not Mullvad")
	case "error":
		a.ui.Row("IPv6", a.ui.State("Failed"), "not tested: "+errString(r.CfgErr))
	default:
		a.ui.Row("IPv6", a.ui.State("Blocked"), "no IPv6 egress (no leak)")
	}
	var orgs []string
	for _, x := range r.Resolvers {
		orgs = append(orgs, clean(x.Organization))
	}
	switch r.DNSStatus() {
	case "pass":
		a.ui.Row("DNS", a.ui.State("Pass"), strings.Join(orgs, ", "))
	case "leak":
		a.ui.Row("DNS", a.ui.State("LEAK"), strings.Join(orgs, ", "))
	default:
		a.ui.Row("DNS", a.ui.State("Failed"), errString(r.DNSErr))
	}
	a.ui.Rule()
	leak := r.IPv4Status() == "fail" || r.IPv6Status() == "leak" || r.DNSStatus() == "leak"
	unverified := r.IPv4Status() == "error" || r.IPv6Status() == "error" || r.DNSStatus() == "error"
	if !st.Active {
		a.ui.Text("Not connected: this is your normal connection.")
		return nil
	}
	st.IPv6, st.DNS = r.IPv6Status(), r.DNSStatus()
	if r.IPv4Status() == "pass" {
		// Only a confirmed Mullvad exit refreshes the verified exit; a failed
		// check must not make an old exit look freshly verified.
		st.ExitIP, st.VerifiedAt = r.IPv4.IP, a.now()
	}
	if !a.dry {
		SaveState(a.dir, st) // best effort: may need elevation on Windows
	}
	switch {
	case leak:
		a.ui.Text("Protection problem detected. If it persists: georotate restore,", "then georotate start.")
		return exitError{code: 1}
	case unverified:
		a.ui.Text("Some checks could not be verified (see above); this is not a pass.", "Try again in a moment: georotate verify")
		return exitError{code: 1}
	}
	a.ui.Text("All checks passed: traffic and DNS leave through Mullvad.")
	return nil
}

// verifyPool reports a pool session against its own exit (design §5.6).
func (a *app) verifyPool(st State, r Report) error {
	var real func(string) bool
	if key := a.readBaselineKey(); key != nil {
		real = func(v string) bool { m := macOf(key, v); return m == st.RealIPMAC || m == st.RealOrgMAC }
	}
	// No exit recorded (the check failed at connect): adopt the current one only
	// if it is provably not the real IP, the same rule as start (design §5.4).
	adopted := false
	if st.ExitIP == "" && real != nil && r.IPv4 != nil && !real(r.IPv4.IP) && !real(clean(r.IPv4.Organization)) {
		st.ExitIP, st.ExitOrg, st.ExitCity, st.ExitCountry = r.IPv4.IP, clean(r.IPv4.Organization), clean(r.IPv4.City), clean(r.IPv4.Country)
		st.PushExitIP(r.IPv4.IP)
		adopted = true
	}
	v4, v6, dnsS := PoolStatuses(r, st.ExitIP, st.ExitOrg, real)
	word := map[string]string{"pass": "Pass", "leak": "LEAK", "unverified": "Unverified", "error": "Failed", "blocked": "Blocked"}
	switch v4 {
	case "pass":
		note := r.IPv4.IP + " · the session's exit"
		if adopted {
			note = r.IPv4.IP + " · not your real IP; recorded as the session's exit"
		}
		a.ui.Row("IPv4", a.ui.State("Pass"), note)
	case "leak":
		a.ui.Row("IPv4", a.ui.State("LEAK"), r.IPv4.IP+" · your real IP")
	case "unverified":
		note := r.IPv4.IP + " · not the session's exit " + st.ExitIP
		if st.ExitIP == "" {
			note = r.IPv4.IP + " · no exit recorded for this session yet"
		}
		if real == nil {
			note += " (run elevated to check for your real IP)"
		}
		a.ui.Row("IPv4", a.ui.State("Unverified"), note)
	default:
		a.ui.Row("IPv4", a.ui.State("Failed"), errString(r.IPv4Err))
	}
	if r.IPv4 != nil {
		a.ui.Row("Location", fmt.Sprintf("%s, %s", clean(r.IPv4.City), clean(r.IPv4.Country)), "as seen by websites (GeoIP)")
	}
	switch v6 {
	case "blocked":
		a.ui.Row("IPv6", a.ui.State("Blocked"), "no IPv6 egress (no leak)")
	case "error":
		a.ui.Row("IPv6", a.ui.State("Failed"), "not tested: "+errString(r.CfgErr))
	default:
		a.ui.Row("IPv6", a.ui.State(word[v6]), r.IPv6.IP+" · "+clean(r.IPv6.Organization))
	}
	var orgs []string
	for _, x := range r.Resolvers {
		orgs = append(orgs, clean(x.Organization))
	}
	if dnsS == "error" {
		a.ui.Row("DNS", a.ui.State("Failed"), errString(r.DNSErr))
	} else {
		a.ui.Row("DNS", a.ui.State(word[dnsS]), strings.Join(orgs, ", "))
	}
	a.ui.Rule()
	st.IPv6, st.DNS = v6, dnsS
	if v4 == "pass" {
		st.VerifiedAt = a.now()
	}
	if !a.dry {
		SaveState(a.dir, st) // best effort: may need elevation on Windows
	}
	switch {
	case v4 == "leak" || v6 == "leak" || dnsS == "leak":
		a.ui.Text("Protection problem detected. If it persists: georotate restore,", "then georotate start.")
		return exitError{code: 1}
	case v4 != "pass" || dnsS != "pass" || (v6 != "pass" && v6 != "blocked"):
		a.ui.Text("Some checks are not a pass (see above).", "Unverified means georotate could not prove where the traffic leaves.")
		return exitError{code: 1}
	}
	a.ui.Text("All checks passed: traffic and DNS leave through the tunnel (" + st.ExitOrg + ").")
	return nil
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// ---- doctor ----------------------------------------------------------------

func cmdDoctor(a *app, args []string) error {
	if err := parseFlags(newFlags("doctor"), args); err != nil {
		return err
	}
	checks := a.plat.Doctor()
	cfg, _ := LoadConfig(a.dir)
	if a.providerFor(cfg.Defaults) == "pool" {
		es, err := LoadPool(a.dir)
		detail := fmt.Sprintf("pool · %d server(s)", len(es))
		if err != nil {
			detail = err.Error()
		}
		checks = append(checks, Check{Name: "Exit nodes", OK: err == nil && len(es) > 0, Detail: detail,
			Fix: "georotate config import <proton.conf|folder>"})
	}
	_, statErr := os.Stat(filepath.Join(a.plat.SecretDir(), "identity.conf"))
	idDetail := "imported"
	switch {
	case errors.Is(statErr, fs.ErrNotExist):
		idDetail = "not imported"
	case statErr != nil:
		idDetail = "cannot check without elevation"
	}
	if a.providerFor(cfg.Defaults) != "pool" {
		checks = append(checks, Check{Name: "Mullvad config", OK: statErr == nil, Detail: idDetail,
			Fix: "free: download WireGuard configs from your Proton VPN Free account (or a Mullvad config), then: georotate config import <file|folder>"})
	}
	if l, err := readRelayCache(filepath.Join(a.dir, "relays.json")); err == nil && a.providerFor(cfg.Defaults) != "pool" {
		age := time.Since(l.Fetched)
		checks = append(checks, Check{Name: "Relay list cache", OK: age < 7*24*time.Hour,
			Detail: fmt.Sprintf("%d relays, %s old", len(l.Relays), shortDur(age.Round(time.Minute))), Fix: "georotate nodes --refresh"})
	}
	st, stErr := LoadState(a.dir)
	installed, running, _ := a.plat.State()
	checks = append(checks, Check{Name: "Session state readable", OK: stErr == nil, Detail: errString(stErr), Fix: "georotate restore"})
	checks = append(checks, Check{Name: "No leftover tunnel", OK: !(installed && !st.Active),
		Detail: map[bool]string{true: "tunnel running", false: "not connected"}[running], Fix: "georotate restore"})
	conn, err := net.DialTimeout("tcp", "api.mullvad.net:443", 5*time.Second)
	if err == nil {
		conn.Close()
	}
	checks = append(checks, Check{Name: "api.mullvad.net reachable", OK: err == nil, Detail: errString(err), Fix: "check your internet connection"})

	a.ui.Header("doctor")
	w := 0
	for _, c := range checks {
		w = max(w, len(c.Name)+2)
	}
	failed := 0
	for _, c := range checks {
		k := StepOK
		if !c.OK {
			k, failed = StepFail, failed+1
		}
		a.ui.Step(k, pad(c.Name, w), c.Detail)
		if !c.OK && c.Fix != "" {
			a.ui.Text("    fix: " + c.Fix)
		}
	}
	a.ui.Rule()
	if failed > 0 {
		a.ui.Text(fmt.Sprintf("%d check(s) need attention.", failed))
		return exitError{code: 1}
	}
	a.ui.Text("Everything looks ready.")
	return nil
}
