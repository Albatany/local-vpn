package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"time"
)

const MinInterval = 30 * time.Second

// Duration is a time.Duration that reads and writes JSON as "5m0s".
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"5m\": %w", err)
	}
	if s == "" {
		d.Duration = 0
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Settings are the user's connection choices (also the config file defaults).
type Settings struct {
	Mode         string   `json:"mode"`           // session | manual | auto
	RadiusKM     float64  `json:"radius_km"`      // 0 < r <= MaxRadiusKM
	Center       string   `json:"center"`         // auto | initial | "City[, CC]" | "lat,lon"
	Interval     Duration `json:"interval"`       // auto mode only, >= 30s
	Prefer       string   `json:"prefer"`         // random | latency
	MaxLatencyMS int      `json:"max_latency_ms"` // 0 = no limit
	Failover     string   `json:"failover"`       // "" (mode default) | same | next
	KillSwitch   bool     `json:"kill_switch"`
	AllowLAN     bool     `json:"allow_lan"`
	Persist      string   `json:"persist"` // session | reboot
	Port         int      `json:"port"`
	Provider     string   `json:"provider"` // auto | mullvad | pool
}

func DefaultSettings() Settings {
	return Settings{Mode: "session", RadiusKM: 500, Center: "auto", Prefer: "random",
		KillSwitch: true, Persist: "session", Port: 51820, Provider: "auto"}
}

// EffectiveFailover resolves the mode default: stay on the node for
// session/manual, move to another node for auto.
func (s Settings) EffectiveFailover() string {
	if s.Failover != "" {
		return s.Failover
	}
	if s.Mode == "auto" {
		return "next"
	}
	return "same"
}

func (s Settings) Validate(goos string) error {
	oneOf := func(v string, opts ...string) bool {
		for _, o := range opts {
			if v == o {
				return true
			}
		}
		return false
	}
	switch {
	case !oneOf(s.Mode, "session", "manual", "auto"):
		return fmt.Errorf("invalid mode %q: use session, manual or auto", s.Mode)
	case s.RadiusKM <= 0 || s.RadiusKM > MaxRadiusKM:
		return fmt.Errorf("invalid radius %.1f km: must be greater than 0 and at most %.0f", s.RadiusKM, MaxRadiusKM)
	case s.Mode == "auto" && s.Interval.Duration < MinInterval:
		return fmt.Errorf("invalid interval %s: auto mode needs at least %s (5m or more is recommended)", s.Interval.Duration, MinInterval)
	case !oneOf(s.Prefer, "random", "latency"):
		return fmt.Errorf("invalid prefer %q: use random or latency", s.Prefer)
	case s.MaxLatencyMS < 0:
		return errors.New("invalid max latency: must be 0 (no limit) or more")
	case !oneOf(s.Failover, "", "same", "next"):
		return fmt.Errorf("invalid failover %q: use same or next", s.Failover)
	case !oneOf(s.Persist, "session", "reboot"):
		return fmt.Errorf("invalid persist %q: use session or reboot", s.Persist)
	case s.Port < 1 || s.Port > 65535:
		return fmt.Errorf("invalid port %d", s.Port)
	case !oneOf(s.Provider, "", "auto", "mullvad", "pool"):
		return fmt.Errorf("invalid provider %q: use auto, mullvad or pool", s.Provider)
	case s.Provider == "pool":
		if err := poolIntervalErr(s); err != nil {
			return err
		}
	case goos == "windows" && s.AllowLAN && s.KillSwitch:
		return errors.New("on Windows, WireGuard's kill switch blocks all LAN traffic; to reach LAN devices use --allow-lan with --kill-switch off (weaker protection)")
	}
	return nil
}

// ParseInterval parses an auto-rotation interval such as "30s", "5m" or "1h".
func ParseInterval(s string) (time.Duration, error) {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid interval %q: use a duration like 30s, 5m or 1h", s)
	}
	if d < MinInterval {
		return 0, fmt.Errorf("invalid interval %q: the minimum is %s (5m or more is recommended)", s, MinInterval)
	}
	return d, nil
}

// Center is the fixed geographic center of a session.
type Center struct {
	Point  Point  `json:"point"`
	Label  string `json:"label"`
	Source string `json:"source"` // auto | initial | city | coords
}

// State is the current session. It never holds the real public IP.
type State struct {
	Active       bool                 `json:"active"`
	Settings     Settings             `json:"settings"`
	Center       Center               `json:"center"`
	Relay        string               `json:"relay"`
	RelayKey     string               `json:"relay_key"`
	RelayIPv4    string               `json:"relay_ipv4"`
	RelayCity    string               `json:"relay_city"`
	RelayCountry string               `json:"relay_country"`
	DistanceKM   float64              `json:"distance_km"`
	LatencyMS    int                  `json:"latency_ms"`
	ExitIP       string               `json:"exit_ip"`
	ExitCity     string               `json:"exit_city"`
	ExitCountry  string               `json:"exit_country"`
	VerifiedAt   time.Time            `json:"verified_at"`
	ConnectedAt  time.Time            `json:"connected_at"`
	RotatedAt    time.Time            `json:"rotated_at"`
	NextRotation time.Time            `json:"next_rotation"`
	NextRetry    time.Time            `json:"next_retry"`
	Paused       bool                 `json:"paused"`
	RecentIPs    []string             `json:"recent_ips"`
	Failed       map[string]time.Time `json:"failed"`
	FailStreak   int                  `json:"fail_streak"`
	Degraded     string               `json:"degraded"`
	IPv6         string               `json:"ipv6"` // last verify: pass | leak | blocked
	DNS          string               `json:"dns"`  // last verify: pass | leak | error
	// Pool sessions only. The real IP and ISP are never stored in plain text:
	// only HMAC-SHA256 with secret/baseline.key (administrator only).
	Provider   string `json:"provider,omitempty"` // mullvad | pool
	RealIPMAC  string `json:"real_ip_mac,omitempty"`
	RealOrgMAC string `json:"real_org_mac,omitempty"`
	ExitOrg    string `json:"exit_org,omitempty"`
}

// PushExitIP records an exit IP, keeping the last 3 for selection.
func (st *State) PushExitIP(ip string) {
	st.RecentIPs = append(st.RecentIPs, ip)
	if n := len(st.RecentIPs); n > 3 {
		st.RecentIPs = append([]string(nil), st.RecentIPs[n-3:]...)
	}
}

// Config holds user defaults and the first detected center.
type Config struct {
	Defaults      Settings `json:"defaults"`
	InitialCenter *Center  `json:"initial_center,omitempty"`
}

// DataDir is where georotate keeps non-secret state; GEOROTATE_DIR overrides it.
func DataDir() string {
	if d := os.Getenv("GEOROTATE_DIR"); d != "" {
		return d
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "georotate")
	}
	return "/var/lib/georotate"
}

// LoadState returns a zero State when no session file exists yet.
func LoadState(dir string) (State, error) {
	var st State
	data, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(data, &st); err != nil {
		return State{}, fmt.Errorf("state file is corrupt (%v); run: georotate restore", err)
	}
	return st, nil
}

func SaveState(dir string, st State) error { return saveJSON(dir, "state.json", st) }

// LoadConfig layers the config file over the defaults, so a partial file works.
func LoadConfig(dir string) (Config, error) {
	c := Config{Defaults: DefaultSettings()}
	data, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return Config{Defaults: DefaultSettings()}, fmt.Errorf("config file is invalid: %v", err)
	}
	return c, nil
}

func SaveConfig(dir string, c Config) error { return saveJSON(dir, "config.json", c) }

func saveJSON(dir, name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, name), append(data, '\n'), 0o644)
}

// acquireLock takes an exclusive OS file lock, retrying for up to wait. The
// OS releases it if the process dies, so a crash never leaves a stale lock.
func acquireLock(path string, wait time.Duration) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(wait)
	for {
		if err := lockFile(f); err == nil {
			return func() { unlockFile(f); f.Close() }, nil
		}
		if time.Now().After(deadline) {
			f.Close()
			return nil, fmt.Errorf("another georotate command is running (lock %s)", filepath.Base(path))
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// lockHeld reports whether another process currently owns the lock. It opens
// the file read-only so unelevated commands (status) can probe it; a missing
// or unreadable file cannot prove a holder, so it reads as "not running".
func lockHeld(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	if lockFile(f) != nil {
		return true
	}
	unlockFile(f)
	return false
}
