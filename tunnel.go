package main

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Runner executes an external command and returns its combined output.
// Tests and --dry-run substitute their own.
type Runner func(name string, args ...string) (string, error)

func execRunner(name string, args ...string) (string, error) {
	out, err := newCmd(name, args...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if err != nil {
		if s != "" {
			return s, fmt.Errorf("%s: %w: %s", name, err, s)
		}
		return s, fmt.Errorf("%s: %w", name, err)
	}
	return s, nil
}

func dryRunner(w io.Writer) Runner {
	return func(name string, args ...string) (string, error) {
		fmt.Fprintf(w, "  would run: %s %s\n", name, strings.Join(args, " "))
		return "", nil
	}
}

var ErrHandshakeTimeout = errors.New("no handshake with the new exit node")

// Tunnel controls the live WireGuard interface through wg(8).
type Tunnel struct {
	Run              Runner
	WG               string
	Now              func() time.Time
	Sleep            func(time.Duration)
	Trigger          func(gateway string) error
	HandshakeTimeout time.Duration
}

func (t *Tunnel) wg(args ...string) (string, error) {
	return t.Run(t.WG, args...)
}

func (t *Tunnel) SetPeer(pub, endpoint, allowed string) error {
	_, err := t.wg("set", TunnelName, "peer", pub, "endpoint", endpoint, "allowed-ips", allowed, "persistent-keepalive", "25")
	return err
}

func (t *Tunnel) RemovePeer(pub string) error {
	_, err := t.wg("set", TunnelName, "peer", pub, "remove")
	return err
}

// Handshake returns the latest handshake time with pub (zero if never).
func (t *Tunnel) Handshake(pub string) (time.Time, error) {
	out, err := t.wg("show", TunnelName, "latest-handshakes")
	if err != nil {
		return time.Time{}, err
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == pub {
			sec, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil || sec == 0 {
				return time.Time{}, nil
			}
			return time.Unix(sec, 0), nil
		}
	}
	return time.Time{}, nil
}

// WaitHandshake polls until pub has a handshake newer than after.
func (t *Tunnel) WaitHandshake(pub string, after time.Time) error {
	deadline := t.Now().Add(t.HandshakeTimeout)
	for {
		if hs, err := t.Handshake(pub); err == nil && hs.After(after) {
			return nil
		}
		if !t.Now().Before(deadline) {
			return ErrHandshakeTimeout
		}
		t.Sleep(250 * time.Millisecond)
	}
}

// SwapPeer moves the tunnel to next without tearing anything down (§5.6):
// first only the in-tunnel gateway routes to the new peer so the handshake
// happens while all other traffic still uses the old peer; then the default
// routes move over atomically and the old peer is removed. On failure the new
// peer is removed and traffic never left the old one.
func (t *Tunnel) SwapPeer(oldPub string, next Relay, port int, gateway, allowed string) error {
	if oldPub == next.PublicKey {
		return errors.New("already connected to this exit node")
	}
	start := t.Now().Truncate(time.Second)
	endpoint := fmt.Sprintf("%s:%d", next.IPv4, port)
	if err := t.SetPeer(next.PublicKey, endpoint, gateway+"/32"); err != nil {
		return err
	}
	if err := t.Trigger(gateway); err != nil {
		t.RemovePeer(next.PublicKey)
		return fmt.Errorf("trigger handshake: %w", err)
	}
	if err := t.WaitHandshake(next.PublicKey, start.Add(-time.Second)); err != nil {
		t.RemovePeer(next.PublicKey)
		return err
	}
	if _, err := t.wg("set", TunnelName, "peer", next.PublicKey, "allowed-ips", allowed); err != nil {
		t.RemovePeer(next.PublicKey)
		return err
	}
	if oldPub != "" {
		return t.RemovePeer(oldPub)
	}
	return nil
}

// Check is one doctor finding.
type Check struct {
	Name   string
	OK     bool
	Detail string
	Fix    string
}

// Platform holds the OS-specific operations; tests substitute a fake.
type Platform struct {
	Up              func(run Runner, conf, persist string) error
	Down            func(run Runner) error
	State           func() (installed, running bool, err error)
	Elevated        func() bool
	Spawn           func(args ...string) error
	Uplink          func() (name, kind string)
	Sweep           func(run Runner) ([]string, error)
	WGPath          func() string
	ConfPath        func() string
	SecretDir       func() string
	EnsureSecretDir func() error
	EnsureDataDir   func() error // create/secure the data dir; only called elevated
	Doctor          func() []Check
}

// newCmd builds a child command; on Windows it is created without a console
// window (the detached watcher has no console, so each wg.exe call would
// otherwise flash a new window).
func newCmd(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	hideWindow(cmd)
	return cmd
}
