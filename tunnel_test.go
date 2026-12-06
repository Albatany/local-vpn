package main

import (
	"bytes"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type fakeRun struct {
	calls []string
	hs    map[string]int64
}

func (f *fakeRun) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, strings.Join(args, " "))
	if strings.Join(args, " ") == "show georotate latest-handshakes" {
		var b strings.Builder
		for k, v := range f.hs {
			fmt.Fprintf(&b, "%s\t%d\n", k, v)
		}
		return b.String(), nil
	}
	return "", nil
}

func TestSwapPeerSuccess(t *testing.T) {
	now := time.Unix(1000, 0)
	f := &fakeRun{hs: map[string]int64{"OLD": 900}}
	tn := &Tunnel{Run: f.run, WG: "wg", Now: func() time.Time { return now }, Sleep: func(time.Duration) {},
		Trigger: func(gw string) error { f.hs["NEW"] = 1001; return nil }, HandshakeTimeout: 10 * time.Second}
	err := tn.SwapPeer("OLD", Relay{PublicKey: "NEW", IPv4: "138.199.60.15"}, 51820, "10.64.0.1", "0.0.0.0/0,::/0")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"set georotate peer NEW endpoint 138.199.60.15:51820 allowed-ips 10.64.0.1/32 persistent-keepalive 25",
		"show georotate latest-handshakes",
		"set georotate peer NEW allowed-ips 0.0.0.0/0,::/0",
		"set georotate peer OLD remove",
	}
	if !slices.Equal(f.calls, want) {
		t.Errorf("calls:\n%s", strings.Join(f.calls, "\n"))
	}
}

func TestSwapPeerTimeoutRollsBack(t *testing.T) {
	clock := time.Unix(1000, 0)
	f := &fakeRun{hs: map[string]int64{"OLD": 900}}
	tn := &Tunnel{Run: f.run, WG: "wg", Now: func() time.Time { return clock }, Sleep: func(d time.Duration) { clock = clock.Add(d) },
		Trigger: func(string) error { return nil }, HandshakeTimeout: 2 * time.Second}
	err := tn.SwapPeer("OLD", Relay{PublicKey: "NEW", IPv4: "1.2.3.4"}, 51820, "10.64.0.1", "0.0.0.0/0,::/0")
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want timeout, got %v", err)
	}
	if last := f.calls[len(f.calls)-1]; last != "set georotate peer NEW remove" {
		t.Errorf("no rollback, last call %q", last)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "peer OLD remove") || strings.Contains(c, "NEW allowed-ips 0.0.0.0/0") {
			t.Errorf("traffic moved despite failure: %q", c)
		}
	}
}

func TestDryRunner(t *testing.T) {
	var b bytes.Buffer
	out, err := dryRunner(&b)("wireguard.exe", "/installtunnelservice", `C:\x\georotate.conf`)
	if err != nil || out != "" || !strings.Contains(b.String(), `would run: wireguard.exe /installtunnelservice C:\x\georotate.conf`) {
		t.Errorf("%q", b.String())
	}
}

// Every OS operation must be wired for the host OS: a missing field compiles
// but panics on first real use (found in review for EnsureDataDir).
func TestHostPlatformFullyWired(t *testing.T) {
	v := reflect.ValueOf(host)
	for i := 0; i < v.NumField(); i++ {
		if v.Field(i).IsNil() {
			t.Errorf("host Platform.%s is nil on %s", v.Type().Field(i).Name, runtime.GOOS)
		}
	}
}

// Review focus 3: a pool switch changes key and peer in one command, and a
// switch without a handshake restores the old key and peer the same way.
func TestSwitchPeerOrderAndRollback(t *testing.T) {
	var calls []string
	hs := map[string]int64{}
	run := func(name string, args ...string) (string, error) {
		j := strings.Join(args, " ")
		calls = append(calls, j)
		if j == "show georotate latest-handshakes" {
			var b strings.Builder
			for k, v := range hs {
				fmt.Fprintf(&b, "%s\t%d\n", k, v)
			}
			return b.String(), nil
		}
		return "", nil
	}
	now := time.Unix(1_800_000_000, 0)
	tun := &Tunnel{Run: run, WG: "wg", Now: func() time.Time { return now }, Sleep: func(d time.Duration) { now = now.Add(d) },
		Trigger: func(string) error { return nil }, HandshakeTimeout: 2 * time.Second}
	old := Relay{Hostname: "NL-FREE#1", PublicKey: protonPeer, IPv4: "192.0.2.1", Port: 51820}
	next := Relay{Hostname: "NL-FREE#2", PublicKey: protonPeer2, IPv4: "192.0.2.2", Port: 51821}
	const allowed = "0.0.0.0/0,::/0"

	hs[protonPeer2] = now.Unix() + 1
	if err := tun.SwitchPeer(old, "old.key", next, "new.key", allowed); err != nil {
		t.Fatal(err)
	}
	want := "set georotate private-key new.key peer " + protonPeer + " remove peer " + protonPeer2 +
		" endpoint 192.0.2.2:51821 allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 25"
	if sets := setCalls(calls); len(sets) == 0 || sets[0] != want {
		t.Errorf("switch:\n got %q\nwant %q", sets, want)
	}

	calls, hs = nil, map[string]int64{}
	if err := tun.SwitchPeer(old, "old.key", next, "new.key", allowed); !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("err = %v, want ErrHandshakeTimeout", err)
	}
	back := "set georotate private-key old.key peer " + protonPeer2 + " remove peer " + protonPeer +
		" endpoint 192.0.2.1:51820 allowed-ips 0.0.0.0/0,::/0 persistent-keepalive 25"
	if calls[len(calls)-1] != back {
		t.Errorf("rollback:\n got %q\nwant %q", calls[len(calls)-1], back)
	}
	if err := tun.SwitchPeer(old, "a", old, "b", allowed); err == nil {
		t.Error("switching to the current node must be refused")
	}
}

func setCalls(calls []string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, "set ") {
			out = append(out, c)
		}
	}
	return out
}

// Final review #3: a switch removes every other peer (a stray one left by a
// killed process heals), and a failed rollback is not reported as "unchanged".
func TestSwitchPeerRemovesStrayPeersAndReportsFailedRollback(t *testing.T) {
	const stray = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM="
	var calls []string
	failSet := 0
	run := func(name string, args ...string) (string, error) {
		j := strings.Join(args, " ")
		calls = append(calls, j)
		switch {
		case j == "show georotate peers":
			return protonPeer + "\n" + stray + "\n", nil
		case j == "show georotate latest-handshakes":
			return "", nil
		case strings.HasPrefix(j, "set "):
			failSet++
			if failSet == 2 {
				return "", errors.New("wg failed")
			}
		}
		return "", nil
	}
	now := time.Unix(1_800_000_000, 0)
	tun := &Tunnel{Run: run, WG: "wg", Now: func() time.Time { return now }, Sleep: func(d time.Duration) { now = now.Add(d) },
		Trigger: func(string) error { return nil }, HandshakeTimeout: time.Second}
	old := Relay{PublicKey: protonPeer, IPv4: "192.0.2.1", Port: 51820}
	next := Relay{PublicKey: protonPeer2, IPv4: "192.0.2.2", Port: 51820}
	err := tun.SwitchPeer(old, "old.key", next, "new.key", "0.0.0.0/0,::/0")
	sets := setCalls(calls)
	if len(sets) == 0 || !strings.Contains(sets[0], "peer "+protonPeer+" remove") || !strings.Contains(sets[0], "peer "+stray+" remove") {
		t.Errorf("the switch must remove every other peer: %q", sets)
	}
	if errors.Is(err, ErrHandshakeTimeout) || !errors.Is(err, errRollbackFailed) {
		t.Errorf("a failed rollback must be reported as such, got %v", err)
	}
}

// A hung external tool (wg-quick waiting on resolvconf, a stuck service
// manager) must not hang georotate while it holds the global lock.
func TestExecRunnerTimesOut(t *testing.T) {
	old := cmdTimeout
	cmdTimeout = 300 * time.Millisecond
	t.Cleanup(func() { cmdTimeout = old })
	name, args := "sleep", []string{"5"}
	if runtime.GOOS == "windows" {
		name, args = "ping", []string{"-n", "6", "127.0.0.1"}
	}
	start := time.Now()
	_, err := execRunner(name, args...)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Errorf("err = %v, want a timeout", err)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("took %s; the timeout did not stop the command", d)
	}
}
