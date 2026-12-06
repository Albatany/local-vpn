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
