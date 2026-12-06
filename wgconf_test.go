package main

import (
	"os"
	"slices"
	"strings"
	"testing"
)

const (
	sgKey   = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=" // sg-sin-wg-001 in testdata
	privKey = "BgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgYGBgY=" // fake device key
)

func TestParseMullvadConf(t *testing.T) {
	data, err := os.ReadFile("testdata/mullvad_sample.conf")
	if err != nil {
		t.Fatal(err)
	}
	known := func(k string) bool { return k == sgKey }
	id, dropped, err := ParseMullvadConf(data, known)
	if err != nil || id.Address != "10.66.1.2/32,fc00:bbbb:bbbb:bb01::3:102/128" || id.PrivateKey != privKey {
		t.Fatalf("%+v %v", id, err)
	}
	if !slices.Contains(dropped, "PostUp") {
		t.Errorf("PostUp not reported as dropped: %v", dropped)
	}
	if _, _, err := ParseMullvadConf(data, func(string) bool { return false }); err == nil {
		t.Error("non-Mullvad peer accepted")
	}
	if _, _, err := ParseMullvadConf([]byte("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = "+sgKey+"\n"), known); err == nil {
		t.Error("missing key accepted")
	}
	if _, _, err := ParseMullvadConf([]byte("[Interface]\nPrivateKey = "+privKey+"\nAddress = 10.0.0.2/32\nAddress = x\n[Peer]\nPublicKey = "+sgKey+"\n"), known); err == nil {
		t.Error("bad address accepted")
	}
}

func TestRenderConf(t *testing.T) {
	s := TunnelSpec{ID: Identity{PrivateKey: privKey, Address: "10.66.1.2/32"}, DNS: "10.64.0.1",
		Peer: Relay{PublicKey: sgKey, IPv4: "138.199.60.2"}, Port: 51820, KillSwitch: true, GOOS: "windows"}
	w := RenderConf(s)
	for _, want := range []string{"DNS = 10.64.0.1", "Endpoint = 138.199.60.2:51820", "AllowedIPs = 0.0.0.0/0, ::/0", "PersistentKeepalive = 25"} {
		if !strings.Contains(w, want) {
			t.Errorf("windows+ks missing %q", want)
		}
	}
	if strings.Contains(w, "PostUp") {
		t.Error("windows conf must not contain scripts")
	}
	s.KillSwitch = false
	if !strings.Contains(RenderConf(s), "AllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1") {
		t.Error("windows no-ks halves")
	}
	s.GOOS, s.KillSwitch = "linux", true
	l := RenderConf(s)
	if !strings.Contains(l, "AllowedIPs = 0.0.0.0/0, ::/0") || strings.Count(l, "PostUp") < 2 || strings.Count(l, "PreDown") < 2 || !strings.Contains(l, "--comment georotate") {
		t.Errorf("linux ks:\n%s", l)
	}
	s.AllowLAN = true
	if !strings.Contains(RenderConf(s), "-d 192.168.0.0/16 -j ACCEPT") {
		t.Error("linux allow-lan rules")
	}
	if r := Redact(w); strings.Contains(r, privKey) || !strings.Contains(r, "PrivateKey = (redacted)") || !strings.Contains(r, sgKey) {
		t.Errorf("redact:\n%s", r)
	}
	id, err := ReadIdentity([]byte(RenderIdentity(s.ID)))
	if err != nil || id != s.ID {
		t.Errorf("identity round-trip %v %v", id, err)
	}
}

// wg-quick runs hooks under `set -e`: a failing PreDown aborts `down` before
// the interface is deleted, so stop/restore (and the manual wg-quick down)
// would fail whenever another tool already removed a georotate rule.
func TestLinuxPreDownToleratesMissingRules(t *testing.T) {
	for _, lan := range []bool{false, true} {
		conf := RenderConf(TunnelSpec{ID: Identity{PrivateKey: privKey, Address: "10.66.1.2/32"}, DNS: "10.64.0.1",
			Peer: Relay{PublicKey: sgKey, IPv4: "192.0.2.1"}, Port: 51820, KillSwitch: true, AllowLAN: lan, GOOS: "linux"})
		n := 0
		for _, line := range strings.Split(conf, "\n") {
			if strings.HasPrefix(line, "PreDown = ") {
				n++
				if !strings.HasSuffix(line, " || true") {
					t.Errorf("allow-lan=%v: PreDown can abort wg-quick down: %q", lan, line)
				}
			}
			if strings.HasPrefix(line, "PostUp = ") && strings.HasSuffix(line, "|| true") {
				t.Errorf("PostUp must fail loudly (a missing kill switch is not optional): %q", line)
			}
		}
		if n == 0 {
			t.Error("no PreDown lines rendered")
		}
	}
}
