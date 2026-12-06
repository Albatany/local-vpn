//go:build windows

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

// TestRealWindowsInertTunnel installs a real WireGuard tunnel service that
// cannot carry traffic: it routes only 192.0.2.0/24 (TEST-NET-1, RFC 5737),
// sets no DNS and no default route, so the machine's connection is untouched.
// It covers the Windows glue unit tests cannot reach: folder ACLs, the
// service start type, live wg.exe peer changes on a running tunnel, the
// failed-rotation rollback and restore. Opt-in, elevated:
// GEOROTATE_REAL_WINDOWS=1.
func TestRealWindowsInertTunnel(t *testing.T) {
	if os.Getenv("GEOROTATE_REAL_WINDOWS") != "1" {
		t.Skip("set GEOROTATE_REAL_WINDOWS=1 in an elevated terminal (installs a harmless WireGuard tunnel)")
	}
	if !host.Elevated() {
		t.Fatal("needs an elevated terminal")
	}
	if installed, _, _ := host.State(); installed {
		t.Fatal("a georotate tunnel is already installed; run georotate restore first")
	}
	dir := t.TempDir()
	t.Setenv("GEOROTATE_DIR", dir)
	t.Cleanup(func() { host.Down(execRunner) }) // safety net if a step fails

	// Folder security (spec §5.10), including taking back a folder that an
	// unelevated run created and therefore owns.
	taken := filepath.Join(t.TempDir(), "taken")
	if err := os.MkdirAll(taken, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(taken, "state.json"), []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{taken, filepath.Join(taken, "state.json")} {
		if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION,
			user.User.Sid, nil, nil, nil); err != nil {
			t.Fatalf("set user owner: %v", err)
		}
	}
	if ownedByAdmins(taken) {
		t.Fatal("setup: folder should start owned by the user")
	}
	if err := secureDir(taken, dataSDDL); err != nil {
		t.Fatalf("secureDir on a user-owned folder: %v", err)
	}
	if !ownedByAdmins(taken) || !ownedByAdmins(filepath.Join(taken, "state.json")) {
		t.Error("secureDir did not take back the user-owned folder and file")
	}

	if err := host.EnsureSecretDir(); err != nil {
		t.Fatalf("EnsureSecretDir: %v", err)
	}
	for _, c := range winDoctor() {
		if !c.OK {
			t.Errorf("doctor: %s failed (%s)", c.Name, c.Detail)
		}
	}

	// An inert config at the real path, written the way config import does.
	priv, peer1, peer2 := wgKey(t), wgKey(t), wgKey(t)
	conf := "[Interface]\nPrivateKey = " + priv + "\nAddress = 192.0.2.2/32\n\n" +
		"[Peer]\nPublicKey = " + peer1 + "\nAllowedIPs = 192.0.2.1/32\nEndpoint = 198.51.100.1:51820\n"
	if err := os.WriteFile(host.ConfPath(), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(host.ConfPath(), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if s := sd.String(); strings.Contains(s, ";;;BU)") || strings.Contains(s, ";;;AU)") || strings.Contains(s, ";;;WD)") {
		t.Errorf("config file is readable by non-admins: %s", s)
	}

	start := time.Now()
	if err := host.Up(execRunner, host.ConfPath(), "session"); err != nil {
		t.Fatalf("Up: %v", err)
	}
	t.Logf("tunnel service up in %s", time.Since(start).Round(time.Millisecond))
	if _, running, _ := host.State(); !running {
		t.Fatal("service not running after Up")
	}

	// H4: persist=session gives a Manual start type (no return at boot).
	m, err := mgr.Connect()
	if err != nil {
		t.Fatal(err)
	}
	s, err := m.OpenService(serviceName)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := s.Config()
	s.Close()
	m.Disconnect()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.StartType != mgr.StartManual {
		t.Errorf("start type = %d, want Manual (%d)", cfg.StartType, mgr.StartManual)
	}

	stillOnline := func(when string) {
		c, err := net.DialTimeout("tcp", "1.1.1.1:443", 5*time.Second)
		if err != nil {
			t.Errorf("%s: connection broke: %v", when, err)
			return
		}
		c.Close()
		if _, err := net.LookupHost("example.com"); err != nil {
			t.Errorf("%s: DNS broke: %v", when, err)
		}
	}
	stillOnline("inert tunnel up")

	// H1: live peer changes with wg.exe on a running tunnel.
	tun := &Tunnel{Run: execRunner, WG: host.WGPath(), Now: time.Now, Sleep: time.Sleep,
		Trigger: func(string) error { return nil }, HandshakeTimeout: 3 * time.Second}
	peers := func() string {
		out, err := tun.wg("show", TunnelName, "allowed-ips")
		if err != nil {
			t.Fatalf("wg show: %v", err)
		}
		return out
	}
	if out := peers(); !strings.Contains(out, peer1) {
		t.Fatalf("wg show does not list the configured peer: %q", out)
	}
	if hs, err := tun.Handshake(peer1); err != nil || !hs.IsZero() {
		t.Errorf("Handshake(unreachable peer) = %v, %v; want zero time, nil", hs, err)
	}

	// A rotation to an unreachable node fails and leaves the old peer alone.
	next := Relay{Hostname: "test-unreachable", PublicKey: peer2, IPv4: "198.51.100.2"}
	if err := tun.SwapPeer(peer1, next, 51820, "192.0.2.53", "192.0.2.0/24"); !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("SwapPeer to an unreachable node: err = %v, want ErrHandshakeTimeout", err)
	}
	if out := peers(); strings.Contains(out, peer2) || !strings.Contains(out, peer1+"\t192.0.2.1/32") {
		t.Fatalf("after the failed swap the old peer must be unchanged and the new one gone: %q", out)
	}

	// The success path's wg calls: add, widen, remove the old peer.
	if err := tun.SetPeer(peer2, "198.51.100.2:51820", "192.0.2.53/32"); err != nil {
		t.Fatalf("SetPeer: %v", err)
	}
	if _, err := tun.wg("set", TunnelName, "peer", peer2, "allowed-ips", "192.0.2.0/24"); err != nil {
		t.Fatalf("widen allowed-ips: %v", err)
	}
	if err := tun.RemovePeer(peer1); err != nil {
		t.Fatalf("RemovePeer: %v", err)
	}
	if out := peers(); strings.Contains(out, peer1) || !strings.Contains(out, peer2+"\t192.0.2.0/24") {
		t.Fatalf("after the swap: %q", out)
	}
	stillOnline("after live peer changes")

	// restore removes the service and resets the session.
	a := newApp(os.Stdout, strings.NewReader(""))
	var buf bytes.Buffer
	a.ui = newTestUI(&buf, "")
	if err := cmdRestore(a, nil); err != nil {
		t.Fatalf("restore: %v\n%s", err, buf.String())
	}
	t.Logf("restore output:\n%s", buf.String())
	if installed, _, _ := host.State(); installed {
		t.Fatal("tunnel still installed after restore")
	}
	stillOnline("after restore")
}

func wgKey(t *testing.T) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}
