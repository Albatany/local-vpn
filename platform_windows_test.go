package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"golang.org/x/sys/windows"
)

// Found by the real Windows run: secureDir panicked building the empty DACL
// it uses to reset files inside the data folder to inherited permissions.
// Must be an empty ACL, never nil: a nil DACL would grant Everyone full access.
func TestInheritOnlyDACLResetsToInheritedACEs(t *testing.T) {
	f := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(f, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Start from an explicit, protected DACL so the reset is observable.
	sd0, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;OW)")
	if err != nil {
		t.Fatal(err)
	}
	d0, _, err := sd0.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, d0, nil); err != nil {
		t.Fatal(err)
	}

	acl, err := inheritOnlyDACL()
	if err != nil || acl == nil {
		t.Fatalf("inheritOnlyDACL() = %v, %v; want a non-nil empty ACL", acl, err)
	}
	if err := windows.SetNamedSecurityInfo(f, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.UNPROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetNamedSecurityInfo(f, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	aces := regexp.MustCompile(`\(([^;]*);([^;]*);`).FindAllStringSubmatch(s, -1)
	if len(aces) == 0 || regexp.MustCompile(`NO_ACCESS_CONTROL|;;;OW\)`).MatchString(s) {
		t.Fatalf("DACL after reset = %s; want only inherited ACEs", s)
	}
	for _, a := range aces {
		if !regexp.MustCompile(`ID`).MatchString(a[2]) {
			t.Errorf("explicit ACE left after reset: %s in %s", a[0], s)
		}
	}
}

// Review I6: commands run by the detached watcher must not pop up consoles.
func TestChildProcessesHaveNoConsoleWindow(t *testing.T) {
	cmd := newCmd("wg.exe", "show")
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.CreationFlags&windows.CREATE_NO_WINDOW == 0 {
		t.Error("child commands must use CREATE_NO_WINDOW")
	}
}

// Review I7: a 32-bit build must still find the 64-bit WireGuard install.
func TestWireGuardDirPrefersNativeProgramFiles(t *testing.T) {
	t.Setenv("ProgramW6432", `C:\Native`)
	t.Setenv("ProgramFiles", `C:\Program Files (x86)`)
	if got := wireguardDir(); got != `C:\Native\WireGuard` {
		t.Errorf("got %s", got)
	}
	t.Setenv("ProgramW6432", "")
	if got := wireguardDir(); got != `C:\Program Files (x86)\WireGuard` {
		t.Errorf("fallback got %s", got)
	}
}
