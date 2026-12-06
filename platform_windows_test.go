package main

import (
	"testing"

	"golang.org/x/sys/windows"
)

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
