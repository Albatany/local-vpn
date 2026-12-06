package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "WireGuardTunnel$" + TunnelName

// Only SYSTEM and Administrators may read the secret directory (inherited by files).
const secretSDDL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"

func wireguardDir() string { return filepath.Join(os.Getenv("ProgramFiles"), "WireGuard") }
func wireguardExe() string { return filepath.Join(wireguardDir(), "wireguard.exe") }

var host = Platform{
	Up:              winUp,
	Down:            winDown,
	State:           winState,
	Elevated:        func() bool { return windows.GetCurrentProcessToken().IsElevated() },
	Spawn:           winSpawn,
	Uplink:          winUplink,
	Sweep:           winSweep,
	WGPath:          func() string { return filepath.Join(wireguardDir(), "wg.exe") },
	ConfPath:        func() string { return filepath.Join(DataDir(), "secret", TunnelName+".conf") },
	SecretDir:       func() string { return filepath.Join(DataDir(), "secret") },
	EnsureSecretDir: winEnsureSecretDir,
	Doctor:          winDoctor,
}

func winEnsureSecretDir() error {
	dir := filepath.Join(DataDir(), "secret")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(secretSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func winUp(run Runner, conf, persist string) error {
	if _, err := run(wireguardExe(), "/installtunnelservice", conf); err != nil {
		return err
	}
	if persist == "session" {
		// Manual start: the session ends at shutdown instead of returning at boot.
		if err := setManualStart(); err != nil {
			return fmt.Errorf("tunnel is up, but setting session persistence failed: %w", err)
		}
	}
	return waitService(func(installed, running bool) bool { return running })
}

func setManualStart() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return err
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return err
	}
	c.StartType = mgr.StartManual
	return s.UpdateConfig(c)
}

func winDown(run Runner) error {
	installed, _, err := winState()
	if err != nil || !installed {
		return err
	}
	if _, err := run(wireguardExe(), "/uninstalltunnelservice", TunnelName); err != nil {
		return err
	}
	return waitService(func(installed, running bool) bool { return !installed })
}

func waitService(done func(installed, running bool) bool) error {
	deadline := time.Now().Add(15 * time.Second)
	for {
		installed, running, err := winState()
		if err == nil && done(installed, running) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for the WireGuard tunnel service")
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// winState queries the tunnel service with minimal rights so it works unelevated.
func winState() (installed, running bool, err error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return false, false, err
	}
	defer windows.CloseServiceHandle(scm)
	name, _ := windows.UTF16PtrFromString(serviceName)
	h, err := windows.OpenService(scm, name, windows.SERVICE_QUERY_STATUS)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	defer windows.CloseServiceHandle(h)
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(h, &st); err != nil {
		return true, false, err
	}
	return true, st.CurrentState == windows.SERVICE_RUNNING, nil
}

func winSpawn(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP, HideWindow: true}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// winUplink finds the physical adapter carrying the default route.
func winUplink() (string, string) {
	size := uint32(15 << 10)
	for i := 0; i < 3; i++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, windows.GAA_FLAG_INCLUDE_GATEWAYS, 0, first, &size)
		if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
			continue
		}
		if err != nil {
			return "", "Unknown"
		}
		for a := first; a != nil; a = a.Next {
			name := windows.UTF16PtrToString(a.FriendlyName)
			if name == TunnelName || a.OperStatus != windows.IfOperStatusUp || a.FirstGatewayAddress == nil {
				continue
			}
			switch a.IfType {
			case windows.IF_TYPE_ETHERNET_CSMACD:
				return name, "Ethernet"
			case windows.IF_TYPE_IEEE80211:
				return name, "Wi-Fi"
			default:
				return name, "Other"
			}
		}
		return "", "None"
	}
	return "", "Unknown"
}

func winSweep(run Runner) ([]string, error) {
	installed, _, err := winState()
	if err != nil || !installed {
		return nil, err
	}
	if err := winDown(run); err != nil {
		return nil, err
	}
	return []string{"WireGuard tunnel service " + serviceName}, nil
}

func winDoctor() []Check {
	var cs []Check
	out, err := exec.Command(filepath.Join(wireguardDir(), "wg.exe"), "--version").CombinedOutput()
	cs = append(cs, Check{Name: "WireGuard for Windows", OK: err == nil && fileExists(wireguardExe()),
		Detail: strings.TrimSpace(string(out)), Fix: "install the official MSI from https://www.wireguard.com/install/"})
	cs = append(cs, Check{Name: "Elevated terminal", OK: windows.GetCurrentProcessToken().IsElevated(),
		Fix: "open Terminal with \"Run as administrator\" for start, rotate, stop and restore"})
	dir := filepath.Join(DataDir(), "secret")
	if fileExists(dir) {
		sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		ok := err == nil
		if ok {
			s := sd.String()
			ok = !strings.Contains(s, ";;;BU)") && !strings.Contains(s, ";;;WD)") && !strings.Contains(s, ";;;AU)")
		}
		cs = append(cs, Check{Name: "Secret directory ACL", OK: ok, Detail: "SYSTEM and Administrators only",
			Fix: "run an elevated georotate config import again to reset it"})
	}
	return cs
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
