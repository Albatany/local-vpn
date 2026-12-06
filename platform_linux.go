package main

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

const unit = "wg-quick@" + TunnelName

var host = Platform{
	Up:              linuxUp,
	Down:            func(run Runner) error { _, err := run("systemctl", "disable", "--now", unit); return err },
	State:           linuxState,
	Elevated:        func() bool { return os.Geteuid() == 0 },
	Spawn:           linuxSpawn,
	Uplink:          linuxUplink,
	Sweep:           linuxSweep,
	WGPath:          func() string { return "wg" },
	ConfPath:        func() string { return "/etc/wireguard/" + TunnelName + ".conf" },
	SecretDir:       func() string { return filepath.Join(DataDir(), "secret") },
	EnsureSecretDir: linuxEnsureSecretDir,
	EnsureDataDir:   func() error { return os.MkdirAll(DataDir(), 0o755) },
	Doctor:          linuxDoctor,
}

func linuxEnsureSecretDir() error {
	for _, d := range []string{filepath.Join(DataDir(), "secret"), "/etc/wireguard"} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func linuxUp(run Runner, _ /*conf at ConfPath*/, persist string) error {
	if persist == "reboot" {
		_, err := run("systemctl", "enable", "--now", unit)
		return err
	}
	_, err := run("systemctl", "start", unit)
	return err
}

func linuxState() (installed, running bool, err error) {
	running = exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil
	enabled := exec.Command("systemctl", "is-enabled", "--quiet", unit).Run() == nil
	return running || enabled, running, nil
}

func linuxSpawn(args ...string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	cmd := exec.Command(exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // survives the terminal closing
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// linuxUplink reads the main-table default route; wg-quick leaves it in place.
func linuxUplink() (string, string) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return "", "Unknown"
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		c := strings.Fields(sc.Text())
		if len(c) > 2 && c[1] == "00000000" && c[0] != TunnelName {
			if _, err := os.Stat("/sys/class/net/" + c[0] + "/wireless"); err == nil {
				return c[0], "Wi-Fi"
			}
			return c[0], "Ethernet"
		}
	}
	return "", "None"
}

// linuxSweep removes georotate-tagged firewall rules and a stale interface.
func linuxSweep(run Runner) ([]string, error) {
	var removed []string
	for _, ipt := range []string{"iptables", "ip6tables"} {
		out, err := run(ipt, "-S", "OUTPUT")
		if err != nil {
			continue
		}
		for _, line := range strings.Split(out, "\n") {
			if !strings.Contains(line, "--comment georotate") {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 2 || f[0] != "-A" {
				continue
			}
			f[0] = "-D"
			if _, err := run(ipt, f...); err == nil {
				removed = append(removed, ipt+" rule: "+strings.Join(f[1:], " "))
			}
		}
	}
	_, running, _ := linuxState()
	if _, err := os.Stat("/sys/class/net/" + TunnelName); err == nil && !running {
		if _, err := run("ip", "link", "delete", TunnelName); err == nil {
			removed = append(removed, "network interface "+TunnelName)
		}
	}
	if !running {
		removed = append(removed, sweepPolicyRules(run)...)
	}
	return removed, nil
}

func linuxDoctor() []Check {
	has := func(bin string) bool { _, err := exec.LookPath(bin); return err == nil }
	resolved := exec.Command("systemctl", "is-active", "--quiet", "systemd-resolved").Run() == nil
	return []Check{
		{Name: "wireguard-tools (wg, wg-quick)", OK: has("wg") && has("wg-quick"), Fix: "sudo apt install wireguard-tools"},
		{Name: "systemd", OK: has("systemctl"), Fix: "georotate needs systemd to keep the tunnel running"},
		{Name: "iptables / ip6tables", OK: has("iptables") && has("ip6tables"), Fix: "sudo apt install iptables"},
		{Name: "DNS manager (resolvconf)", OK: has("resolvconf") || resolved, Detail: map[bool]string{true: "systemd-resolved", false: "resolvconf"}[resolved],
			Fix: "sudo apt install openresolv   (or use systemd-resolved)"},
		{Name: "Running as root", OK: os.Geteuid() == 0, Fix: "use sudo for start, rotate, stop and restore"},
	}
}
