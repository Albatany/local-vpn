// Command georotate routes all traffic through a Mullvad WireGuard exit node
// chosen at random inside a geographic radius, on a schedule you control.
package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"time"
)

var version = "dev"

type app struct {
	ui   *UI
	dir  string
	dry  bool
	tty  bool
	plat Platform
	tun  *Tunnel
	chk  Checker
	http *http.Client
	now  func() time.Time
	goos string
	ping func(ip string) (int, error)
}

func main() {
	os.Exit(run(os.Args[1:], newApp(os.Stdout, os.Stdin)))
}

func newApp(out *os.File, in io.Reader) *app {
	fi, err := os.Stdin.Stat()
	a := &app{
		ui: NewUI(out, in), dir: DataDir(), plat: host, chk: NewChecker(),
		http: &http.Client{Timeout: 20 * time.Second}, now: time.Now, goos: runtime.GOOS,
		tty:  err == nil && fi.Mode()&os.ModeCharDevice != 0,
		ping: func(ip string) (int, error) { return Ping(ip, time.Second) },
	}
	a.tun = &Tunnel{Run: execRunner, WG: host.WGPath(), Now: time.Now, Sleep: time.Sleep,
		Trigger: TriggerDNS, HandshakeTimeout: 10 * time.Second}
	return a
}

// usageError means bad input: exit code 2, nothing was changed.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// exitError carries a specific exit code; an empty msg means already reported.
type exitError struct {
	code int
	msg  string
}

func (e exitError) Error() string { return e.msg }

func run(args []string, a *app) int {
	if len(args) == 0 {
		if a.tty {
			return interactive(a)
		}
		printHelp(a.ui.out)
		return 0
	}
	commands := map[string]func(*app, []string) error{
		"start": cmdStart, "rotate": cmdRotate, "status": cmdStatus, "nodes": cmdNodes,
		"config": cmdConfig, "verify": cmdVerify, "stop": cmdStop, "restore": cmdRestore, "doctor": cmdDoctor,
		"pause": cmdPause, "resume": cmdResume,
	}
	var err error
	switch cmd := args[0]; cmd {
	case "__watch":
		return runWatcher(a)
	case "help", "-h", "--help":
		printHelp(a.ui.out)
	case "version", "--version":
		fmt.Fprintln(a.ui.out, "georotate", version)
	default:
		f, ok := commands[cmd]
		if !ok {
			err = usageError{fmt.Sprintf("unknown command %q", cmd)}
			break
		}
		err = f(a, args[1:])
	}
	var ue usageError
	var ee exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ue):
		a.ui.Error(ue.msg)
		a.ui.Text("Run georotate --help for usage.")
		return 2
	case errors.As(err, &ee):
		if ee.msg != "" {
			a.ui.Error(ee.msg)
		}
		return ee.code
	default:
		a.ui.Error(err.Error())
		return 1
	}
}

func printHelp(w io.Writer) {
	fmt.Fprint(w, `
  georotate - geographic IP rotation over WireGuard (Proton VPN Free or Mullvad)

  Usage: georotate <command> [flags]

  Connect
    start      Connect to a random exit node inside the radius
               georotate start --mode session --center "Jambi" --radius 500
    rotate     Change to another exit node now
    stop       End the session and restore your normal connection
    restore    Stop, remove leftovers, and return the network to normal

  Auto mode
    pause      Pause automatic rotation (the current IP is kept)
    resume     Resume automatic rotation   georotate resume --interval 10m

  Inspect
    status     Show the session and the last verified exit
    verify     Live check of IPv4, IPv6 and DNS leaks
    nodes      List exit nodes inside a radius   georotate nodes --radius 1000
    doctor     Check requirements and leftovers

  Setup
    config     show | import [--dry-run] [--city X] <file|zip|folder>... | pool clear | set <key> <value>
               georotate config import mullvad_wireguard_windows_sg_sin.zip
               georotate config import C:\Users\you\Downloads\proton   (Proton VPN Free, free)

  Start flags
    --mode session|manual|auto|custom   (default session)
    --center auto|initial|"City[, CC]"|"lat,lon"
    --radius KM          --interval 5m (auto, minimum 30s)
    --prefer random|latency             --max-latency MS
    --failover same|next                --kill-switch on|off
    --allow-lan          --persist session|reboot
    --port N             --provider auto|mullvad|pool   --dry-run

  Run without arguments in a terminal for the interactive menu.
  Network-changing commands need an elevated terminal (Windows) or sudo (Linux).
`)
}
