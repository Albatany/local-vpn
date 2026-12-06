package main

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var modeItems = []MenuItem{
	{"1", "Session", "change once, keep until you stop (default)"},
	{"2", "Manual", "change only when you run rotate"},
	{"3", "Auto", "change every interval"},
	{"4", "Custom", "set every option"},
}

// wizard asks for connection settings. full (custom mode) also asks for
// selection, failover, kill switch, LAN and persistence.
func wizard(u *UI, base Settings, goos string, full bool) (Settings, error) {
	s := base
	defMode := 0
	for i, it := range modeItems[:3] {
		if strings.EqualFold(it.Label, base.Mode) {
			defMode = i
		}
	}
	switch modeItems[u.Menu("Mode", modeItems, defMode)].Label {
	case "Session":
		s.Mode = "session"
	case "Manual":
		s.Mode = "manual"
	case "Auto":
		s.Mode = "auto"
	case "Custom":
		full = true
		rot := []MenuItem{{"1", "Session", "no automatic rotation"}, {"2", "Manual", "rotate when you ask"}, {"3", "Auto", "rotate on an interval"}}
		s.Mode = strings.ToLower(rot[u.Menu("Rotation", rot, 0)].Label)
	}
	s.Center = askValid(u, "Center (auto, initial, city, or lat,lon)", base.Center, func(v string) error {
		if v == "auto" || v == "initial" {
			return nil
		}
		if _, ok, err := ParseCoords(v); ok {
			return err
		}
		_, err := LookupCity(v)
		return err
	})
	radius := askValid(u, "Radius in km", strconv.FormatFloat(base.RadiusKM, 'f', -1, 64), func(v string) error { _, err := ParseRadius(v); return err })
	s.RadiusKM, _ = ParseRadius(radius)
	if s.Mode == "auto" {
		def := "5m"
		if base.Interval.Duration >= MinInterval {
			def = shortDur(base.Interval.Duration)
		}
		iv := askValid(u, "Rotation interval (minimum 30s, 5m or more recommended)", def, func(v string) error { _, err := ParseInterval(v); return err })
		d, _ := ParseInterval(iv)
		s.Interval = Duration{d}
	}
	if !full {
		return s, s.Validate(goos)
	}
	s.Prefer = askValid(u, "Exit node choice: random or latency", base.Prefer, oneOfErr("random", "latency"))
	ml := askValid(u, "Maximum latency in ms (0 = no limit)", strconv.Itoa(base.MaxLatencyMS), func(v string) error {
		if n, err := strconv.Atoi(v); err != nil || n < 0 {
			return fmt.Errorf("enter a whole number of 0 or more")
		}
		return nil
	})
	s.MaxLatencyMS, _ = strconv.Atoi(ml)
	s.Failover = askValid(u, "If the exit node fails: same (wait for it) or next (switch)", s.EffectiveFailover(), oneOfErr("same", "next"))
	s.KillSwitch = true
	if ks := askValid(u, "Kill switch: on or off", onOffLower(base.KillSwitch), oneOfErr("on", "off")); ks == "off" {
		u.Warn("With the kill switch off, your real IP is exposed whenever the tunnel stops.")
		if yes(u.Ask("Turn the kill switch off anyway? (y/N)", "n")) {
			s.KillSwitch = false
		}
	}
	s.AllowLAN = false
	if yes(u.Ask("Allow access to local network devices? (y/N)", "n")) {
		if goos == "windows" && s.KillSwitch {
			u.Warn("On Windows, LAN access needs the kill switch off; LAN stays blocked.")
		} else {
			s.AllowLAN = true
		}
	}
	s.Persist = "session"
	if yes(u.Ask("Keep the connection after a reboot? (y/N)", "n")) {
		s.Persist = "reboot"
	}
	return s, s.Validate(goos)
}

// askValid re-asks until check passes, showing the validation message.
func askValid(u *UI, prompt, def string, check func(string) error) string {
	for {
		v := u.Ask(prompt, def)
		err := check(v)
		if err == nil || u.eof {
			if err != nil {
				return def
			}
			return v
		}
		u.Warn(err.Error())
	}
}

func oneOfErr(opts ...string) func(string) error {
	return func(v string) error {
		for _, o := range opts {
			if v == o {
				return nil
			}
		}
		return fmt.Errorf("choose one of: %s", strings.Join(opts, ", "))
	}
}

func onOffLower(b bool) string { return strings.ToLower(onOff(b)) }

func yes(s string) bool { return strings.EqualFold(s, "y") || strings.EqualFold(s, "yes") }

// interactive is the menu shown when georotate runs in a terminal without arguments.
func interactive(a *app) int {
	for {
		st, _ := LoadState(a.dir)
		_, running, _ := a.plat.State()
		connected := st.Active && running
		a.ui.Header("menu")
		if connected {
			a.ui.Row("Status", a.ui.State("Connected"), fmt.Sprintf("%s · %s · %s", title(st.Settings.Mode), st.RelayCity, st.ExitIP))
		} else {
			a.ui.Row("Status", a.ui.State("Disconnected"), "")
		}
		a.ui.Rule()
		items := []MenuItem{{"1", "Start", "connect inside a radius"}, {"2", "Status", ""}, {"3", "Nodes", "list exit nodes"}, {"4", "Doctor", "check requirements"}, {"5", "Quit", ""}}
		if connected {
			items = []MenuItem{{"1", "Rotate", "change exit node now"}, {"2", "Status", ""}, {"3", "Verify", "check for leaks"}, {"4", "Stop", "end the session"}, {"5", "Quit", ""}}
		}
		choice := items[a.ui.Menu("What do you want to do?", items, 1)].Label
		if a.ui.eof {
			return 0
		}
		var err error
		switch choice {
		case "Start":
			cfg, _ := LoadConfig(a.dir)
			var s Settings
			if s, err = wizard(a.ui, cfg.Defaults, a.goos, false); err == nil && !a.ui.eof {
				err = a.startWith(s, cfg)
			}
		case "Rotate":
			err = cmdRotate(a, nil)
		case "Status":
			err = cmdStatus(a, nil)
		case "Nodes":
			err = cmdNodes(a, nil)
		case "Verify":
			err = cmdVerify(a, nil)
		case "Doctor":
			err = cmdDoctor(a, nil)
		case "Stop":
			err = cmdStop(a, nil)
		case "Quit":
			return 0
		}
		var ee exitError
		if err != nil && !(errors.As(err, &ee) && ee.msg == "") {
			a.ui.Error(err.Error())
		}
		if a.ui.Ask("Press Enter to return to the menu", ""); a.ui.eof {
			return 0
		}
	}
}
