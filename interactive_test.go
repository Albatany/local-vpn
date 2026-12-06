package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestWizardBasic(t *testing.T) {
	var b bytes.Buffer
	u := newTestUI(&b, "3\nJambi\n1.000\n1000\n5m\n") // auto, city, ambiguous radius re-asked, then 1000, 5m
	s, err := wizard(u, DefaultSettings(), "windows", false)
	if err != nil || s.Mode != "auto" || s.Center != "Jambi" || s.RadiusKM != 1000 || s.Interval.Duration != 5*time.Minute {
		t.Fatalf("%+v %v", s, err)
	}
	if !strings.Contains(b.String(), "write 1000") {
		t.Error("ambiguity hint not shown")
	}
}

func TestWizardKillSwitchOffNeedsConfirmation(t *testing.T) {
	var b bytes.Buffer
	// mode 1, center/radius/prefer/max latency/failover defaults, kill switch "off", confirm "n", allow LAN and persist defaults
	u := newTestUI(&b, "1\n\n\n\n\n\noff\nn\n\n\n")
	s, err := wizard(u, DefaultSettings(), "linux", true)
	if err != nil || !s.KillSwitch || !strings.Contains(b.String(), "real IP") {
		t.Errorf("%+v %v %q", s, err, b.String())
	}
}

func TestInteractiveQuitsOnEOF(t *testing.T) {
	a, _, _ := newTestApp(t, true)
	done := make(chan int, 1)
	go func() { done <- interactive(a) }()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("interactive loops forever on EOF")
	}
}
