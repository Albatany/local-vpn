package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestStatusLayout(t *testing.T) {
	var b bytes.Buffer
	u := newTestUI(&b, "")
	u.Header("status")
	u.Row("Status", u.State("Connected"), "")
	u.Row("Public IP", "138.199.60.41", "verified 2m ago")
	u.Rule()
	want := "\n  georotate · status\n  " + strings.Repeat("─", 44) + "\n" +
		"  Status          ● Connected\n" +
		"  Public IP       138.199.60.41   verified 2m ago\n" +
		"  " + strings.Repeat("─", 44) + "\n"
	if b.String() != want {
		t.Errorf("got:\n%q\nwant:\n%q", b.String(), want)
	}
}

func TestStepMarkersAndClean(t *testing.T) {
	var b bytes.Buffer
	u := newTestUI(&b, "")
	u.fancy = false
	u.Step(StepOK, "Tunnel", "up")
	u.Step(StepFail, "Handshake", "timeout")
	if !strings.Contains(b.String(), "[ok] Tunnel") || !strings.Contains(b.String(), "[x] Handshake") {
		t.Errorf("ascii markers: %q", b.String())
	}
	if got := clean("Evil\x1b[31mCorp\n\r\x07"); got != "Evil[31mCorp" {
		t.Errorf("clean %q", got)
	}
}

func TestMenu(t *testing.T) {
	var b bytes.Buffer
	items := []MenuItem{{"1", "Session", ""}, {"2", "Manual", ""}, {"3", "Auto", ""}}
	if got := newTestUI(&b, "\n").Menu("Mode", items, 0); got != 0 {
		t.Errorf("default %d", got)
	}
	if got := newTestUI(&b, "9\n3\n").Menu("Mode", items, 0); got != 2 {
		t.Errorf("retry then 3 -> %d", got)
	}
}
