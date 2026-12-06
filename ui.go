package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"
)

const (
	ruleWidth  = 44
	labelWidth = 16
)

// UI renders the structured terminal output described in the spec (§5.12).
type UI struct {
	out   io.Writer
	in    *bufio.Reader
	color bool // ANSI colors on state words, dim labels
	fancy bool // Unicode markers; false falls back to ASCII
	eof   bool // input is exhausted (interactive mode must stop)
}

func NewUI(out *os.File, in io.Reader) *UI {
	fi, err := out.Stat()
	term := err == nil && fi.Mode()&os.ModeCharDevice != 0
	vt := enableConsole(out)
	u := &UI{out: out, fancy: !term || vt}
	u.color = term && vt && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
	if in != nil {
		u.in = bufio.NewReader(in)
	}
	return u
}

func newTestUI(w io.Writer, in string) *UI {
	return &UI{out: w, in: bufio.NewReader(strings.NewReader(in)), fancy: true}
}

type StepKind int

const (
	StepOK StepKind = iota
	StepFail
	StepWarn
)

func (u *UI) paint(code, s string) string {
	if !u.color {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func pad(s string, w int) string {
	if n := utf8.RuneCountInString(s); n < w {
		return s + strings.Repeat(" ", w-n)
	}
	return s + " "
}

func (u *UI) Header(cmd string) {
	join := "-"
	if u.fancy {
		join = "·"
	}
	fmt.Fprintf(u.out, "\n  %s %s %s\n", u.paint("1", "georotate"), join, cmd)
	u.Rule()
}

func (u *UI) Rule() {
	ch := "-"
	if u.fancy {
		ch = "─"
	}
	fmt.Fprintf(u.out, "  %s\n", u.paint("2", strings.Repeat(ch, ruleWidth)))
}

// Row prints an aligned "label  value   note" line.
func (u *UI) Row(label, value, note string) {
	line := "  " + u.paint("2", pad(label, labelWidth)) + value
	if note != "" {
		line += "   " + u.paint("2", note)
	}
	fmt.Fprintln(u.out, line)
}

func (u *UI) marker(k StepKind) string {
	switch {
	case k == StepOK && u.fancy:
		return u.paint("32", "✓")
	case k == StepOK:
		return u.paint("32", "[ok]")
	case k == StepFail && u.fancy:
		return u.paint("31", "✗")
	case k == StepFail:
		return u.paint("31", "[x]")
	case u.fancy:
		return u.paint("33", "!")
	default:
		return u.paint("33", "[!]")
	}
}

// Step prints one progress line of start/rotate.
func (u *UI) Step(k StepKind, label, value string) {
	fmt.Fprintf(u.out, "  %s %s%s\n", u.marker(k), pad(label, labelWidth-2), value)
}

func (u *UI) Text(lines ...string) {
	for _, l := range lines {
		fmt.Fprintln(u.out, "  "+l)
	}
}

func (u *UI) Warn(msg string)  { fmt.Fprintf(u.out, "  %s %s\n", u.marker(StepWarn), msg) }
func (u *UI) Error(msg string) { fmt.Fprintf(u.out, "  %s %s\n", u.marker(StepFail), msg) }

// State colors a status word: green good, yellow attention, red bad.
func (u *UI) State(word string) string {
	code := ""
	switch word {
	case "Connected", "Pass", "On":
		code = "32"
	case "Degraded", "Paused", "Connecting", "Blocked", "Stopped":
		code = "33"
	case "Disconnected", "LEAK", "Failed", "Off":
		code = "31"
	}
	if code == "" {
		return word
	}
	if u.fancy {
		return u.paint(code, "● "+word)
	}
	return u.paint(code, word)
}

func (u *UI) readLine() (string, bool) {
	if u.in == nil {
		return "", false
	}
	s, err := u.in.ReadString('\n')
	if err != nil && s == "" {
		u.eof = true
		return "", false
	}
	return strings.TrimSpace(s), true
}

// Ask prompts for a value; empty input or EOF returns def.
func (u *UI) Ask(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(u.out, "  %s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(u.out, "  %s: ", prompt)
	}
	s, ok := u.readLine()
	if !ok || s == "" {
		return def
	}
	return s
}

type MenuItem struct{ Key, Label, Hint string }

// Menu prints a numbered choice and returns the chosen index (def on empty/EOF).
func (u *UI) Menu(title string, items []MenuItem, def int) int {
	w := 0
	for _, it := range items {
		w = max(w, utf8.RuneCountInString(it.Label))
	}
	fmt.Fprintf(u.out, "\n  %s\n", title)
	for _, it := range items {
		fmt.Fprintf(u.out, "    %s  %s%s\n", u.paint("1", it.Key), pad(it.Label, w+2), u.paint("2", it.Hint))
	}
	for {
		fmt.Fprintf(u.out, "  Select [%s]: ", items[def].Key)
		s, ok := u.readLine()
		if !ok || s == "" {
			return def
		}
		for i, it := range items {
			if strings.EqualFold(s, it.Key) || strings.EqualFold(s, it.Label) {
				return i
			}
		}
		u.Warn(fmt.Sprintf("choose %s-%s", items[0].Key, items[len(items)-1].Key))
	}
}

// clean strips control characters from remote text before it is printed, so
// a hostile server cannot inject terminal escape sequences or fake lines.
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return -1
		}
		return r
	}, s)
}
