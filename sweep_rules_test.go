package main

import (
	"slices"
	"strings"
	"testing"
)

// Found on the real Debian laptop: wg-quick down deletes its policy rules only
// while a peer still has a /0 route, so a tunnel that went down with no peer
// (the kill-switch test; a failed rollback) left them, and restore said
// "none found". Only rules whose table is empty are dead; a live tunnel's
// table has routes and must be kept.
func TestSweepPolicyRulesRemovesOnlyDeadRules(t *testing.T) {
	var calls []string
	routes := map[string]string{"51820": "", "51821": "default dev wg0 scope link"}
	run := func(name string, args ...string) (string, error) {
		j := strings.Join(args, " ")
		calls = append(calls, j)
		switch {
		case j == "-4 rule show":
			return "0:\tfrom all lookup local\n" +
				"32762:\tfrom all lookup main suppress_prefixlength 0\n" +
				"32763:\tnot from all fwmark 0xca6d lookup 51821\n" +
				"32764:\tfrom all lookup main suppress_prefixlength 0\n" +
				"32765:\tnot from all fwmark 0xca6c lookup 51820\n" +
				"32766:\tfrom all lookup main\n", nil
		case j == "-6 rule show":
			return "0:\tfrom all lookup local\n" +
				"32764:\tfrom all lookup main suppress_prefixlength 0\n" +
				"32765:\tnot from all fwmark 0xca6c lookup 51820\n" +
				"32766:\tfrom all lookup main\n", nil
		case strings.Contains(j, " route show table "):
			return routes[args[len(args)-1]], nil
		}
		return "", nil
	}
	removed := sweepPolicyRules(run)
	for _, want := range []string{"-4 rule delete table 51820", "-6 rule delete table 51820", "-6 rule delete table main suppress_prefixlength 0"} {
		if !slices.Contains(calls, want) {
			t.Errorf("missing %q in %v", want, calls)
		}
	}
	for _, never := range []string{"-4 rule delete table 51821", "-4 rule delete table main suppress_prefixlength 0"} {
		if slices.Contains(calls, never) {
			t.Errorf("deleted a live tunnel's rule: %q", never)
		}
	}
	if len(removed) != 3 {
		t.Errorf("removed = %v, want 3 entries", removed)
	}
}
