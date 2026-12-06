package main

import (
	"fmt"
	"regexp"
	"strings"
)

var wgFwmarkRule = regexp.MustCompile(`not from all fwmark 0x[0-9a-f]+ lookup (\d+)`)

// sweepPolicyRules removes wg-quick policy-routing rules left behind when a
// tunnel went down with no /0 peer (wg-quick only deletes them while one
// exists). A rule is dead when its routing table is empty; a live tunnel's
// table has routes and its rules are kept. The shared suppress_prefixlength
// rule goes only when this family had dead rules and no live one remains.
func sweepPolicyRules(run Runner) []string {
	var removed []string
	for _, fam := range []string{"-4", "-6"} {
		out, err := run("ip", fam, "rule", "show")
		if err != nil {
			continue
		}
		live, dead := 0, 0
		for _, m := range wgFwmarkRule.FindAllStringSubmatch(out, -1) {
			routes, err := run("ip", fam, "route", "show", "table", m[1])
			if err != nil || strings.TrimSpace(routes) != "" {
				live++
				continue
			}
			if _, err := run("ip", fam, "rule", "delete", "table", m[1]); err == nil {
				dead++
				removed = append(removed, fmt.Sprintf("ip %s rule for empty table %s", fam, m[1]))
			}
		}
		if dead > 0 && live == 0 && strings.Contains(out, "lookup main suppress_prefixlength 0") {
			if _, err := run("ip", fam, "rule", "delete", "table", "main", "suppress_prefixlength", "0"); err == nil {
				removed = append(removed, "ip "+fam+" rule suppress_prefixlength 0")
			}
		}
	}
	return removed
}
