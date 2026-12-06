package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const TunnelName = "georotate"

// Identity is the device part of a Mullvad WireGuard config. One key and its
// tunnel address are valid on every Mullvad relay.
type Identity struct {
	PrivateKey string
	Address    string // comma-separated prefixes
}

type TunnelSpec struct {
	ID         Identity
	DNS        string
	Peer       Relay
	Port       int
	KillSwitch bool
	AllowLAN   bool
	GOOS       string
}

// Directives georotate regenerates itself; they are replaced, not "dropped".
var regenerated = map[string]bool{"dns": true, "allowedips": true, "endpoint": true, "persistentkeepalive": true, "mtu": true, "listenport": true}

type confEntry struct{ section, key, value string }

func parseConf(data []byte) ([]confEntry, error) {
	var out []confEntry
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected Key = Value", n)
		}
		out = append(out, confEntry{section, strings.TrimSpace(k), strings.TrimSpace(v)})
	}
	return out, sc.Err()
}

// ParseMullvadConf keeps only the device key and address from a config the
// user downloaded from Mullvad. Scripts (PostUp etc.) are never kept, so an
// imported file can never execute anything.
func ParseMullvadConf(data []byte, isMullvadKey func(string) bool) (Identity, []string, error) {
	entries, err := parseConf(data)
	if err != nil {
		return Identity{}, nil, err
	}
	var id Identity
	var addrs, dropped []string
	peerOK := false
	for _, e := range entries {
		switch lk := strings.ToLower(e.key); {
		case e.section == "interface" && lk == "privatekey":
			id.PrivateKey = e.value
		case e.section == "interface" && lk == "address":
			for _, a := range strings.Split(e.value, ",") {
				p, err := netip.ParsePrefix(strings.TrimSpace(a))
				if err != nil {
					return Identity{}, nil, fmt.Errorf("invalid Address %q", strings.TrimSpace(a))
				}
				addrs = append(addrs, p.String())
			}
		case e.section == "peer" && lk == "publickey":
			if isMullvadKey(e.value) {
				peerOK = true
			}
		case !regenerated[lk]:
			dropped = append(dropped, e.key)
		}
	}
	if !validKey(id.PrivateKey) {
		return Identity{}, nil, errors.New("config has no valid PrivateKey")
	}
	if len(addrs) == 0 {
		return Identity{}, nil, errors.New("config has no Address")
	}
	if !peerOK {
		return Identity{}, nil, errors.New("config peer is not a known Mullvad relay; download a WireGuard config from your Mullvad account")
	}
	id.Address = strings.Join(addrs, ",")
	return id, dropped, nil
}

// AllowedIPs returns the peer routes. On Windows a /0 route switches on
// WireGuard's built-in kill switch; the /1 halves route everything without it.
func AllowedIPs(killSwitch bool, goos string) string {
	if goos == "windows" && !killSwitch {
		return "0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1"
	}
	return "0.0.0.0/0, ::/0"
}

// Mullvad's documented wg-quick kill switch, tagged so restore can find leftovers.
const killRule = "OUTPUT ! -o %i -m mark ! --mark $(wg show %i fwmark) -m addrtype ! --dst-type LOCAL -m comment --comment georotate -j REJECT"

var (
	lan4 = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"}
	lan6 = []string{"fe80::/10", "ff00::/8"}
)

// RenderConf writes the tunnel config. All values come from validated sources.
func RenderConf(s TunnelSpec) string {
	var b strings.Builder
	b.WriteString(RenderIdentity(s.ID))
	fmt.Fprintf(&b, "DNS = %s\n", s.DNS)
	if s.GOOS == "linux" && s.KillSwitch {
		for _, ipt := range []string{"iptables", "ip6tables"} {
			fmt.Fprintf(&b, "PostUp = %s -I %s\n", ipt, killRule)
		}
		if s.AllowLAN {
			// -I prepends, so these ACCEPTs are evaluated before the REJECT above.
			for _, n := range lan4 {
				fmt.Fprintf(&b, "PostUp = iptables -I OUTPUT -m comment --comment georotate -d %s -j ACCEPT\n", n)
			}
			for _, n := range lan6 {
				fmt.Fprintf(&b, "PostUp = ip6tables -I OUTPUT -m comment --comment georotate -d %s -j ACCEPT\n", n)
			}
			for _, n := range lan4 {
				fmt.Fprintf(&b, "PreDown = iptables -D OUTPUT -m comment --comment georotate -d %s -j ACCEPT || true\n", n)
			}
			for _, n := range lan6 {
				fmt.Fprintf(&b, "PreDown = ip6tables -D OUTPUT -m comment --comment georotate -d %s -j ACCEPT || true\n", n)
			}
		}
		// "|| true": wg-quick runs hooks under set -e, so a rule another tool
		// already removed would otherwise abort "down" and strand the tunnel.
		for _, ipt := range []string{"iptables", "ip6tables"} {
			fmt.Fprintf(&b, "PreDown = %s -D %s || true\n", ipt, killRule)
		}
	}
	fmt.Fprintf(&b, "\n[Peer]\nPublicKey = %s\nEndpoint = %s:%d\nAllowedIPs = %s\nPersistentKeepalive = 25\n",
		s.Peer.PublicKey, s.Peer.IPv4, s.Port, AllowedIPs(s.KillSwitch, s.GOOS))
	return b.String()
}

// RenderIdentity writes the stored identity file (an [Interface] section only).
func RenderIdentity(id Identity) string {
	return fmt.Sprintf("[Interface]\nPrivateKey = %s\nAddress = %s\n", id.PrivateKey, id.Address)
}

// ReadIdentity parses an identity file written by RenderIdentity.
func ReadIdentity(data []byte) (Identity, error) {
	entries, err := parseConf(data)
	if err != nil {
		return Identity{}, err
	}
	var id Identity
	for _, e := range entries {
		switch strings.ToLower(e.key) {
		case "privatekey":
			id.PrivateKey = e.value
		case "address":
			id.Address = e.value
		}
	}
	if !validKey(id.PrivateKey) || id.Address == "" {
		return Identity{}, errors.New("identity file is incomplete; run: georotate config import <file.conf>")
	}
	return id, nil
}

var privateKeyLine = regexp.MustCompile(`(?mi)^(\s*PrivateKey\s*=\s*).*$`)

// Redact hides the private key so configs can be shown in dry-runs and logs.
func Redact(conf string) string { return privateKeyLine.ReplaceAllString(conf, "${1}(redacted)") }
