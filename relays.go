package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"time"
)

const (
	RelaysURL     = "https://api.mullvad.net/app/v1/relays"
	relayMaxAge   = 24 * time.Hour
	relayMaxBytes = 8 << 20
)

// Relay is one validated Mullvad WireGuard exit node.
type Relay struct {
	Hostname  string `json:"hostname"`
	Location  string `json:"location"`
	City      string `json:"city"`
	Country   string `json:"country"`
	PublicKey string `json:"public_key"`
	IPv4      string `json:"ipv4"`
	Point     Point  `json:"point"`
	Active    bool   `json:"active"`
	Port      int    `json:"port,omitempty"` // pool entries; 0 = the port setting (Mullvad)
}

// RelayList is the validated relay list; it is also the on-disk cache format.
type RelayList struct {
	Relays  []Relay   `json:"relays"`
	Ports   [][2]int  `json:"ports"`
	Gateway string    `json:"gateway"`
	Fetched time.Time `json:"fetched"`
}

// apiRelays mirrors the parts of api.mullvad.net/app/v1/relays we use.
type apiRelays struct {
	Locations map[string]struct {
		Country   string  `json:"country"`
		City      string  `json:"city"`
		Latitude  float64 `json:"latitude"`
		Longitude float64 `json:"longitude"`
	} `json:"locations"`
	Wireguard struct {
		Relays []struct {
			Hostname  string `json:"hostname"`
			Location  string `json:"location"`
			Active    bool   `json:"active"`
			IPv4      string `json:"ipv4_addr_in"`
			PublicKey string `json:"public_key"`
		} `json:"relays"`
		PortRanges  [][2]int `json:"port_ranges"`
		IPv4Gateway string   `json:"ipv4_gateway"`
	} `json:"wireguard"`
}

var hostnameRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// valid checks every field that is written into a config or printed
// (trust boundary for both the API response and the on-disk cache).
func (r Relay) valid() bool {
	ip, err := netip.ParseAddr(r.IPv4)
	return err == nil && ip.Is4() && ip.String() == r.IPv4 && validKey(r.PublicKey) &&
		hostnameRe.MatchString(r.Hostname) && printable(r.City) && printable(r.Country) &&
		r.Point.Lat >= -90 && r.Point.Lat <= 90 && r.Point.Lon >= -180 && r.Point.Lon <= 180
}

// printable rejects empty, overlong or control-character text.
func printable(s string) bool { return s != "" && len(s) <= 64 && clean(s) == s }

// validKey reports whether s is a base64 WireGuard key (32 bytes).
func validKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// ParseRelays decodes and validates the API response. Every field that will
// later be written into a WireGuard config is checked here (trust boundary).
func ParseRelays(r io.Reader) (*RelayList, error) {
	var api apiRelays
	if err := json.NewDecoder(r).Decode(&api); err != nil {
		return nil, fmt.Errorf("relay list: %w", err)
	}
	gw, err := netip.ParseAddr(api.Wireguard.IPv4Gateway)
	if err != nil || !gw.Is4() {
		return nil, fmt.Errorf("relay list: invalid ipv4_gateway %q", api.Wireguard.IPv4Gateway)
	}
	l := &RelayList{Gateway: gw.String()}
	for _, p := range api.Wireguard.PortRanges {
		if p[0] >= 1 && p[1] <= 65535 && p[0] <= p[1] {
			l.Ports = append(l.Ports, p)
		}
	}
	for _, x := range api.Wireguard.Relays {
		loc, ok := api.Locations[x.Location]
		if !ok {
			continue
		}
		r := Relay{Hostname: x.Hostname, Location: x.Location, City: loc.City, Country: loc.Country,
			PublicKey: x.PublicKey, IPv4: x.IPv4, Point: Point{loc.Latitude, loc.Longitude}, Active: x.Active}
		if r.valid() {
			l.Relays = append(l.Relays, r)
		} // else dropped: malformed or unsafe entry
	}
	if len(l.Relays) == 0 {
		return nil, errors.New("relay list: no valid WireGuard relays")
	}
	return l, nil
}

// LoadRelays returns the cached list when it is younger than 24 h (unless
// refresh is set), otherwise fetches it. A failed fetch falls back to any
// cache with a note, so selection keeps working offline or behind a kill switch.
func LoadRelays(ctx context.Context, dir string, refresh bool, client *http.Client, url string) (*RelayList, []string, error) {
	path := filepath.Join(dir, "relays.json")
	cached, cacheErr := readRelayCache(path)
	if cacheErr == nil && !refresh && time.Since(cached.Fetched) < relayMaxAge {
		return cached, nil, nil
	}
	fresh, err := fetchRelays(ctx, client, url)
	if err != nil {
		if cacheErr == nil {
			age := time.Since(cached.Fetched).Round(time.Minute)
			return cached, []string{fmt.Sprintf("relay list refresh failed; using cached list from %s ago", age)}, nil
		}
		return nil, nil, err
	}
	fresh.Fetched = time.Now().UTC()
	// The cache is an optimization: it is only written into an existing data
	// directory (created by an elevated command), never by read-only commands.
	if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
		if data, err := json.Marshal(fresh); err == nil {
			writeAtomic(path, data, 0o644)
		}
	}
	return fresh, nil, nil
}

func fetchRelays(ctx context.Context, client *http.Client, url string) (*RelayList, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch relay list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch relay list: HTTP %d", resp.StatusCode)
	}
	return ParseRelays(io.LimitReader(resp.Body, relayMaxBytes))
}

func readRelayCache(path string) (*RelayList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var l RelayList
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, errors.New("relay cache unreadable")
	}
	// Re-validate: the cache file is not trusted more than the API.
	l.Relays = slices.DeleteFunc(l.Relays, func(r Relay) bool { return !r.valid() })
	gw, err := netip.ParseAddr(l.Gateway)
	if len(l.Relays) == 0 || err != nil || !gw.Is4() {
		return nil, errors.New("relay cache unreadable")
	}
	return &l, nil
}

func (l *RelayList) ByKey(pub string) (Relay, bool) {
	for _, r := range l.Relays {
		if r.PublicKey == pub {
			return r, true
		}
	}
	return Relay{}, false
}

func (l *RelayList) ByHost(h string) (Relay, bool) {
	for _, r := range l.Relays {
		if r.Hostname == h {
			return r, true
		}
	}
	return Relay{}, false
}

// PortAllowed reports whether Mullvad accepts WireGuard on UDP port p.
func (l *RelayList) PortAllowed(p int) bool {
	for _, r := range l.Ports {
		if p >= r[0] && p <= r[1] {
			return true
		}
	}
	return false
}

// writeAtomic replaces path with data via a synced temp file and rename, so a
// crash never leaves a half-written state or config file behind.
func writeAtomic(path string, data []byte, perm os.FileMode) error {
	// CreateTemp opens a new, randomly named file exclusively, so a file
	// planted next to the target can never be reused.
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	if err := f.Chmod(perm); err != nil && runtime.GOOS != "windows" {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}
