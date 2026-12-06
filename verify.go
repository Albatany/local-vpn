package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

const CheckBase = "https://am.i.mullvad.net"

// IPInfo is am.i.mullvad.net's view of the connection.
type IPInfo struct {
	IP           string  `json:"ip"`
	City         string  `json:"city"`
	Country      string  `json:"country"`
	Organization string  `json:"organization"`
	Lat          float64 `json:"latitude"`
	Lon          float64 `json:"longitude"`
	MullvadExit  bool    `json:"mullvad_exit_ip"`
}

type CheckConfig struct {
	DNSLeakDomain string `json:"dns_leak_domain"`
	IPv4URL       string `json:"ipv4_url"`
	IPv6URL       string `json:"ipv6_url"`
}

// Resolver is one DNS server that resolved a leak-test name.
type Resolver struct {
	IP           string `json:"ip"`
	Organization string `json:"organization"`
	Country      string `json:"country"`
	MullvadDNS   bool   `json:"mullvad_dns"`
}

// Checker runs the same checks as Mullvad's connection-check page.
type Checker struct {
	Client  *http.Client
	Base    string
	LeakURL func(id, domain string) string
}

func NewChecker() Checker {
	return Checker{
		Client:  &http.Client{Timeout: 10 * time.Second},
		Base:    CheckBase,
		LeakURL: func(id, domain string) string { return "https://" + id + "." + domain },
	}
}

func (c Checker) getJSON(ctx context.Context, url string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(v)
}

// Detect returns the public IP and its approximate location.
func (c Checker) Detect(ctx context.Context) (IPInfo, error) {
	var info IPInfo
	err := c.getJSON(ctx, c.Base+"/json", &info)
	if err == nil && net.ParseIP(info.IP) == nil {
		err = errors.New("location check returned an invalid IP")
	}
	return info, err
}

type Report struct {
	CfgErr    error // the check configuration could not be fetched
	IPv4      *IPInfo
	IPv4Err   error
	IPv6      *IPInfo
	IPv6Err   error
	Resolvers []Resolver
	DNSErr    error
}

// Verify checks the IPv4 exit, IPv6 egress and DNS resolvers (§5.11).
func (c Checker) Verify(ctx context.Context) Report {
	var r Report
	var cfg CheckConfig
	if err := c.getJSON(ctx, c.Base+"/config", &cfg); err != nil {
		cfg = CheckConfig{IPv4URL: c.Base}
		r.CfgErr, r.IPv6Err, r.DNSErr = err, err, err
	}
	// Like Mullvad's check page, every request runs concurrently: total time is
	// the slowest check (often the IPv6 timeout), not the sum of all of them.
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var v4 IPInfo
		if r.IPv4Err = c.getJSON(ctx, cfg.IPv4URL+"/json", &v4); r.IPv4Err == nil {
			if ip, err := netip.ParseAddr(v4.IP); err == nil && ip.Is4() {
				r.IPv4 = &v4
			} else {
				r.IPv4Err = errors.New("check service returned an invalid IPv4 address")
			}
		}
	}()
	if cfg.IPv6URL != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx6, cancel := context.WithTimeout(ctx, 5*time.Second)
			defer cancel()
			var v6 IPInfo
			if r.IPv6Err = c.getJSON(ctx6, cfg.IPv6URL+"/json", &v6); r.IPv6Err == nil {
				if ip, err := netip.ParseAddr(v6.IP); err == nil && ip.Is6() {
					r.IPv6 = &v6
				} else {
					r.IPv6Err = errors.New("check service returned an invalid IPv6 address")
				}
			}
		}()
	}
	if cfg.DNSLeakDomain != "" {
		var mu sync.Mutex
		seen := map[string]bool{}
		for i := 0; i < 6; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var batch []Resolver
				err := c.getJSON(ctx, c.LeakURL(randomID(), cfg.DNSLeakDomain), &batch)
				mu.Lock()
				defer mu.Unlock()
				if err != nil {
					r.DNSErr = err
					return
				}
				for _, x := range batch {
					if !seen[x.IP] {
						seen[x.IP] = true
						r.Resolvers = append(r.Resolvers, x)
					}
				}
			}()
		}
	}
	wg.Wait()
	return r
}

func randomID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func (r Report) IPv4Status() string {
	switch {
	case r.IPv4 == nil:
		return "error"
	case r.IPv4.MullvadExit:
		return "pass"
	default:
		return "fail"
	}
}

// IPv6Status: a failed IPv6 request means no IPv6 egress, which is not a leak;
// if the check could not even be set up, IPv6 was not tested ("error").
func (r Report) IPv6Status() string {
	switch {
	case r.CfgErr != nil:
		return "error"
	case r.IPv6 == nil:
		return "blocked"
	case r.IPv6.MullvadExit:
		return "pass"
	default:
		return "leak"
	}
}

func (r Report) DNSStatus() string {
	if len(r.Resolvers) == 0 {
		return "error"
	}
	for _, x := range r.Resolvers {
		if !x.MullvadDNS {
			return "leak"
		}
	}
	return "pass"
}

var pingSeq atomic.Uint32

// Ping sends one ICMP echo and returns the round trip in ms. It needs
// administrator/root rights for the raw socket.
func Ping(ip string, timeout time.Duration) (int, error) {
	dst := net.ParseIP(ip).To4()
	if dst == nil {
		return 0, fmt.Errorf("invalid IPv4 %q", ip)
	}
	c, err := net.ListenPacket("ip4:icmp", "0.0.0.0")
	if err != nil {
		return 0, err
	}
	defer c.Close()
	id, seq := uint16(os.Getpid()), uint16(pingSeq.Add(1))
	msg := []byte{8, 0, 0, 0, byte(id >> 8), byte(id), byte(seq >> 8), byte(seq), 'g', 'e', 'o', 'r'}
	cs := icmpChecksum(msg)
	msg[2], msg[3] = byte(cs>>8), byte(cs)
	start := time.Now()
	if _, err := c.WriteTo(msg, &net.IPAddr{IP: dst}); err != nil {
		return 0, err
	}
	c.SetReadDeadline(start.Add(timeout))
	buf := make([]byte, 1500)
	for {
		n, peer, err := c.ReadFrom(buf)
		if err != nil {
			return 0, err
		}
		if n >= 8 && buf[0] == 0 && peer.String() == dst.String() &&
			uint16(buf[4])<<8|uint16(buf[5]) == id && uint16(buf[6])<<8|uint16(buf[7]) == seq {
			return int(time.Since(start).Milliseconds()), nil
		}
	}
}

// icmpChecksum is the RFC 1071 Internet checksum.
func icmpChecksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// TriggerDNS sends one tiny DNS query to the in-tunnel gateway. Any packet
// routed to the new peer makes WireGuard start the handshake; no reply needed.
func TriggerDNS(gateway string) error { return triggerDNSAddr(net.JoinHostPort(gateway, "53")) }

func triggerDNSAddr(addr string) error {
	conn, err := net.DialTimeout("udp", addr, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	// Header (id "gr", RD flag, 1 question) + root name + QTYPE NS + QCLASS IN.
	q := []byte{0x67, 0x72, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1}
	_, err = conn.Write(q)
	return err
}

// PoolStatuses judges a pool session (design §5.6). pass needs a positive
// match with the session exit; leak needs a match with the HMAC baseline of
// the real connection (real is nil when the baseline key is unreadable);
// everything else is "unverified", never a pass by elimination.
func PoolStatuses(r Report, exitIP, exitOrg string, real func(string) bool) (ipv4, ipv6, dns string) {
	isReal := func(v string) bool { return real != nil && v != "" && real(v) }
	switch {
	case r.IPv4 == nil:
		ipv4 = "error"
	case exitIP != "" && r.IPv4.IP == exitIP:
		ipv4 = "pass"
	case isReal(r.IPv4.IP):
		ipv4 = "leak"
	default:
		ipv4 = "unverified"
	}
	switch {
	case r.CfgErr != nil:
		ipv6 = "error"
	case r.IPv6 == nil:
		ipv6 = "blocked"
	case isReal(r.IPv6.IP) || isReal(clean(r.IPv6.Organization)):
		ipv6 = "leak"
	case exitOrg != "" && clean(r.IPv6.Organization) == exitOrg:
		ipv6 = "pass"
	default:
		ipv6 = "unverified"
	}
	if len(r.Resolvers) == 0 {
		return ipv4, ipv6, "error"
	}
	dns = "pass"
	for _, x := range r.Resolvers {
		org := clean(x.Organization)
		if isReal(org) {
			return ipv4, ipv6, "leak"
		}
		if exitOrg == "" || org != exitOrg {
			dns = "unverified"
		}
	}
	return ipv4, ipv6, dns
}
