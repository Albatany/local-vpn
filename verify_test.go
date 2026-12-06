package main

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestVerifyStatuses(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"dns_leak_domain":"leak.test","ipv4_url":"%s/v4","ipv6_url":"%s/v6"}`, srv.URL, srv.URL)
	})
	mux.HandleFunc("/v4/json", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"ip":"138.199.60.41","city":"Singapore","country":"Singapore","mullvad_exit_ip":true}`)
	})
	mux.HandleFunc("/v6/json", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(502) })
	leak := false
	mux.HandleFunc("/dns/", func(w http.ResponseWriter, r *http.Request) {
		extra := ""
		if leak {
			extra = `,{"ip":"203.0.113.9","mullvad_dns":false,"organization":"ISP"}`
		}
		fmt.Fprintf(w, `[{"ip":"10.64.0.1","mullvad_dns":true,"organization":"Mullvad"}%s]`, extra)
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()
	c := Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/dns/" + id }}
	r := c.Verify(context.Background())
	if r.IPv4Status() != "pass" || r.IPv6Status() != "blocked" || r.DNSStatus() != "pass" {
		t.Fatalf("%s %s %s (%v %v %v)", r.IPv4Status(), r.IPv6Status(), r.DNSStatus(), r.IPv4Err, r.IPv6Err, r.DNSErr)
	}
	leak = true
	if r := c.Verify(context.Background()); r.DNSStatus() != "leak" || len(r.Resolvers) != 2 {
		t.Errorf("leak not detected: %+v", r.Resolvers)
	}
}

func TestTriggerDNS(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	_, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	if err := triggerDNSAddr("127.0.0.1:" + port); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || n != 17 {
		t.Errorf("got %d bytes, %v", n, err)
	}
}

func TestICMPChecksumRFC1071(t *testing.T) {
	if got := icmpChecksum([]byte{0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7}); got != 0x220d {
		t.Errorf("checksum %#04x, want 0x220d", got)
	}
	msg := []byte{8, 0, 0x22, 0x0d, 1, 2, 3}
	cs := icmpChecksum([]byte{8, 0, 0, 0, 1, 2, 3})
	msg[2], msg[3] = byte(cs>>8), byte(cs)
	if icmpChecksum(msg) != 0 {
		t.Error("checksum over a message including its checksum must be 0")
	}
}

// TestLiveVerify guards against drift in Mullvad's check API. Opt-in: GEOROTATE_LIVE=1.
func TestLiveVerify(t *testing.T) {
	if os.Getenv("GEOROTATE_LIVE") == "" {
		t.Skip("set GEOROTATE_LIVE=1 to query am.i.mullvad.net")
	}
	r := NewChecker().Verify(context.Background())
	if r.IPv4Status() == "error" || r.DNSStatus() == "error" {
		t.Fatalf("live check failed: ipv4=%v dns=%v", r.IPv4Err, r.DNSErr)
	}
	t.Logf("live: ipv4=%s ipv6=%s dns=%s resolvers=%d", r.IPv4Status(), r.IPv6Status(), r.DNSStatus(), len(r.Resolvers))
}

func TestVerifyRunsChecksConcurrently(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/config", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"dns_leak_domain":"leak.test","ipv4_url":"%s/v4","ipv6_url":"%s/v6"}`, srv.URL, srv.URL)
	})
	slow := func(body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond); fmt.Fprint(w, body) }
	}
	mux.HandleFunc("/v4/json", slow(`{"ip":"138.199.60.41","mullvad_exit_ip":true}`))
	mux.HandleFunc("/v6/json", slow(`{"ip":"2a02::1","mullvad_exit_ip":true}`))
	mux.HandleFunc("/dns/", slow(`[{"ip":"10.64.0.1","mullvad_dns":true}]`))
	srv = httptest.NewServer(mux)
	defer srv.Close()
	c := Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/dns/" + id }}
	start := time.Now()
	r := c.Verify(context.Background())
	// 8 slow requests sequentially = 2.4s; concurrently ≈ 0.3s.
	if el := time.Since(start); el > time.Second {
		t.Errorf("verify took %v; checks must run concurrently", el)
	}
	if r.IPv4Status() != "pass" || r.IPv6Status() != "pass" || r.DNSStatus() != "pass" {
		t.Errorf("%s %s %s", r.IPv4Status(), r.IPv6Status(), r.DNSStatus())
	}
}

func checkServer(t *testing.T, routes map[string]string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if strings.HasPrefix(path, "/dns/") {
			path = "/dns/"
		}
		body, ok := routes[path]
		if !ok || body == "500" {
			w.WriteHeader(500)
			return
		}
		fmt.Fprint(w, strings.ReplaceAll(body, "SRV", srv.URL))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func checkerOn(srv *httptest.Server) Checker {
	return Checker{Client: srv.Client(), Base: srv.URL, LeakURL: func(id, d string) string { return srv.URL + "/dns/" + id }}
}

// Review I8: an IP that is not an IP is an error, never printed or stored.
func TestVerifyRejectsInvalidIP(t *testing.T) {
	srv := checkServer(t, map[string]string{
		"/config":  `{"dns_leak_domain":"x","ipv4_url":"SRV/v4","ipv6_url":"SRV/v6"}`,
		"/v4/json": `{"ip":"1.2.3.4\u001b[31m","mullvad_exit_ip":true}`,
		"/dns/":    `[{"ip":"10.64.0.1","mullvad_dns":true}]`,
	})
	if r := checkerOn(srv).Verify(context.Background()); r.IPv4Status() != "error" {
		t.Errorf("invalid IPv4 accepted: %s", r.IPv4Status())
	}
}

// Review M10: if the check config cannot be fetched, IPv6 was not tested.
func TestVerifyConfigFailureIsNotNoLeak(t *testing.T) {
	srv := checkServer(t, map[string]string{"/json": `{"ip":"185.65.134.1","mullvad_exit_ip":true}`})
	r := checkerOn(srv).Verify(context.Background())
	if r.IPv6Status() == "blocked" || r.DNSStatus() == "pass" {
		t.Errorf("untested checks reported as safe: ipv6=%s dns=%s", r.IPv6Status(), r.DNSStatus())
	}
}
