package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOpSecActiveWithoutConfigDoesNotProbe(t *testing.T) {
	for _, k := range []string{
		"ARTEX_OPSEC_ECHO_URL", "ARTEX_EXPECTED_EGRESS_IP", "ARTEX_EXPECTED_EGRESS_IPV6",
		"ARTEX_OPSEC_DNS_PROBE_NAME", "ARTEX_EXPECTED_DNS_IP", "ARTEX_OPSEC_IPV6_ECHO_URL",
		"ARTEX_OPSEC_DNSBL_ZONES",
	} {
		t.Setenv(k, "")
	}
	s := &Server{m: &Manager{}}
	r := s.opsecActiveReport(context.Background())
	for id, want := range map[string]string{
		"vpn_egress": opsecUnknown,
		"ip_ban":     opsecUnknown,
		"dns_leak":   opsecUnknown,
	} {
		c, ok := opsecByID(r, id)
		if !ok {
			t.Fatalf("missing check %s", id)
		}
		if c.Status != want {
			t.Errorf("%s status = %s, want %s (%s)", id, c.Status, want, c.Detail)
		}
	}
}

func TestOpSecActiveEgressMatchesExpected(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7\n"))
	}))
	defer echo.Close()

	t.Setenv("ARTEX_OPSEC_ECHO_URL", echo.URL)
	t.Setenv("ARTEX_EXPECTED_EGRESS_IP", "203.0.113.7")
	t.Setenv("ARTEX_OPSEC_DNSBL_ZONES", "")
	t.Setenv("ARTEX_OPSEC_DNS_PROBE_NAME", "")

	s := &Server{m: &Manager{}}
	r := s.opsecActiveReport(context.Background())
	c, ok := opsecByID(r, "vpn_egress")
	if !ok {
		t.Fatal("missing vpn_egress")
	}
	if c.Status != opsecOK {
		t.Fatalf("vpn_egress = %s (%s)", c.Status, c.Detail)
	}
}

func TestDNSBLAnswer(t *testing.T) {
	for _, tc := range []struct {
		addrs            []string
		listed, answered bool
	}{
		{nil, false, true},
		{[]string{"127.0.0.2"}, true, true},
		{[]string{"127.255.255.254"}, false, false},
		{[]string{"127.255.255.252", "127.0.0.4"}, true, true},
		{[]string{"93.184.216.34"}, false, false},
	} {
		listed, answered := dnsblAnswer(tc.addrs)
		if listed != tc.listed || answered != tc.answered {
			t.Errorf("dnsblAnswer(%v) = %v, %v; want %v, %v", tc.addrs, listed, answered, tc.listed, tc.answered)
		}
	}
}

func TestFirstTXTIP(t *testing.T) {
	got := firstTXTIP([]string{"edns0-client-subnet 203.0.113.0/24", `"198.51.100.4"`})
	if got != "198.51.100.4" {
		t.Fatalf("firstTXTIP = %q", got)
	}
	if got := firstTXTIP([]string{"nothing"}); got != "" {
		t.Fatalf("firstTXTIP without an IP = %q", got)
	}
}

func TestOpSecActiveEgressIPv6AnswerIsNotAMismatch(t *testing.T) {
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("2001:db8::7"))
	}))
	defer echo.Close()
	t.Setenv("ARTEX_OPSEC_ECHO_URL", echo.URL)
	t.Setenv("ARTEX_EXPECTED_EGRESS_IP", "203.0.113.7")

	var r OpSecReport
	s := &Server{m: &Manager{}}
	s.addOpSecActiveEgress(context.Background(), &r)
	if c, _ := opsecByID(r, "vpn_egress"); c.Status != opsecUnknown {
		t.Fatalf("vpn_egress = %s (%s)", c.Status, c.Detail)
	}
}

func TestOpSecEchoProbeSendsNeutralUserAgent(t *testing.T) {
	var ua string
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.UserAgent()
		_, _ = w.Write([]byte("203.0.113.7"))
	}))
	defer echo.Close()
	t.Setenv("ARTEX_PROXY_CHECK_UA", "Assessment/1.0")

	if _, err := fetchEchoIP(context.Background(), opsecDirectClient("tcp4"), echo.URL); err != nil {
		t.Fatal(err)
	}
	if ua != "Assessment/1.0" {
		t.Fatalf("User-Agent = %q", ua)
	}
}

func TestOpSecDirectClientKeepsToItsFamily(t *testing.T) {
	// httptest listens on 127.0.0.1, which an IPv6-only dial must not reach.
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("203.0.113.7"))
	}))
	defer echo.Close()
	if _, err := fetchEchoIP(context.Background(), opsecDirectClient("tcp6"), echo.URL); err == nil {
		t.Fatal("tcp6 client reached an IPv4 listener")
	}
}

func TestIPMatchesList(t *testing.T) {
	for _, tc := range []struct {
		observed string
		list     string
		want     bool
	}{
		{"203.0.113.7", "203.0.113.7", true},
		{"203.0.113.7", "198.51.100.0/24,203.0.113.0/24", true},
		{"203.0.113.7", "198.51.100.0/24", false},
		{"2001:db8::1", "2001:db8::/32", true},
		{"not-an-ip", "203.0.113.7", false},
	} {
		if got := ipMatchesList(tc.observed, tc.list); got != tc.want {
			t.Errorf("ipMatchesList(%q, %q) = %v, want %v", tc.observed, tc.list, got, tc.want)
		}
	}
}

func TestReverseIPv4(t *testing.T) {
	if got := reverseIPv4("203.0.113.7"); got != "7.113.0.203" {
		t.Fatalf("reverseIPv4 = %q", got)
	}
	if got := reverseIPv4("2001:db8::1"); got != "" {
		t.Fatalf("reverseIPv4 IPv6 = %q", got)
	}
}
