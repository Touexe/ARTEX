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
