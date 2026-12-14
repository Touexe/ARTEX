package server

import (
	"os"
	"path/filepath"
	"testing"
)

func opsecByID(r OpSecReport, id string) (OpSecCheck, bool) {
	for _, c := range r.Checks {
		if c.ID == id {
			return c, true
		}
	}
	return OpSecCheck{}, false
}

func TestOpSecReportLocalChecks(t *testing.T) {
	t.Setenv("ARTEX_SCANNER_UA", "ARTEX-Assessment/1.0")
	t.Setenv("ARTEX_TARGET_FINGERPRINT", "off")
	t.Setenv("ARTEX_FINGERPRINT_PROBES", "")
	t.Setenv("ARTEX_DNS_RESOLVERS", "off")
	t.Setenv("ARTEX_UPDATE_CHECK", "")
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		t.Setenv(k, "")
	}
	oldURL := globalProxyTestURL
	globalProxyTestURL = ""
	defer func() { globalProxyTestURL = oldURL }()

	s := &Server{m: &Manager{}}
	r := s.opsecReport()
	if len(r.Checks) == 0 {
		t.Fatal("empty opsec report")
	}
	if r.Summary.OK+r.Summary.Note+r.Summary.Warn+r.Summary.Critical+r.Summary.Unknown != len(r.Checks) {
		t.Fatalf("summary %+v does not cover %d checks", r.Summary, len(r.Checks))
	}

	for id, want := range map[string]string{
		"scanner_ua":         opsecOK,
		"target_fingerprint": opsecOK,
		"traffic_capture":    opsecOK,
		"llm_recording":      opsecOK,
		"browser":            opsecOK,
		"dns_egress":         opsecOK,
		"ambient_proxy":      opsecOK,
		"global_proxy_test":  opsecOK,
		"noa_archive":        opsecUnknown,
		"llm_session_header": opsecUnknown,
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

func TestOpSecPublicResolverCount(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"", 0},
		{"8.8.8.8", 1},
		{"8.8.8.8,1.1.1.1:53", 2},
		{"10.0.0.1,127.0.0.53,192.168.1.1", 0},
		{"udp:[2001:4860:4860::8888]:53,10.0.0.1", 1},
		{"resolver.internal", 0},
		{"100.100.100.100", 0},
		{"100.128.0.1", 1},
	} {
		if got := publicResolverCount(tc.raw); got != tc.want {
			t.Errorf("publicResolverCount(%q) = %d, want %d", tc.raw, got, tc.want)
		}
	}
}

func TestResolvConfNameservers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("# comment\nnameserver 10.0.0.1\nnameserver 1.1.1.1 ; edge\nsearch example.test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := resolvConfNameservers(path)
	if len(got) != 2 || got[0] != "10.0.0.1" || got[1] != "1.1.1.1" {
		t.Fatalf("nameservers = %v", got)
	}
	if got := resolvConfNameservers(filepath.Join(t.TempDir(), "missing")); got != nil {
		t.Fatalf("missing file = %v", got)
	}
}
