package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

// Active OpSec probes. These are deliberately separate from GET /api/opsec:
// they send traffic, so the operator must invoke them explicitly. Every probe
// is also gated by its own environment variable; with no configuration the
// endpoint only reports what is missing and touches no network.
//
// The probes answer four practical questions:
//   - What public IP does the panel's target path actually use, and is it the
//     expected VPN/proxy address? (vpn_egress)
//   - Is that address listed in the configured DNSBL zones? (ip_ban)
//   - What resolver IP does the system DNS path use? (dns_leak)
//   - Does the host have global IPv6 connectivity that could bypass an
//     IPv4-only proxy/VPN? (ipv6_leak)
//
// A target-specific ban cannot be observed from ARTEX; ip_ban is a DNSBL
// reputation check, not a claim about a particular target.

func (s *Server) opsecActiveHandler(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, s.opsecActiveReport(ctx))
}

func (s *Server) opsecActiveReport(ctx context.Context) OpSecReport {
	r := OpSecReport{GeneratedAt: time.Now().UTC()}

	observedEgress := s.addOpSecActiveEgress(ctx, &r)
	s.addOpSecActiveIPBan(ctx, &r, observedEgress)
	s.addOpSecActiveDNS(ctx, &r)
	s.addOpSecActiveIPv6(ctx, &r)

	r.finish()
	return r
}

// addOpSecActiveEgress fetches the operator's echo URL through the panel's
// normal target egress path (global proxy when configured, direct otherwise)
// and returns the observed IP for the DNSBL check.
func (s *Server) addOpSecActiveEgress(ctx context.Context, r *OpSecReport) string {
	echo := strings.TrimSpace(os.Getenv("ARTEX_OPSEC_ECHO_URL"))
	if echo == "" {
		r.add("vpn_egress", "VPN / egress IP", opsecUnknown,
			"ARTEX_OPSEC_ECHO_URL is not set. Active egress checks are disabled.",
			"Set ARTEX_OPSEC_ECHO_URL to an HTTPS endpoint that returns the caller IP as plain text (or {\"ip\":\"...\"}).")
		return ""
	}
	client, route := s.opsecEchoClient()
	observed, err := fetchEchoIP(ctx, client, echo)
	if err != nil {
		r.add("vpn_egress", "VPN / egress IP", opsecWarn,
			"The configured echo URL could not be read through the "+route+" path: "+err.Error(),
			"Check ARTEX_OPSEC_ECHO_URL, the global proxy and outbound connectivity.")
		return ""
	}
	expected := strings.TrimSpace(os.Getenv("ARTEX_EXPECTED_EGRESS_IP"))
	// A direct probe dials IPv4 only, but a proxy picks the family itself. An
	// IPv6 answer cannot be compared with an IPv4-only expectation.
	if isIPv6(observed) && expected != "" && !listHasIPv6(expected) {
		r.add("vpn_egress", "VPN / egress IP", opsecUnknown,
			fmt.Sprintf("The echo URL saw the IPv6 address %s through the %s path, so the IPv4 exit was not measured.", observed, route),
			"Set ARTEX_OPSEC_ECHO_URL to an IPv4-only echo host.")
		return ""
	}
	if expected == "" {
		status := opsecNote
		detail := fmt.Sprintf("Observed egress IP %s through the %s path. No ARTEX_EXPECTED_EGRESS_IP is configured, so a VPN/proxy match cannot be verified.", observed, route)
		if isLocalInterfaceIP(observed) {
			status = opsecWarn
			detail += " The observed address is assigned to a local interface."
		}
		r.add("vpn_egress", "VPN / egress IP", status, detail,
			"Set ARTEX_EXPECTED_EGRESS_IP to the VPN/proxy exit address (or a CIDR list) to make this a hard check.")
		return observed
	}
	if ipMatchesList(observed, expected) {
		r.add("vpn_egress", "VPN / egress IP", opsecOK,
			fmt.Sprintf("Observed egress IP %s matches ARTEX_EXPECTED_EGRESS_IP through the %s path.", observed, route), "")
		return observed
	}
	status := opsecWarn
	if isLocalInterfaceIP(observed) {
		status = opsecCritical
	}
	r.add("vpn_egress", "VPN / egress IP", status,
		fmt.Sprintf("Observed egress IP %s through the %s path, but ARTEX_EXPECTED_EGRESS_IP is %s.", observed, route, expected),
		"Fix the VPN/proxy route before sending target traffic. The active probe used the panel path; Bash/scanners use the task egress proxy, so verify a task path separately.")
	return observed
}

func (s *Server) addOpSecActiveIPBan(ctx context.Context, r *OpSecReport, observed string) {
	zones := splitEnvList(os.Getenv("ARTEX_OPSEC_DNSBL_ZONES"))
	if len(zones) == 0 {
		r.add("ip_ban", "IP ban / DNSBL", opsecUnknown,
			"ARTEX_OPSEC_DNSBL_ZONES is not set. No DNSBL reputation check was performed.",
			"Set one or more DNSBL zones (for example zen.spamhaus.org) to check the observed egress IP. This sends DNS queries and is not a target-specific ban check.")
		return
	}
	if observed == "" {
		r.add("ip_ban", "IP ban / DNSBL", opsecUnknown,
			"No observed egress IP is available; configure ARTEX_OPSEC_ECHO_URL (and optionally ARTEX_EXPECTED_EGRESS_IP) first.", "")
		return
	}
	rev := reverseIPv4(observed)
	if rev == "" {
		r.add("ip_ban", "IP ban / DNSBL", opsecUnknown,
			"The observed egress IP is IPv6; DNSBL zone checks currently support IPv4 only.", "")
		return
	}

	listed := []string{}
	unknown := []string{}
	if len(zones) > 8 {
		zones = zones[:8]
	}
	resolver := net.DefaultResolver
	for _, zone := range zones {
		lookupCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		addrs, err := resolver.LookupHost(lookupCtx, rev+"."+zone)
		cancel()
		if err != nil {
			var dnsErr *net.DNSError
			if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
				continue
			}
			unknown = append(unknown, zone)
			continue
		}
		hit, answered := dnsblAnswer(addrs)
		switch {
		case hit:
			listed = append(listed, zone)
		case !answered:
			unknown = append(unknown, zone)
		}
	}
	sort.Strings(listed)
	sort.Strings(unknown)
	switch {
	case len(listed) > 0:
		r.add("ip_ban", "IP ban / DNSBL", opsecWarn,
			fmt.Sprintf("The observed egress IP %s is listed in: %s.", observed, strings.Join(listed, ", ")),
			"Rotate the exit IP or use a clean proxy/VPN before continuing. A DNSBL listing is not proof that a specific target bans the address.")
	case len(unknown) > 0:
		r.add("ip_ban", "IP ban / DNSBL", opsecUnknown,
			fmt.Sprintf("The observed egress IP %s is not listed in the zones that answered, but these lookups were inconclusive: %s.", observed, strings.Join(unknown, ", ")), "")
	default:
		r.add("ip_ban", "IP ban / DNSBL", opsecOK,
			fmt.Sprintf("The observed egress IP %s is not listed in the configured DNSBL zones (%s).", observed, strings.Join(zones, ", ")), "")
	}
}

func (s *Server) addOpSecActiveDNS(ctx context.Context, r *OpSecReport) {
	probe := strings.TrimSpace(os.Getenv("ARTEX_OPSEC_DNS_PROBE_NAME"))
	if probe == "" {
		r.add("dns_leak", "DNS leak", opsecUnknown,
			"ARTEX_OPSEC_DNS_PROBE_NAME is not set. Active DNS leak checks are disabled.",
			"Set a TXT probe name whose authoritative server returns the resolver IP. Example: o-o.myaddr.l.google.com. This sends a DNS query.")
		return
	}
	txt, err := net.DefaultResolver.LookupTXT(ctx, probe)
	if err != nil || len(txt) == 0 {
		r.add("dns_leak", "DNS leak", opsecUnknown,
			fmt.Sprintf("The DNS probe %q did not return a TXT record: %v", probe, err),
			"Check resolver connectivity and the probe name, then retry.")
		return
	}
	observed := firstTXTIP(txt)
	if observed == "" {
		r.add("dns_leak", "DNS leak", opsecUnknown,
			fmt.Sprintf("The DNS probe %q returned a non-IP TXT value.", probe), "")
		return
	}
	expected := strings.TrimSpace(os.Getenv("ARTEX_EXPECTED_DNS_IP"))
	if expected == "" {
		status := opsecNote
		detail := fmt.Sprintf("The system resolver exits as %s for probe %q. No ARTEX_EXPECTED_DNS_IP is configured, so a VPN-DNS match cannot be verified.", observed, probe)
		if publicResolverCount(observed) > 0 {
			status = opsecWarn
			detail += " The resolver is a public address; make sure that is the VPN/proxy resolver you intend."
		}
		r.add("dns_leak", "DNS leak", status, detail,
			"Set ARTEX_EXPECTED_DNS_IP (or a CIDR list) to the resolver address the VPN should use.")
		return
	}
	if ipMatchesList(observed, expected) {
		r.add("dns_leak", "DNS leak", opsecOK,
			fmt.Sprintf("The system resolver exits as %s and matches ARTEX_EXPECTED_DNS_IP.", observed), "")
		return
	}
	r.add("dns_leak", "DNS leak", opsecWarn,
		fmt.Sprintf("The system resolver exits as %s, but ARTEX_EXPECTED_DNS_IP is %s.", observed, expected),
		"Route DNS through the VPN/proxy resolver, or update ARTEX_EXPECTED_DNS_IP if the current resolver is intentional.")
}

func (s *Server) addOpSecActiveIPv6(ctx context.Context, r *OpSecReport) {
	addrs := globalIPv6Addrs()
	echo := strings.TrimSpace(os.Getenv("ARTEX_OPSEC_IPV6_ECHO_URL"))
	if echo == "" {
		if len(addrs) == 0 {
			r.add("ipv6_leak", "IPv6 leak", opsecOK,
				"No global IPv6 address is assigned to the host interfaces.", "")
			return
		}
		r.add("ipv6_leak", "IPv6 leak", opsecWarn,
			"The host has global IPv6 address(es): "+strings.Join(addrs, ", ")+". An IPv4-only proxy or VPN can be bypassed by clients that prefer IPv6.",
			"Set ARTEX_OPSEC_IPV6_ECHO_URL to an IPv6-capable echo URL to measure the v6 path, or disable IPv6 on the host/task network.")
		return
	}
	// The leak is traffic that goes around the proxy, so this probe never uses it.
	observed, err := fetchEchoIP(ctx, opsecDirectClient("tcp6"), echo)
	if err != nil {
		if len(addrs) == 0 {
			r.add("ipv6_leak", "IPv6 leak", opsecOK,
				"No global IPv6 address is assigned to the host interfaces, and the direct IPv6 probe did not connect.", "")
			return
		}
		r.add("ipv6_leak", "IPv6 leak", opsecUnknown,
			"The IPv6 echo URL could not be read over a direct IPv6 connection: "+err.Error(), "")
		return
	}
	ip := net.ParseIP(observed)
	if ip == nil || ip.To4() != nil {
		r.add("ipv6_leak", "IPv6 leak", opsecWarn,
			fmt.Sprintf("The IPv6 echo URL returned %s, not an IPv6 address; the v6 path was not measured.", observed), "")
		return
	}
	expected := strings.TrimSpace(os.Getenv("ARTEX_EXPECTED_EGRESS_IPV6"))
	if expected == "" {
		status := opsecNote
		detail := fmt.Sprintf("The host reaches the internet directly over IPv6 as %s. No ARTEX_EXPECTED_EGRESS_IPV6 is configured.", observed)
		if s.opsecGlobalProxy() != nil {
			status = opsecWarn
			detail += " A global proxy is configured, and clients that ignore it can leave by this address."
		}
		r.add("ipv6_leak", "IPv6 leak", status, detail,
			"Set ARTEX_EXPECTED_EGRESS_IPV6 to verify the VPN v6 exit, or disable IPv6 for target traffic.")
		return
	}
	if ipMatchesList(observed, expected) {
		r.add("ipv6_leak", "IPv6 leak", opsecOK,
			fmt.Sprintf("Observed IPv6 egress %s matches ARTEX_EXPECTED_EGRESS_IPV6.", observed), "")
		return
	}
	r.add("ipv6_leak", "IPv6 leak", opsecWarn,
		fmt.Sprintf("Observed IPv6 egress %s, but ARTEX_EXPECTED_EGRESS_IPV6 is %s.", observed, expected),
		"Route IPv6 through the VPN/proxy or disable IPv6 for target traffic.")
}

// opsecGlobalProxy is the configured global proxy, or nil when there is none.
func (s *Server) opsecGlobalProxy() *url.URL {
	if s.m == nil {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(s.m.GlobalProxy()))
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

// opsecEchoClient mirrors the panel's normal target egress path: the global
// proxy when configured, otherwise a direct IPv4 connection.
func (s *Server) opsecEchoClient() (*http.Client, string) {
	if u := s.opsecGlobalProxy(); u != nil {
		client := opsecDirectClient("tcp")
		client.Transport.(*http.Transport).Proxy = http.ProxyURL(u)
		return client, "global proxy"
	}
	return opsecDirectClient("tcp4"), "direct"
}

// opsecDirectClient connects over one network ("tcp", "tcp4" or "tcp6") with no
// proxy, so an ambient HTTP_PROXY cannot silently redirect the probe.
func opsecDirectClient(network string) *http.Client {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
			DisableKeepAlives:   true,
			TLSHandshakeTimeout: 10 * time.Second,
		},
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func fetchEchoIP(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", errors.New("invalid echo URL")
	}
	req.Header.Set("User-Agent", proxyCheckUserAgent())
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("echo endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", errors.New("response could not be read")
	}
	text := strings.TrimSpace(string(body))
	if ip := net.ParseIP(text); ip != nil {
		return ip.String(), nil
	}
	var obj struct {
		IP string `json:"ip"`
	}
	if json.Unmarshal(body, &obj) == nil {
		if ip := net.ParseIP(strings.TrimSpace(obj.IP)); ip != nil {
			return ip.String(), nil
		}
	}
	return "", errors.New("response is not an IP address")
}

// dnsblAnswer reads a DNSBL reply. A listing is an address in 127.0.0.0/8.
// 127.255.255.0/24 is how zones such as Spamhaus report a refused query (public
// resolver, rate limit, mistyped zone), and anything outside 127/8 is a resolver
// rewriting the answer; neither says anything about the address.
func dnsblAnswer(addrs []string) (listed, answered bool) {
	for _, a := range addrs {
		ip := net.ParseIP(a).To4()
		if ip == nil || ip[0] != 127 || (ip[1] == 255 && ip[2] == 255) {
			continue
		}
		return true, true
	}
	return false, len(addrs) == 0
}

// firstTXTIP returns the first TXT value that is an IP address. Probes can
// return extra records (for example "edns0-client-subnet ...") in any order.
func firstTXTIP(records []string) string {
	for _, record := range records {
		value := strings.Trim(strings.TrimSpace(record), `"`)
		if net.ParseIP(value) != nil {
			return value
		}
	}
	return ""
}

func isIPv6(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	return ip != nil && ip.To4() == nil
}

func listHasIPv6(list string) bool {
	for _, entry := range splitEnvList(list) {
		host, _, _ := strings.Cut(entry, "/")
		if isIPv6(host) {
			return true
		}
	}
	return false
}

func splitEnvList(raw string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func reverseIPv4(raw string) string {
	ip := net.ParseIP(strings.TrimSpace(raw)).To4()
	if ip == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d", ip[3], ip[2], ip[1], ip[0])
}

func ipMatchesList(observed, list string) bool {
	ip := net.ParseIP(strings.TrimSpace(observed))
	if ip == nil {
		return false
	}
	for _, entry := range splitEnvList(list) {
		if strings.Contains(entry, "/") {
			if _, network, err := net.ParseCIDR(entry); err == nil && network.Contains(ip) {
				return true
			}
			continue
		}
		if want := net.ParseIP(entry); want != nil && want.Equal(ip) {
			return true
		}
	}
	return false
}

func isLocalInterfaceIP(raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	for _, local := range interfaceIPs() {
		if local.Equal(ip) {
			return true
		}
	}
	return false
}

func interfaceIPs() []net.IP {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			if n, ok := addr.(*net.IPNet); ok {
				if ip := n.IP; ip != nil {
					out = append(out, ip)
				}
			}
		}
	}
	return out
}

func globalIPv6Addrs() []string {
	var out []string
	for _, ip := range interfaceIPs() {
		if ip.To4() != nil || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		out = append(out, ip.String())
	}
	sort.Strings(out)
	return out
}
