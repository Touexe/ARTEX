package server

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/sandbox"
)

// The OpSec report is a configuration audit, not an active probe. It reads the
// process environment, the live manager state and /etc/resolv.conf; it never
// sends a request to a target or a third party. That keeps the check itself from
// becoming the leak it is trying to find.
const (
	opsecOK       = "ok"
	opsecNote     = "note"
	opsecWarn     = "warn"
	opsecCritical = "critical"
	opsecUnknown  = "unknown"
)

type OpSecCheck struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

type OpSecSummary struct {
	OK       int `json:"ok"`
	Note     int `json:"note"`
	Warn     int `json:"warn"`
	Critical int `json:"critical"`
	Unknown  int `json:"unknown"`
}

type OpSecReport struct {
	GeneratedAt time.Time    `json:"generated_at"`
	Summary     OpSecSummary `json:"summary"`
	Checks      []OpSecCheck `json:"checks"`
}

func (r *OpSecReport) add(id, title, status, detail, remediation string) {
	r.Checks = append(r.Checks, OpSecCheck{
		ID: id, Title: title, Status: status, Detail: detail, Remediation: remediation,
	})
}

func (r *OpSecReport) finish() {
	for _, c := range r.Checks {
		switch c.Status {
		case opsecOK:
			r.Summary.OK++
		case opsecNote:
			r.Summary.Note++
		case opsecWarn:
			r.Summary.Warn++
		case opsecCritical:
			r.Summary.Critical++
		default:
			r.Summary.Unknown++
		}
	}
}

// opsecCheckHandler serves the authenticated, read-only OpSec report.
func (s *Server) opsecCheckHandler(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.opsecReport())
}

// opsecReport builds the report from the live process. Missing pieces (no
// manager, no database) are reported as unknown rather than failing the whole
// page: an operator still needs the environment checks when PostgreSQL is down.
func (s *Server) opsecReport() OpSecReport {
	r := OpSecReport{GeneratedAt: time.Now().UTC()}

	s.addOpSecIsolation(&r)
	s.addOpSecTargetUA(&r)
	s.addOpSecScannerUA(&r)
	s.addOpSecFingerprint(&r)
	s.addOpSecTrafficCapture(&r)
	s.addOpSecPanelEgress(&r)
	s.addOpSecAmbientProxy(&r)
	s.addOpSecDNS(&r)
	s.addOpSecLLMSessionHeader(&r)
	s.addOpSecLLMRecording(&r)
	s.addOpSecNoa(&r)
	s.addOpSecBrowser(&r)
	s.addOpSecUpdateCheck(&r)
	s.addOpSecGlobalProxyTest(&r)

	r.finish()
	return r
}

func (s *Server) addOpSecIsolation(r *OpSecReport) {
	switch s.isolation.Mode {
	case IsolationDegraded:
		r.add("isolation", "Agent isolation", opsecCritical,
			"Agent processes run with the server's identity and can read its keys, config and database credentials.",
			"Fix the isolation self-test or keep the installation off shared hosts; see server/isolation.go.")
	case "":
		r.add("isolation", "Agent isolation", opsecUnknown,
			"The isolation state is not available in this process (for example, a test or a non-server invocation).", "")
	default:
		r.add("isolation", "Agent isolation", opsecOK,
			"The startup isolation self-test passed.", "")
	}
}

func (s *Server) addOpSecTargetUA(r *OpSecReport) {
	ua := strings.TrimSpace(os.Getenv("ARTEX_TARGET_USER_AGENT"))
	profile := egress.CurrentProfile().Name
	switch {
	case ua == "":
		r.add("target_ua", "Target User-Agent", opsecWarn,
			"No ARTEX_TARGET_USER_AGENT is set. Go clients can send Go-http-client/1.1 or /2.0, WebFetch sends norma/0.4, and scanners keep their own UAs.",
			"Set ARTEX_TARGET_USER_AGENT and use a non-off noise profile for the clients it covers, and ARTEX_SCANNER_UA for the scanner wrappers.")
	case strings.ContainsAny(ua, "\r\n\x00"):
		r.add("target_ua", "Target User-Agent", opsecWarn,
			"ARTEX_TARGET_USER_AGENT contains a control character and is ignored.", "Use a single-line HTTP header value.")
	case profile == "" || profile == "off":
		r.add("target_ua", "Target User-Agent", opsecWarn,
			"ARTEX_TARGET_USER_AGENT is set, but the noise profile is off, so the target clients do not apply it.",
			"Set ARTEX_NOISE_PROFILE to quiet, balanced or aggressive, or use the HTTP custom tool/enrich with a declared UA.")
	default:
		r.add("target_ua", "Target User-Agent", opsecOK,
			fmt.Sprintf("ARTEX_TARGET_USER_AGENT is set and the %s noise profile is active.", profile), "")
	}
}

func (s *Server) addOpSecScannerUA(r *OpSecReport) {
	ua := strings.TrimSpace(os.Getenv("ARTEX_SCANNER_UA"))
	if ua == "" {
		r.add("scanner_ua", "Scanner User-Agent", opsecWarn,
			"No ARTEX_SCANNER_UA is set. The image wrappers leave ffuf's Fuzz Faster U Fool, curl's curl/<version>, httpx/nuclei's random browser UAs, bbot's browser UA, sqlmap's identifying UA and the katana and dalfox defaults in place.",
			"Set ARTEX_SCANNER_UA to one declared value so the wrappers add it to ffuf, curl, httpx, nuclei, katana, dalfox, bbot, sqlmap, wget and git.")
		return
	}
	if strings.ContainsAny(ua, "\r\n\x00") {
		r.add("scanner_ua", "Scanner User-Agent", opsecWarn,
			"ARTEX_SCANNER_UA contains a control character and is not passed to the wrappers.", "Use a single-line HTTP header value.")
		return
	}
	r.add("scanner_ua", "Scanner User-Agent", opsecOK,
		"ARTEX_SCANNER_UA is set; the image wrappers add it unless the agent supplies its own header. Calls by absolute path and script HTTP libraries do not go through the wrappers.", "")
}

func (s *Server) addOpSecFingerprint(r *OpSecReport) {
	if !targetFingerprintEnabled() {
		r.add("target_fingerprint", "Automatic target fingerprint", opsecOK,
			"ARTEX_TARGET_FINGERPRINT=off; task creation does not send the baseline GET.", "")
		return
	}
	probes := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_FINGERPRINT_PROBES")))
	detail := "Task creation sends a read-only GET to the goal URL."
	if profile := egress.CurrentProfile().Name; profile != "" && profile != "off" {
		detail += " The noise governor paces it."
	}
	switch probes {
	case "1", "true", "on", "yes":
		detail += " The extra /login, /signup, /app and /docs probes are forced on."
	case "auto":
		detail += " The historical console/CTF heuristic may add /login, /signup, /app and /docs."
	}
	status := opsecNote
	remediation := "Set ARTEX_TARGET_FINGERPRINT=off for tasks that must not receive a pre-agent request."
	if probes == "1" || probes == "true" || probes == "on" || probes == "yes" || probes == "auto" {
		status = opsecWarn
		remediation = "Keep ARTEX_FINGERPRINT_PROBES unset/0 unless the engagement expects those probes, and set ARTEX_TARGET_FINGERPRINT=off when even the baseline GET is unwanted."
	}
	r.add("target_fingerprint", "Automatic target fingerprint", status, detail, remediation)
}

func (s *Server) addOpSecTrafficCapture(r *OpSecReport) {
	if s.m == nil {
		r.add("traffic_capture", "Traffic capture / MITM", opsecUnknown, "The manager is unavailable.", "")
		return
	}
	if !s.m.TrafficEnabled() {
		r.add("traffic_capture", "Traffic capture / MITM", opsecOK, "Traffic capture is off.", "")
		return
	}
	r.add("traffic_capture", "Traffic capture / MITM", opsecWarn,
		"Traffic capture is on. Intercepted HTTPS is re-signed by the recording CA (the current leaf uses O=mitmproxy) and re-originated with Go TLS, so the client's own TLS fingerprint is not preserved.",
		"Use capture only for authorized evidence collection, or accept that captured HTTPS is identifiable at the TLS layer.")
}

func (s *Server) addOpSecPanelEgress(r *OpSecReport) {
	global := s.m != nil && strings.TrimSpace(s.m.GlobalProxy()) != ""
	sandboxed := s.sandboxMode == sandbox.ModeRequired
	detail := "WebFetch, http custom tools, enrich and the target fingerprint run in the panel process."
	switch {
	case sandboxed:
		detail += " Bash and scanners leave through the task egress proxy."
	case s.sandboxMode == "":
		detail += " The sandbox mode is not recorded in this process."
	default:
		detail += " The sandbox is off, so agent shell and scanner traffic also leaves from the panel host."
	}
	if global {
		r.add("panel_egress", "Panel egress / source IP", opsecNote,
			detail+" A global egress proxy is configured for panel-side requests; source IPs may still differ from the task proxy.", "")
		return
	}
	r.add("panel_egress", "Panel egress / source IP", opsecWarn,
		detail+" No global egress proxy is configured, so panel-side requests can reveal the panel host's IP.",
		"Configure the global proxy in Settings, or keep fingerprints in mind when a target can correlate both paths.")
}

func (s *Server) addOpSecAmbientProxy(r *OpSecReport) {
	names := []string{}
	seen := map[string]bool{}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		if strings.TrimSpace(os.Getenv(k)) != "" && !seen[strings.ToUpper(k)] {
			seen[strings.ToUpper(k)] = true
			names = append(names, strings.ToUpper(k))
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		r.add("ambient_proxy", "Ambient proxy environment", opsecOK,
			"No HTTP(S)_PROXY or ALL_PROXY variable is set in the panel environment.", "")
		return
	}
	r.add("ambient_proxy", "Ambient proxy environment", opsecWarn,
		"Ambient proxy variables are set in the panel environment: "+strings.Join(names, ", ")+". Some clients may use them even when ARTEX has no explicit proxy for that path.",
		"Clear them and configure the global proxy explicitly, so every target path has one known egress route.")
}

func (s *Server) addOpSecDNS(r *OpSecReport) {
	const detail = "The enrichment resolver queries DNS directly; the HTTP proxy does not carry it."
	raw := strings.TrimSpace(os.Getenv("ARTEX_DNS_RESOLVERS"))
	if strings.EqualFold(raw, "off") {
		r.add("dns_egress", "DNS egress", opsecOK, "ARTEX_DNS_RESOLVERS=off; DNS enrichment is disabled.", "")
		return
	}
	if raw != "" {
		public := publicResolverCount(raw)
		if public > 0 {
			r.add("dns_egress", "DNS egress", opsecWarn,
				fmt.Sprintf("ARTEX_DNS_RESOLVERS pins %d public resolver(s). %s The target's authoritative DNS and the resolver see the lookup directly.", public, detail),
				"Point ARTEX_DNS_RESOLVERS at an internal resolver you control, or set it to off.")
			return
		}
		r.add("dns_egress", "DNS egress", opsecNote,
			"ARTEX_DNS_RESOLVERS is set. "+detail, "")
		return
	}
	servers := resolvConfNameservers("/etc/resolv.conf")
	if len(servers) == 0 {
		r.add("dns_egress", "DNS egress", opsecUnknown,
			"No ARTEX_DNS_RESOLVERS and no readable /etc/resolv.conf nameserver; DNS enrichment may be disabled or use an unknown path.",
			"Set ARTEX_DNS_RESOLVERS explicitly, or set it to off.")
		return
	}
	if publicResolverCount(strings.Join(servers, ",")) > 0 {
		r.add("dns_egress", "DNS egress", opsecWarn,
			"The deployment resolver list includes a public resolver. "+detail+" A target can see the lookup leave your network.",
			"Use an internal resolver or ARTEX_DNS_RESOLVERS=off.")
		return
	}
	r.add("dns_egress", "DNS egress", opsecNote,
		"DNS enrichment uses the deployment resolver list. "+detail, "")
}

func (s *Server) addOpSecLLMSessionHeader(r *OpSecReport) {
	if s.m == nil || s.m.PG() == nil {
		r.add("llm_session_header", "LLM session header", opsecUnknown, "The database is unavailable, so LLM profiles could not be inspected.", "")
		return
	}
	profiles, err := s.m.PG().ListProfiles()
	if err != nil {
		r.add("llm_session_header", "LLM session header", opsecUnknown, "LLM profiles could not be read.", "")
		return
	}
	n := 0
	for _, p := range profiles {
		if p.SessionHeaderMode == "auto" || p.SessionHeaderMode == "custom" || strings.TrimSpace(p.SessionHeaderKey) != "" {
			n++
		}
	}
	if n == 0 {
		r.add("llm_session_header", "LLM session header", opsecOK, "No LLM profile sends a session-routing header.", "")
		return
	}
	r.add("llm_session_header", "LLM session header", opsecWarn,
		fmt.Sprintf("%d LLM profile(s) send a session-routing header. The value is the internal transcript ID (for example exp12-worker-i34) unless the profile uses an opaque value.", n),
		"Set session_header_mode=off where the provider does not require it, or use a private gateway whose logs you control.")
}

func (s *Server) addOpSecLLMRecording(r *OpSecReport) {
	if s.m == nil {
		r.add("llm_recording", "LLM recording", opsecUnknown, "The manager is unavailable.", "")
		return
	}
	if !s.m.LLMRecordEnabled() {
		r.add("llm_recording", "LLM recording", opsecOK, "LLM request/response recording is off.", "")
		return
	}
	r.add("llm_recording", "LLM recording", opsecWarn,
		"LLM recording is on. Raw prompts, responses, tool output and session IDs are stored, and task archives include database/llm_records.ndjson.",
		"Turn LLM recording off outside debugging, or keep archives local and access-controlled.")
}

func (s *Server) addOpSecNoa(r *OpSecReport) {
	if s.m == nil || s.m.PG() == nil {
		r.add("noa_archive", "noa compression archive", opsecUnknown, "The database is unavailable, so the noa setting could not be read.", "")
		return
	}
	if !s.m.NoaCompactionEnabled() {
		r.add("noa_archive", "noa compression archive", opsecOK, "noa compression is off.", "")
		return
	}
	r.add("noa_archive", "noa compression archive", opsecWarn,
		"noa compression is on. Originals are stored under data/noa/<session ID> (for example data/noa/exp12-worker-i34).",
		"Delete or archive data/noa deliberately; it is not part of the task-archive/delete paths in this version.")
}

func (s *Server) addOpSecBrowser(r *OpSecReport) {
	if !s.sharedBrowserOn {
		r.add("browser", "Shared browser", opsecOK, "The shared browser is off.", "")
		return
	}
	r.add("browser", "Shared browser", opsecWarn,
		"The shared browser is on. Chromium runs headless with navigator.webdriver and no anti-bot flags; when capture is on, its HTTPS is also behind the recording MITM CA.",
		"Use the browser only when the engagement needs it, and do not rely on it for browser-grade stealth.")
}

func (s *Server) addOpSecUpdateCheck(r *OpSecReport) {
	if !updateCheckEnabled() {
		r.add("update_check", "Update check", opsecOK, "ARTEX_UPDATE_CHECK is off; no GitHub request is made.", "")
		return
	}
	r.add("update_check", "Update check", opsecNote,
		"ARTEX_UPDATE_CHECK is on; GitHub receives the update-check request with User-Agent "+updateCheckUserAgent()+".", "")
}

func (s *Server) addOpSecGlobalProxyTest(r *OpSecReport) {
	if globalProxyTestURL == "" {
		r.add("global_proxy_test", "Global proxy test", opsecOK, "The global proxy test URL is empty; the check is disabled.", "")
		return
	}
	host := ""
	if u, err := url.Parse(globalProxyTestURL); err == nil {
		host = u.Hostname()
	}
	if host == "api.ipify.org" {
		r.add("global_proxy_test", "Global proxy test", opsecNote,
			"The global proxy test contacts api.ipify.org and reveals the proxy's exit IP to that third party.",
			"Point ARTEX_GLOBAL_PROXY_TEST_URL at your own echo service, or set it empty.")
		return
	}
	r.add("global_proxy_test", "Global proxy test", opsecNote,
		"The global proxy test contacts "+host+".", "")
}

// resolvConfNameservers returns the nameserver fields of a resolv.conf-style
// file. It ignores comments and malformed lines.
func resolvConfNameservers(path string) []string {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "nameserver") {
			out = append(out, fields[1])
		}
	}
	return out
}

// cgnat is RFC 6598 shared space. Tailscale and carrier resolvers live there,
// and net.IP.IsPrivate does not cover it.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// publicResolverCount counts IP entries in a comma- or space-separated resolver
// list that are global unicast but not private or loopback. A hostname resolver
// is not classified; it may still be internal.
func publicResolverCount(raw string) int {
	n := 0
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if i := strings.IndexByte(entry, ':'); i > 0 {
			// IP:port or udp:IP:port. Keep only a plausible IP prefix.
			if strings.HasPrefix(entry, "udp:") || strings.HasPrefix(entry, "tcp:") {
				entry = entry[4:]
			}
			if host, _, err := net.SplitHostPort(entry); err == nil {
				entry = host
			}
		}
		ip := net.ParseIP(strings.Trim(entry, "[]"))
		if ip == nil {
			continue
		}
		if ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !cgnat.Contains(ip) {
			n++
		}
	}
	return n
}
