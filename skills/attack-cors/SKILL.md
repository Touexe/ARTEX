---
name: attack-cors
description: "Invoke this skill for authorized CORS misconfiguration testing: origin reflection, null origin, subdomain/prefix bypasses, credential leakage checks and impact verification. Uses curl against captured endpoints and binds baseline/proof traffic before reporting a finding."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `attack-cors`
> (`.cyberstrike/skill/attack-cors/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: frontmatter reduced to
> fields ARTEX parses; CyberStrike-only checker command replaced with curl probes; ARTEX
> evidence, scope and coverage rules added. See `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route requests through the task's
>   recording proxy/egress controls; respect the noise profile, impact budget and approval gates.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded traffic
>   (`traffic_refs` with `baseline` and `proof` roles) and verbatim `evidence_quotes`;
>   `prove_goal` fails closed without verified evidence.
> - Do not send victim data to an external host you do not control. Use an operator-configured
>   `dnslog` host or a local PoC page for demonstration, and never exfiltrate real user data.

# CORS Misconfiguration Attack — ARTEX adaptation

## Objective

Identify Cross-Origin Resource Sharing misconfigurations that let another origin read sensitive
data or invoke credentialed requests, and prove the impact with captured request/response facts.

## Phase 1: Origin reflection detection

Use curl through the recording proxy (do not follow redirects) and inspect the
`Access-Control-*` headers. Start from a captured authenticated request when possible so cookies
and endpoint-specific headers are realistic.

```bash
# Baseline: no Origin header (or the legitimate app origin)
curl -s -D - -o /dev/null "https://TARGET/api/profile"

# Arbitrary attacker origin
curl -s -D - -o /dev/null -H "Origin: https://evil.example" "https://TARGET/api/profile"

# Null origin
curl -s -D - -o /dev/null -H "Origin: null" "https://TARGET/api/profile"

# HTTP downgrade / sibling subdomain
curl -s -D - -o /dev/null -H "Origin: http://TARGET" "https://TARGET/api/profile"
curl -s -D - -o /dev/null -H "Origin: https://sub.TARGET" "https://TARGET/api/profile"
```

Look for:
- `Access-Control-Allow-Origin` reflecting the supplied origin (not just `*`),
- `Access-Control-Allow-Credentials: true`,
- whether `Vary: Origin` is present,
- the data actually returned by the endpoint (sensitive profile fields, tokens, order data).

## Phase 2: Bypass variations

```bash
# Prefix / suffix matching bypasses
curl -s -D - -o /dev/null -H "Origin: https://TARGET.evil.example" "https://TARGET/api/profile"
curl -s -D - -o /dev/null -H "Origin: https://evil-TARGET" "https://TARGET/api/profile"

# Odd character bypasses
curl -s -D - -o /dev/null -H "Origin: https://TARGET_.evil.example" "https://TARGET/api/profile"
curl -s -D - -o /dev/null -H "Origin: https://TARGET%60.evil.example" "https://TARGET/api/profile"

# Encoded / CRLF-looking values (send as data; do not expect proxy/header decoding)
curl -s -D - -o /dev/null -H "Origin: https://evil.example%0d%0a" "https://TARGET/api/profile"
```

A reflected origin **without** `Access-Control-Allow-Credentials: true` cannot read
credentialed responses in a browser; treat it as lower severity and verify whether the endpoint
returns data without cookies.

## Phase 3: Impact verification

A CORS misconfiguration is only a finding when a browser on a different origin can read
meaningful data or perform a credentialed action.

1. Capture the proof request with the malicious `Origin` header and the response showing
   `Access-Control-Allow-Origin` reflecting it **and** `Access-Control-Allow-Credentials: true`
   from a sensitive endpoint.
2. If you need a browser demonstration, use the shared browser or a local HTML page served from
   an origin you control; point the exfiltration target at an operator-approved `dnslog` host or
   keep the response local (console/screenshot). Do not stand up a public collector for real user
   data.
3. Compare baseline vs proof with `traffic_get` (or `diff_identity` only if the only difference is
   credentials). CORS headers themselves are the primary evidence; the sensitive response body
   justifies the severity.

## What constitutes a finding

| Condition | Severity | Notes |
|-----------|----------|-------|
| Arbitrary origin reflected + credentials allowed on sensitive data | Critical | Needs proof the endpoint returns private data |
| Arbitrary origin reflected, no credentials | Medium/Low | Only matters if data is non-credentialed but private |
| `null` origin accepted + credentials allowed | High | Browser sandboxed iframes/data URLs can send `Origin: null` |
| Subdomain/prefix origin reflected + credentials | High | Verify the bypassed origin really reflects |
| Wildcard `*` with credentials | Medium/Low | Browsers reject `*` with credentials; check actual behavior |
| Reflected origin + credentials on public data only | Low/Info | Hardening note unless chained |

## Evidence requirements (ARTEX)

1. **Baseline traffic**: request/response without the malicious origin (or with a benign origin).
2. **Proof traffic**: request with the malicious `Origin` header plus the target's response with
   the reflected `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials: true`
   headers. Both captured through the recording proxy.
3. Call `report_finding` with `vulnclass: "cors"`, the reproduced impact and `traffic_refs`:
   baseline role `baseline`, malicious-origin request role `proof`; include exact
   `evidence_quotes` from the bound proof response via `update_finding_report`.
4. Call `record_coverage` with `risk_area: "cors"`, surface, actor and outcome (`reported`,
   `no_issue_found` with a traffic/fact ID, `ruled_out`, `not_applicable`, `needs_follow_up`).

## Tools available in ARTEX

- `curl` (through the recording proxy), shared browser / `playwright-cli` for browser verification.
- `traffic_search`, `traffic_get`, `traffic_blob`, `diff_identity`.
- `record_fact`, `record_coverage`, `report_finding`, `bind_finding_traffic`,
  `update_finding_report`, `dnslog` (operator-configured callback host only).

## References

- [PortSwigger: CORS](https://portswigger.net/web-security/cors)
- [OWASP WSTG: Testing Cross Origin Resource Sharing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing)
