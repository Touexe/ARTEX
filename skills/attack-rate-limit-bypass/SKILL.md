---
name: attack-rate-limit-bypass
description: "Invoke this skill for authorized rate-limit testing: establish the normal limit with a small baseline, try bounded IP/header/path/method bypass variants, and record whether requests succeed beyond the limit. Respects ARTEX noise and impact budgets; binds baseline/proof traffic."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `attack-rate-limit-bypass`
> (`.cyberstrike/skill/attack-rate-limit-bypass/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: frontmatter reduced to
> fields ARTEX parses; CyberStrike-only rate-limit/WAF scripts replaced with small curl loops;
> ARTEX noise, impact-budget, scope and evidence rules added. See `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route requests through the task's
>   recording proxy/egress controls; respect the noise profile, impact budget and approval gates.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded traffic
>   (`traffic_refs` with `baseline` and `proof` roles) and verbatim `evidence_quotes`;
>   `prove_goal` fails closed without verified evidence.
> - Rate-limit and lockout testing is a form of load. Use a test account/endpoint you are
>   authorized to test, start with tiny counts (e.g. 5-15), and stop if the service degrades,
>   locks a real account, or rate-limits. Never perform credential stuffing or brute-force real
>   credentials; use a clearly wrong test password or your own test account.
> - Denial-of-service testing is out of scope unless the written engagement explicitly allows it.

# Rate Limit Bypass — ARTEX adaptation

## Objective

Determine whether a rate limit or lockout control on a sensitive endpoint can be bypassed with
header, path, method, or parameter variations. Prove it by comparing a baseline limited sequence
with a bypass sequence that succeeds beyond the limit.

## Phase 1: Establish the normal limit (baseline)

Pick an endpoint where abuse matters (login, OTP verification, password reset, coupon/claim,
message send) with a test account.

```bash
# Send a small sequential series and watch status codes; stop as soon as the limit triggers
for i in $(seq 1 8); do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://TARGET/api/login" \
    -H "Content-Type: application/json" \
    -d '{"email":"test@example.com","password":"wrong-password"}'
done | sort | uniq -c
```

Record: how many requests are allowed, the limiting response (429/403/redirect), and any
`Retry-After` header. Do not continue sending if the target or account starts behaving abnormally.

## Phase 2: Header / IP-trust variants

Test a few representative headers that some backends trust for client identity. Keep each test
to a small number of requests; the point is whether the counter resets, not volume.

```bash
# Rotate X-Forwarded-For across a handful of values
for ip in 203.0.113.10 203.0.113.11 203.0.113.12 203.0.113.13; do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://TARGET/api/login" \
    -H "Content-Type: application/json" \
    -H "X-Forwarded-For: $ip" -H "X-Real-IP: $ip" \
    -d '{"email":"test@example.com","password":"wrong-password"}'
done

# Trusted-localhost style headers
curl -s -o /dev/null -w "%{http_code}\n" -X POST "https://TARGET/api/login" \
  -H "X-Forwarded-For: 127.0.0.1" -H "Content-Type: application/json" \
  -d '{"email":"test@example.com","password":"wrong-password"}'
```

Other bounded variants: `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL`,
`X-Custom-IP-Authorization`, `True-Client-IP`, `CF-Connecting-IP`. Note that GET requests with
`X-Forwarded-For` are NOT bypassed if the backend ignores the header.

## Phase 3: Path / URL / method manipulation

```bash
# Path/encoding and method variations of the same protected endpoint
curl -s -o /dev/null -w "%{http_code}\n" "https://TARGET/API/LOGIN"
curl -s -o /dev/null -w "%{http_code}\n" "https://TARGET/Api/Login"
curl -s -o /dev/null -w "%{http_code}\n" "https://TARGET/api/login/"
curl -s -o /dev/null -w "%{http_code}\n" "https://TARGET//api//login"
curl -s -o /dev/null -w "%{http_code}\n" -X PUT "https://TARGET/api/login"
```

Also check case-insensitive matching, trailing dots/slashes, path parameters, duplicate query
keys, and cache-busting query strings where the limiter is keyed on the full URL. A different
status code alone is not a bypass — verify the sensitive operation is actually accepted beyond
the limit.

## Phase 4: Account/identity distribution (authorized test only)

Only when testing account lockout behaviour with accounts you own: distribute a few requests
across two or three of your own test identities or sessions. Never target another user's account,
and never attempt to guess real credentials. Record the result as a lockout-control observation.

## Phase 5: WAF/encoding variants

Replace the missing CyberStrike helper with manual payload variants when a WAF blocks a benign
test string: change case, URL-encode, double-encode, add comments or whitespace relevant to the
endpoint parser. Test only a handful of variants and verify the request reaches the application
(e.g. different error message or accepted payload). Do not run automated fuzzing campaigns.

## What constitutes a finding

| Finding | Severity | Proof |
|---------|----------|-------|
| Rate limit bypass on OTP/2FA verification | Critical | Multiple verification attempts accepted beyond the limit on your own test account |
| Rate limit bypass on login/password reset | High | More attempts accepted than baseline allows; same test account |
| Rate limit bypass on financial/claim operation | High/Critical | Only on test objects; state effect observed |
| Bypass on non-sensitive endpoint | Low | Hardening observation only |

A changed response code that does not reach the protected logic is not a bypass. The proof is a
sensitive action still accepted after the limit should have triggered.

## Evidence requirements (ARTEX)

1. **Baseline traffic**: the limited sequence showing the normal threshold response (captured
   through the recording proxy). Include the first limiting response as the baseline/control.
2. **Proof traffic**: the bypass sequence showing requests accepted beyond the threshold using
   the tested variant, plus a success response demonstrating the protected action still works.
   Capture both through the proxy and find IDs with `traffic_search`.
3. Call `report_finding` with `vulnclass: "rate-limit"`, reproduced impact and `traffic_refs`
   (`baseline` / `proof` / `verification`). Attach exact `evidence_quotes` from the bound proof
   response via `update_finding_report`.
4. Call `record_coverage` with `risk_area: "rate-limit"`, surface, actor, outcome and evidence ID.

## Tools available in ARTEX

- `curl` through the recording proxy; small Python/stdlib scripts if needed.
- `traffic_search`, `traffic_get`, `traffic_blob`, `diff_identity`.
- `record_fact`, `record_coverage`, `report_finding`, `bind_finding_traffic`,
  `update_finding_report`, `ask_operator`.

## References

- [OWASP: Rate Limiting](https://owasp.org/www-community/controls/Rate_Limiting)
- [PortSwigger: Brute-force attacks / rate limits](https://portswigger.net/web-security/authentication/password-based)
- [OWASP WSTG: Testing for Weak Lock Out Mechanism](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/04-Authentication_Testing/03-Testing_for_Weak_Lock_Out_Mechanism)
