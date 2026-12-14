---
name: attack-race-condition
description: "Invoke this skill for authorized race-condition / TOCTOU testing: pick state-changing endpoints, send bounded concurrent requests on test objects, analyze duplicate-success responses, and bind baseline/proof evidence. Respects ARTEX impact budgets and non-destructive rules."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `attack-race-condition`
> (`.cyberstrike/skill/attack-race-condition/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: frontmatter reduced to
> fields ARTEX parses; automated race tester replaced with bounded concurrent curl/Python steps;
> ARTEX evidence, non-destructive and impact-budget rules added. See `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route requests through the task's
>   recording proxy/egress controls; respect the noise profile, impact budget and approval gates.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded traffic
>   (`traffic_refs` with `baseline` and `proof` roles) and verbatim `evidence_quotes`;
>   `prove_goal` fails closed without verified evidence.
> - Race testing is a form of load; keep concurrency small (start with 2-10), never run against
>   production payment/transfer flows with real value, and only use endpoints and objects you own
>   or created for the test (test coupon, test account, test order). Stop if the service degrades
>   or rate-limits; record a `needs_follow_up` coverage item rather than escalating.
> - Do not attempt to double-spend, move real funds, or modify another user's balance. Prove the
>   mechanism on an isolated test object (or a lab target) and report the observed effect.

# Race Condition / TOCTOU Attack — ARTEX adaptation

## Objective

Test whether concurrent requests can bypass a check-then-act (TOCTOU) validation, such as a
single-use coupon, a one-time claim, a vote limit, or an account-state transition. The finding is
a **state effect** (two successes where only one should be possible) demonstrated on a test object.

## Phase 1: Identify candidates

State-changing operations worth reviewing in captured traffic and app behavior:
- coupon/promo redemption, one-time claim, bonus claim
- invite/referral acceptance, vote/like counters
- account/profile transitions (email verification, MFA state, trial upgrade)
- file or resource creation with uniqueness constraints
- inventory/purchase/reservation flows (lab/test objects only)

Prefer endpoints where the server enforces a limit that is visible in a single request
(e.g. "already redeemed", 409/400 on the second sequential call). Establish that baseline first.

## Phase 2: Baseline sequential check

```bash
# First call succeeds on a fresh test object; second sequential call should fail
curl -s -i -X POST "https://TARGET/api/redeem" \
  -H "Authorization: Bearer $TEST_TOKEN" -H "Content-Type: application/json" \
  -d '{"coupon":"TEST-CODE"}' | head -30
```

If a sequential second request also succeeds, that is a broken access/business-logic issue, not a
race. If the second request is rejected, you have a control for the race test.

## Phase 3: Bounded concurrent requests

Use a fresh test object for each trial. Keep concurrency low (start at 5) and obey the noise
profile and approval gates. `curl` via `xargs -P` sends real concurrent requests through the
worker's proxy environment; each exchange is captured.

```bash
# Prepare a fresh test coupon/object first, then fire N concurrent requests
seq 1 5 | xargs -P 5 -I{} curl -s -o /tmp/race_{}.out -w "%{http_code}\n" \
  -X POST "https://TARGET/api/redeem" \
  -H "Authorization: Bearer $TEST_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"coupon":"RACE-TEST-CODE"}' | sort | uniq -c
```

For endpoints needing closer synchronization, a small stdlib Python script with threads/barrier
can align request start times; keep the request count small:

```python
# /tmp/race_sync.py - edit URL/token/body; start with count=5
import threading, urllib.request, os
url = "https://TARGET/api/claim"
token = os.environ["TEST_TOKEN"]
body = b'{"item":"test-claim"}'
count = 5
barrier = threading.Barrier(count)
results = []
def fire():
    req = urllib.request.Request(url, data=body, method="POST",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    barrier.wait()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            results.append((r.status, r.read()[:200]))
    except Exception as e:
        results.append((getattr(e, "code", 0), str(e)[:200]))
threads = [threading.Thread(target=fire) for _ in range(count)]
[t.start() for t in threads]; [t.join() for t in threads]
for status, text in results: print(status, text)
```

The Python client uses the environment proxy automatically (`urllib` honours `HTTP_PROXY` /
`HTTPS_PROXY`); confirm traffic appears in `traffic_search` afterward. Prefer `curl` when unsure.

## Phase 4: Analyze state, not just status codes

After the burst, read back the state with a normal request:

- Count how many "success" responses occurred (e.g. 2 of 5 returned 200 "redeemed").
- Check the object state: coupon marked used once or balance incremented once?
- Duplicate records/notifications/charges created?
- Compare status/body with a sequential control.

A status code difference alone can be noise; a persistent state change (second read shows the
effect) is the proof. Record the state read-back traffic and any command output as a fact.

## Phase 5: Rate-limit / one-time action race

Do not use real victim accounts. Use a test account you created and a small concurrency (e.g. 5)
to see whether a single-use action can be claimed multiple times or a rate limit is bypassed.
This overlaps with `attack-rate-limit-bypass`; keep both bounded and record coverage for each.

## What constitutes a finding

| Finding | Severity | Proof |
|---------|----------|-------|
| Financial double-spend / duplicate transfer | Critical | Only on isolated test values; state read-back shows duplicate credit |
| Coupon/one-time claim accepted multiple times | High/Medium | 2+ successes on a test object plus read-back state |
| Privilege/state transition applied more than once | High | Read-back shows duplicate state effect |
| Rate limit bypassed via race | Medium | More successes than the limit allows, compared with sequential control |
| Duplicate non-sensitive record creation | Low/Medium | Read-back shows duplicate rows on a test object |

## Evidence requirements (ARTEX)

1. **Baseline traffic**: sequential control (first success, second rejected) or the pre-race
   state read, captured in the recording proxy.
2. **Proof traffic**: the concurrent requests and responses showing multiple successes, plus a
   read-back traffic record proving the state changed more than once. Use `traffic_search` to
   collect the IDs; bind relevant requests as `baseline` / `proof` / `verification`.
3. Call `report_finding` with `vulnclass: "race-condition"`, reproduced impact and `traffic_refs`.
   Quote exact lines from the bound proof response in `evidence_quotes` when calling
   `update_finding_report`.
4. Call `record_coverage` with `risk_area: "race-condition"`, surface, actor, outcome and
   evidence/fact ID.

## Tools available in ARTEX

- `curl`, Python 3 stdlib via `Bash` (through the recording proxy environment).
- `traffic_search`, `traffic_get`, `traffic_blob`, `diff_identity`.
- `record_fact`, `record_coverage`, `report_finding`, `bind_finding_traffic`,
  `update_finding_report`, `ask_operator` for blocked paths.

## References

- [PortSwigger: Race Conditions](https://portswigger.net/web-security/race-conditions)
- [James Kettle: Smashing the State Machine](https://portswigger.net/research/smashing-the-state-machine)
- [OWASP WSTG: Business Logic Testing](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/)
