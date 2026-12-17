---
name: attack-idor-automation
description: "Invoke this skill for authorized Broken Access Control / IDOR testing: set up two accounts or roles, capture owner-vs-attacker requests, compare them with diff_identity, test bounded horizontal and vertical access changes, and bind baseline/proof traffic before reporting a finding."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `attack-idor-automation`
> (`.cyberstrike/skill/attack-idor-automation/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: frontmatter reduced to
> fields ARTEX parses; CyberStrike-only tester commands replaced with captured-traffic replay,
> `diff_identity`, and ARTEX evidence/coverage rules; destructive examples constrained. See
> `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route requests through the task's
>   recording proxy/egress controls; respect the noise profile, impact budget and approval gates.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded traffic
>   (`traffic_refs` with `baseline` and `proof` roles) and verbatim `evidence_quotes`;
>   `prove_goal` fails closed without verified evidence.
> - Test only with accounts/objects you own or are explicitly authorized to access. Do not delete,
>   modify or exfiltrate another user's real data to prove access; demonstrate the boundary with
>   the smallest read on at most a few objects, or a reversible change on an object created for
>   the test. A 200 response is not proof unless its content/action actually crosses the boundary.
> - Different credentials do not by themselves prove different users; establish account identity,
>   resource ownership and expected permissions separately.

# IDOR / Broken Access Control Testing — ARTEX adaptation

## Objective

Systematically test whether an identity can read or act on resources belonging to another
identity or role. Prove it with two real captures: the owner's **baseline** request/response and
the attacker's **proof** request/response.

## Phase 1: Prepare identities and captures

1. **Account A (owner)** — owns the resource under test (user, order, document, tenant object).
2. **Account B (attacker)** — same role (horizontal) or a different/lower role (vertical).
3. Authenticate both identities through the supported capture path: browser extension / shared
   browser capture, or `curl` through the recording proxy with credentials stored via
   `saveTaskCredential` (check `listTaskCredentials` and only when those tools are bound).
4. Find the owner's captured request with `traffic_search` (host is required; use URL/path or
   `body_contains` to narrow) and inspect it with `traffic_get`. Save its traffic ID as the
   **baseline** candidate.

## Phase 2: Replay and compare access

There is no separate automation binary in ARTEX; use the captured credentials/tokens with
bounded requests or browser sessions, then let the recording proxy capture each exchange.

```bash
# Attacker reads the owner's object (replace IDs/tokens with your test accounts)
curl -s -H "Authorization: Bearer $ATTACKER_TOKEN" "https://TARGET/api/users/VICTIM_ID" \
  -D /tmp/idor_headers.txt -o /tmp/idor_body.json
```

Then locate both requests in traffic and compare them:

```json
{"baseline_id": "<owner traffic id>", "comparison_id": "<attacker traffic id>"}
```

Call `diff_identity` with that JSON. It reports:

- both evidence IDs and status codes,
- `request_matches` (method, URL, non-credential headers, body),
- `credentials`: `same`, `different` or `not_observed`,
- `body_equal`, `changed_json_fields` (names only), and `limitations`.

Use `traffic_get` to inspect the actual bodies. A response that contains the owner's private
fields (email, order data, tokens, PII) while `credentials: different` is strong evidence. Two
identical public 404/200 pages are not.

For endpoints you construct rather than replay from a capture, make sure the request still goes
through the proxy (curl inherits the worker proxy environment) and search for the new traffic ID
before reporting.

## Phase 3: Manual access-control patterns (bounded)

**Horizontal IDOR (same role, different user):**

```bash
# Start from your own object IDs. Probe only a small neighboring set (e.g. own ID +/- 1..3),
# not a 1..100 enumeration, unless the written scope/impact budget allows it.
curl -s -H "Authorization: Bearer $ATTACKER_TOKEN" "https://TARGET/api/orders/OWN_ID"
curl -s -H "Authorization: Bearer $ATTACKER_TOKEN" "https://TARGET/api/orders/ADJACENT_ID"
```

**Vertical access (low privilege reaching higher privilege):**

```bash
curl -s -H "Authorization: Bearer $USER_TOKEN" "https://TARGET/api/admin/users"
curl -s -H "Authorization: Bearer $USER_TOKEN" "https://TARGET/api/admin/settings"
curl -s -H "Authorization: Bearer $USER_TOKEN" "https://TARGET/api/internal/reports"
```

**Method switching:** a GET may be blocked while another verb is not. Prefer read-only verbs
(POST search-style endpoints with a JSON body, HEAD, OPTIONS) over destructive ones. For writes,
only use objects/accounts you created for the test and use reversible values.

**Parameter pollution / override:** test duplicate IDs or body overrides against your own test
objects, e.g. a profile update or transfer endpoint owned by your test account. Do not move real
funds or alter another user's record.

**Object references to try when authorized:** sequential IDs, predictable UUIDs, nested resource
paths (`/users/{id}/orders/{order_id}`), and switching a tenant/org header or body field between
two test tenants.

## Phase 4: Response comparison checklist

Use `diff_identity` as above, then check in `traffic_get`:

- `credentials` is `different` (or the request is unauthenticated) and the request otherwise
  matches (`request_matches: true`, no proxy rewrite).
- The attacker's response contains the owner's resource data or confirms an action the attacker
  should not perform.
- The owner's baseline confirms the same resource exists and belongs to the owner.
- `limitations` is empty or understood (expired session, rewritten request, compressed/binary body).

If `diff_identity` reports limitations, fix the capture conditions (capture both with the same
method/body through the proxy, avoid proxy rewrites) rather than assuming a vulnerability.

## What constitutes a finding

| Finding | Severity | Proof |
|---------|----------|-------|
| Read another user's sensitive PII/private resource | Critical | Attacker response contains owner-only data; owner baseline shows same resource |
| Modify another user's data | Critical | Reversible change on a test object owned by another test account, confirmed by owner read-back |
| Delete another user's resource | Critical | Avoid destructive tests; demonstrate with a disposable test object if written scope permits |
| Access admin functionality as non-admin | Critical | Non-admin token returns admin data or performs admin action |
| Read non-sensitive data of another user | Medium | Attacker response differs from own-scope data with a clear boundary violation |

## Evidence requirements (ARTEX)

1. **Baseline traffic**: owner's request/response through the recording proxy (real traffic ID).
2. **Proof traffic**: attacker/unauthenticated request/response through the recording proxy
   (real traffic ID), ideally compared with `diff_identity` in the same task.
3. Call `report_finding` with `vulnclass` (`idor` / `bfla` / `access-control`), the concrete
   impact and `traffic_refs`:
   `[{"traffic_id": "<owner traffic>", "role": "baseline", "note": "owner accesses own resource"},
     {"traffic_id": "<attacker traffic>", "role": "proof", "note": "other identity receives the resource"}]`.
   Then read the bound bodies with `get_finding_traffic` and call `update_finding_report` with
   verbatim `evidence_quotes` copied from the proof response.
4. Call `record_coverage` for each tested surface with `risk_area` (e.g. `idor`, `bfla`),
   `actor` (which identity), `outcome`, and evidence/fact/traffic ID. Negative results are just as
   important to record as findings.

## Tools available in ARTEX

- `traffic_search`, `traffic_get`, `traffic_blob`, `traffic_messages`, `diff_identity`.
- `listTaskCredentials`, `saveTaskCredential` (when bound) for storing test account credentials.
- `curl` / browser tools for requests through the recording proxy.
- `record_fact`, `record_coverage`, `report_finding`, `bind_finding_traffic`,
  `get_finding_traffic`, `update_finding_report`, `insert_assets`, `list_assets`.

## References

- [OWASP WSTG: Testing for Insecure Direct Object References](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/05-Authorization_Testing/04-Testing_for_Insecure_Direct_Object_References)
- [PortSwigger: Access Control / IDOR](https://portswigger.net/web-security/access-control/idor)
- [OWASP API Security: BOLA](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
