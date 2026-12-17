---
name: attack-graphql
description: "Invoke this skill for authorized GraphQL testing: introspection and schema mapping, unauthenticated or cross-user query/mutation authorization checks, field-suggestion leakage, and bounded query-complexity/batching probes. Uses curl against the captured endpoint and binds baseline/proof traffic before reporting."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `attack-graphql`
> (`.cyberstrike/skill/attack-graphql/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: frontmatter reduced to
> fields ARTEX parses; CyberStrike-only tester replaced with curl/GraphQL requests; complexity/DoS
> and destructive-mutation guidance bounded for ARTEX authorized testing. See
> `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route requests through the task's
>   recording proxy/egress controls; respect the noise profile, impact budget and approval gates.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded traffic
>   (`traffic_refs` with `baseline` and `proof` roles) and verbatim `evidence_quotes`;
>   `prove_goal` fails closed without verified evidence.
> - Use only test accounts/objects you own. Never run destructive mutations (deletions, mass
>   updates) against real users or data. Denial-of-service / load testing is out of scope unless
>   the engagement explicitly authorizes it with a written impact budget: probe complexity limits
>   with a handful of small queries, never alias bombs or large batches.
> - If a tool/command fails for an environmental reason, use `ask_operator`; do not guess around
>   the sandbox.

# GraphQL Vulnerability Testing — ARTEX adaptation

## Objective

Test the target's GraphQL endpoint for schema exposure and authorization/complexity weaknesses,
and prove actual unauthorized data access or state change with captured requests/responses.

## Phase 1: Discover the endpoint and baseline

1. Look for GraphQL endpoints in captured traffic (`traffic_search` `body_contains` for
   `graphql`, `__schema`, `operationName`) or common paths (`/graphql`, `/api/graphql`,
   `/v1/graphql`, `/query`).
2. Capture a normal baseline request/response (valid query or introspection as the app allows)
   through the proxy. Record its traffic ID and any auth headers/session.
3. Determine whether the endpoint is authenticated, which roles exist, and what a normal user
   can query (`traffic_get` on the baseline).

## Phase 2: Introspection / schema mapping

Try the full introspection query, then a trimmed one if it is blocked:

```bash
curl -s -X POST "https://TARGET/graphql" \
  -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { queryType { fields { name args { name type { name kind } } } } mutationType { fields { name args { name type { name kind } } } } types { name kind fields { name args { name type { name kind } } } } } }"}' \
  -o /tmp/gql_schema.json
```

If the full query is blocked, try minimal tiers:

```bash
curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name } } }"}'
curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" \
  -d '{"query":"{ __typename }"}'
```

Also check whether the endpoint accepts GET query parameters (`?query={__typename}`) and whether
the server exposes field suggestions in validation errors.

Introspection enabled is usually an informational/medium exposure unless the schema reveals
sensitive admin-only operations that are then proven accessible. Record the schema as a fact or
reference file, not in the report body verbatim.

## Phase 3: Authorization checks (baseline vs proof)

Use two identities where possible (`baseline` = authorized owner, `proof` = unauthenticated or
another role). Only query fields exposed by the schema; do not guess destructive mutations.

```graphql
# Unauthenticated or low-privilege attempt at an admin-only query
{ adminUsers { id email role } }

# Cross-user object access (replace with objects owned by your second test account)
{ user(id: "OTHER_USER_ID") { id email role } }
```

If a sensitive mutation exists, exercise it only against a disposable test object/account you
created (e.g. update a field on your own test record) and verify the effect with a read-back.
Never call delete-style mutations on accounts or data you do not own.

Compare the proof response with the baseline using `traffic_get` (or `diff_identity` when the
only difference is the credential). A validation error or `null` data is not proof; the proof is
another identity's data or an unauthorized action reflected in the response.

## Phase 4: Bounded complexity and batching probes

These checks look for missing query-cost controls without degrading the service. Keep counts
tiny and stop at the first sign of slowness or rate limiting.

```graphql
# Modest nested query to see whether a depth limit exists (start shallow, increase by one)
{ users { posts { comments { author { id } } } } }

# One invalid field to observe suggestions (information exposure only)
{ user { nonExistentField } }
```

```bash
# Small batch (2-3 benign operations) to see whether batching bypasses per-request limits
curl -s -X POST "https://TARGET/graphql" -H "Content-Type: application/json" \
  -d '[{"query":"{ __typename }"},{"query":"{ __typename }"}]'
```

Do **not** send large alias multiplications, deeply recursive fragments, or 50+ operation batches.
If the engagement explicitly permits availability testing, follow its written impact budget and
prefer operator-approved timing; otherwise record the missing limit as a `needs_follow_up` coverage
entry or hardening note rather than a confirmed finding.

## What constitutes a finding

| Finding | Severity | Proof |
|---------|----------|-------|
| Admin-only query or mutation accessible without auth / as low-priv role | Critical | Proof response returns admin data or completes an admin action on a test object |
| Other user's data accessible through a GraphQL query (BOLA/IDOR) | High | Proof response contains another test user's private fields; owner baseline shows ownership |
| Sensitive field exposed through schema + queryable without authorization | High | Field value returned to an unauthorized identity |
| Introspection/schema exposure only | Medium/Info | Schema dump; assess whether it leads to an actual authorization weakness |
| Missing query depth/cost limit demonstrated with a bounded probe | Low/Medium (hardening) | Response time/latency delta or server error under a small probe; avoid claiming DoS without authorized load testing |
| Batch requests bypassing rate limits | Medium | Small batch proof compared with single-request limiting; note actual impact |

## Evidence requirements (ARTEX)

1. **Baseline traffic**: normal authorized query/response (traffic ID).
2. **Proof traffic**: unauthorized or cross-user query/response showing the sensitive data or
   unauthorized state change (traffic ID). Keep both captured through the proxy.
3. Call `report_finding` with `vulnclass` (e.g. `graphql`, `idor`, `authz`), reproduced impact,
   and `traffic_refs` (`baseline` / `proof`). Attach verbatim `evidence_quotes` from the bound
   proof response via `update_finding_report`.
4. Call `record_coverage` with `risk_area` (e.g. `graphql-introspection`, `graphql-authz`,
   `graphql-complexity`), surface, actor and outcome/evidence. Mark negative results cleanly.

## Tools available in ARTEX

- `curl` via `Bash` (routed through the recording proxy; inherits proxy/CA settings).
- `traffic_search`, `traffic_get`, `traffic_blob`, `diff_identity`.
- `record_fact`, `record_coverage`, `report_finding`, `bind_finding_traffic`,
  `update_finding_report`, `insert_assets`, `list_assets`, `knowledge_lookup`.
- `ask_operator` for blocked network paths or missing tools.

## References

- [PortSwigger: GraphQL](https://portswigger.net/web-security/graphql)
- [HackerOne: GraphQL Security Guide](https://www.hackerone.com/vulnerability-management/graphql-security-guide)
- [OWASP WSTG: Testing GraphQL](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/12-API_Testing/01-Testing_GraphQL)
