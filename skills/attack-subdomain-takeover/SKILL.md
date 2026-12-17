---
name: attack-subdomain-takeover
description: "Invoke this skill for authorized subdomain-takeover testing: enumerate subdomains, inspect CNAME records, fingerprint unclaimed cloud services with dig/curl/httpx, and report dangling DNS with evidence. Does not claim third-party resources without explicit written authorization."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `attack-subdomain-takeover`
> (`.cyberstrike/skill/attack-subdomain-takeover/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: frontmatter reduced to
> fields ARTEX parses; CyberStrike-only checker replaced with dig/curl/httpx/subfinder steps;
> resource-claiming rules tightened for ARTEX scope/authorization controls. See
> `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Stay inside the task's authorized scope and declared targets. Route HTTP requests through the
>   recording proxy/egress controls; respect the noise profile, impact budget and approval gates.
> - A lead is not a finding. Report only reproduced impact, bound to real recorded traffic
>   (`traffic_refs` with `baseline` and `proof` roles) and verbatim `evidence_quotes`;
>   `prove_goal` fails closed without verified evidence.
> - **Do not create accounts, buckets, repositories, apps, or DNS resources on third-party
>   services to claim a subdomain** unless the written engagement explicitly authorizes claiming
>   and the operator approves. A dangling CNAME with a matching unclaimed-service banner is
>   sufficient to report the risk; claiming is a separate, potentially harmful action.
> - Enumerate only in-scope domains. Third-party OSINT sources are queried about the target and
>   their results stay `third_party_intel` until resolved and in scope.

# Subdomain Takeover — ARTEX adaptation

## Objective

Find subdomains whose DNS points to an unclaimed third-party service (or a service that can be
re-registered) and prove it with DNS records plus the service's unclaimed-resource response.

## Phase 1: Enumerate in-scope subdomains

Use the installed tools and the task's existing asset graph first (`list_assets`).

```bash
# Passive enumeration with subfinder (in scope only)
subfinder -d target.com -silent -o /tmp/subs.txt

# Certificate Transparency as a third-party source (label as third_party_intel until resolved)
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u >> /tmp/subs.txt

# Deduplicate; optionally probe live HTTP(S) with httpx
sort -u /tmp/subs.txt -o /tmp/subs.txt
httpx -l /tmp/subs.txt -silent -status-code -title -tech-detect -json -o /tmp/httpx_subs.jsonl
```

For broader discovery use the `bbot-recon` skill or `ffuf` with the bundled subdomain wordlist
against the authorized DNS resolver only when active DNS brute force is within policy
(`$WORDLISTS_DIR/subdomains.txt`). Keep brute-force rates low.

## Phase 2: Inspect CNAME records

```bash
# Resolve CNAME chain for candidate subdomains
while read -r host; do
  cname=$(dig +short CNAME "$host")
  if [ -n "$cname" ]; then
    echo "$host -> $cname"
  fi
done < /tmp/subs.txt > /tmp/cnames.txt
cat /tmp/cnames.txt
```

Also check the HTTP response body/title for unclaimed-service fingerprints using `curl` or the
httpx output:

```bash
curl -s -D - "https://subdomain.target.com/" | head -40
```

Common fingerprints indicating an unclaimed resource (verify each against the current provider):
- GitHub Pages: "There isn't a GitHub Pages site here" / 404 with repository name
- Heroku: "No such app"
- AWS S3: `NoSuchBucket` XML error (or `BucketName` in the error)
- Azure Web Apps / Cloud Services: "Error 404 - Web app not found" / "Sorry, the page you are looking for is not available"
- Netlify / Vercel / Fastly / Fly.io / Bitbucket / Surge / Ghost / Pantheon / Zendesk / Cargo: provider-specific "not found / unclaimed" page
- Other services listed in the community "can-i-take-over-xyz" project

For cloud storage buckets referenced by the app (S3/Azure Blob/GCS), test read/list behavior
only within scope and without writing:

```bash
# AWS S3 website/REST endpoint pattern (read-only HEAD/GET)
curl -s -I "https://BUCKET.s3.amazonaws.com/"
curl -s "https://BUCKET.s3.amazonaws.com/?list-type=2" | head -20
```

Avoid broad bucket guessing; check names that appear in the app's HTML/JS/captured traffic
(`traffic_search` `body_contains` for bucket hostnames).

## Phase 3: Confirm the dangling state (no claiming)

Confirm:
1. the CNAME points to a third-party service endpoint;
2. the service response indicates the resource is not claimed / does not exist;
3. the subdomain is in scope and you have not modified anything.

Capture the DNS output (`dig` command output) as a fact (`record_fact`, source `tool_output`).
For the HTTP fingerprint, make sure the request goes through the recording proxy if the host is
in scope, then collect the traffic ID with `traffic_search` (URL contains the subdomain or host
filter). If you cannot reach it through the proxy, keep the command output as a fact and note the
limitation.

## Phase 4: Impact and claiming policy

A dangling CNAME alone is a medium-risk finding; takeover severity depends on whether the
subdomain hosts cookies, OAuth redirect URIs, CSP allowlists, or is otherwise trusted.
If the engagement explicitly authorizes takeover for proof, coordinate with the operator first,
use a harmless proof page, and record exactly what was created so it can be removed. Otherwise
stop at the dangling-resource proof and report the risk.

## What constitutes a finding

| Finding | Severity | Proof |
|---------|----------|-------|
| Subdomain takeover with proof content served | High/Critical | Only if claiming is explicitly authorized; captured proof page |
| Dangling CNAME to unclaimed service (takeover-ready) | Medium/High | CNAME record + unclaimed-service HTTP fingerprint |
| Public-write cloud storage | Critical | Only if authorized; show read/write proof on a test object |
| Public-list/read cloud storage with sensitive data | High | Captured listing/data response; avoid downloading more than needed |
| Dangling CNAME with no matching fingerprint | Low/Info | DNS record only; mark as needs follow-up |

## Evidence requirements (ARTEX)

1. **DNS proof**: `dig +short CNAME`/NS output recorded as a `tool_output` fact; include the
   subdomain and target in the finding description.
2. **HTTP fingerprint traffic**: captured request/response for the unclaimed-service page when
   reachable via the recorder (baseline can be a normal in-scope host page or a non-dangling
   sibling subdomain). Bind using `traffic_refs` when captured; otherwise cite the fact ID and
   command output.
3. Call `report_finding` with `vulnclass: "subdomain-takeover"`, reproduced impact and
   evidence. Add exact `evidence_quotes` from bound traffic when available.
4. Call `record_coverage` with `risk_area: "subdomain-takeover"` and outcome/evidence for each
   tested subdomain or batch; record negative results.

## Tools available in ARTEX

- `subfinder`, `httpx`, `dig`, `curl`, `ffuf` (bundled wordlists), `bbot` (`Skill bbot-recon`).
- `traffic_search`, `traffic_get`, `insert_assets`, `list_assets`.
- `record_fact`, `record_coverage`, `report_finding`, `bind_finding_traffic`,
  `update_finding_report`, `ask_operator` for provider/CLI blockers.

## References

- [Can I Take Over XYZ](https://github.com/EdOverflow/can-i-take-over-xyz)
- [HackerOne: Subdomain Takeover Guide](https://www.hackerone.com/vulnerability-management/guide-subdomain-takeovers)
- [OWASP WSTG: Testing for Subdomain Takeover](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover)
