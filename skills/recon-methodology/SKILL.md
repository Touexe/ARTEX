---
name: recon-methodology
description: "Invoke this skill for authorized reconnaissance on an in-scope target: passive and active subdomain/DNS discovery, live-host probing, content and parameter discovery, JavaScript review, and gated scanning with ARTEX's installed tools. Feeds findings into the asset graph and records coverage; does not exploit."
license: AGPL-3.0-only
compatibility: "ARTEX adapted from CyberStrike"
---

> **ARTEX adaptation notice.** Adapted from CyberStrike's skill `recon-methodology`
> (`.cyberstrike/skill/recon-methodology/SKILL.md`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).
> Source: https://github.com/CyberStrikeus/CyberStrike (AGPL-3.0-only;
> Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>). Changes: rewritten for the ARTEX
> executor image, recording proxy/noise policy, asset graph, scan-output ingestion and coverage
> ledger; uninstalled third-party CLI examples removed. See `../ATTRIBUTION-cyberstrike.md`.
>
> **ARTEX operating rules (override the source where they conflict)**
> - Work only inside the task's authorized scope and declared targets. Respect the noise profile,
>   approval gates and any program policy (if scanners are banned, stay passive).
> - Route traffic through the task proxy where the tool honours `HTTP_PROXY`; scanners in the image
>   are wrapped to apply ARTEX's scanner User-Agent and proxy/noise settings. Never use public
>   Interactsh/callback services; use the operator `dnslog` platform only.
> - Reconnaissance produces assets, facts and coverage entries — not confirmed findings. Never
>   report a vulnerability from a scanner banner, version string or template match alone.
> - Before claiming a route space or a risk area is exhausted, call `record_coverage` with the
>   required `discovery_artifact` (wordlist_run, nested_paths, parameters_tested, method_matrix,
>   static_docs_js_reviewed) or record `needs_follow_up`.

# Reconnaissance Methodology — ARTEX adaptation

## Objective

Map the authorized attack surface into ARTEX's asset graph and facts, identify live services,
routes, parameters and technologies, and hand off concrete, evidence-backed leads to the
vulnerability skills (`api-security`, `attack-*`). Recon stops at discovery unless the intent
explicitly includes testing.

## Installed toolbox (ARTEX image)

`subfinder`, `httpx`, `katana`, `ffuf`, `nuclei` (baked templates at `$NUCLEI_TEMPLATES_DIR` or
`/opt/nuclei-templates`), `dalfox`, `sqlmap`, `nmap`, `bbot` (see `Skill bbot-recon`),
`dig`/`host`/`whois`, `curl`, `jq`, `rg`, `python3`, `node`. Bundled ffuf wordlists live at
`/opt/wordlists/` in the image (`$WORDLISTS_DIR` in sandbox containers; `./wordlists/` locally):
`common.txt`, `api.txt`, `subdomains.txt`, `params.txt`. Larger SecLists sets can be fetched only
if the task's egress policy allows it; otherwise stay with the bundled lists.

Do not assume uninstalled tools (`amass`, `gau`, `waybackurls`, `whatweb`, `nikto`, `gobuster`,
etc.). If a technique below needs one, use the equivalent installed tool.

## Phase 0: Bootstrap scope and the asset graph

- Read the task/company scope and any existing assets with `list_assets` / `list_companies` before
  scanning so you do not duplicate work.
- If ScopeSentry sync is configured in the platform, its assets are already merged into the graph;
  use them as seeds instead of re-enumerating.
- Record newly discovered domains/subdomains/IPs/services/endpoints with `insert_assets` and
  durable observations with `record_fact` (declare `source`: `tool_output` for a tool's own
  result, `third_party_intel` for OSINT, `inference` for guesses). A target response never proves
  a goal on its own.

## Phase 1: Passive reconnaissance

```bash
# Certificate Transparency (third-party source; label harvested hosts as third_party_intel
# until resolved and placed in scope)
curl -s "https://crt.sh/?q=%25.target.com&output=json" | jq -r '.[].name_value' | sort -u

# Passive subdomain enumeration with the bundled subfinder
subfinder -d target.com -silent -o /tmp/subs_passive.txt
```

For broader passive/active event-graph recon use the existing `bbot-recon` skill (`Skill bbot-recon`);
it enforces program-policy modes, scope_distance handling and typed ingestion. Historical URL
sources (Wayback/CDX) can be queried with `curl` + `jq`:

```bash
curl -s "http://web.archive.org/cdx/search/cdx?url=target.com/*&output=json&fl=original&collapse=urlkey&limit=200" \
  | jq -r '.[1:][] | .[0]' | sort -u > /tmp/historical_urls.txt
```

Keep third-party hosts out of active testing until they are confirmed in the authorized scope.

## Phase 2: DNS, live hosts and ports

```bash
# DNS records
dig target.com ANY +noall +answer; dig target.com MX TXT NS +short

# Resolve discovered names and probe live HTTP(S) services (JSONL is ingestible)
cat /tmp/subs_passive.txt | httpx -silent -status-code -title -tech-detect -json -o /tmp/httpx.jsonl

# Crawl a live web target within depth/rate limits
katana -u https://target.com -d 3 -silent -jsonl -o /tmp/katana.jsonl

# Targeted service scan (keep it narrow; respect noise profile)
nmap -sV -sC -oX /tmp/nmap.xml target.com
```

Prefer small, in-scope target lists. Do not run `-p-` or aggressive timing against production
without explicit permission and the noise budget. Screenshots / JS-rendered crawling can use the
`playwright-cli` skill or the shared browser when enabled.

## Phase 3: Content, parameters and JavaScript

```bash
# Directory / file discovery with bundled wordlists
ffuf -u https://target.com/FUZZ -w "${WORDLISTS_DIR:-/opt/wordlists}/common.txt" \
  -mc 200,204,301,302,403 -rate 20 -of json -o /tmp/ffuf_dirs.json

# Parameter-name discovery on a known endpoint
ffuf -u "https://target.com/page?FUZZ=value" -w "${WORDLISTS_DIR:-/opt/wordlists}/params.txt" \
  -mc 200 -fs 0 -rate 20 -of json -o /tmp/ffuf_params.json

# API paths when the target exposes an API
ffuf -u https://target.com/FUZZ -w "${WORDLISTS_DIR:-/opt/wordlists}/api.txt" \
  -mc 200,204,301,302,401,403 -rate 20 -of json -o /tmp/ffuf_api.json
```

JavaScript review: fetch discovered script URLs (from katana JSONL or captured traffic) into a
workspace directory and extract strings/endpoints with `rg`; do not paste huge bundle content into
context. Useful patterns: `rg -o '(/api/[A-Za-z0-9_/{}/.-]+)'`, `rg -o '(wss?://[^"'\'' ]+)'`,
and secret-name patterns. Record discovered endpoints/parameters as assets and facts; a secret
found in JS is a lead to test whether it is valid and in scope, not automatically a finding.

## Phase 4: Gated scanning and deterministic ingestion

Run scanners through the recording proxy/UA wrappers and keep OOB disabled unless the operator's
`dnslog` platform is explicitly bound for that scan.

```bash
# Nuclei: local templates, no third-party OAST/interactsh, bounded rate
nuclei -u https://target.com \
  -t "${NUCLEI_TEMPLATES_DIR:-/opt/nuclei-templates}" \
  -ni -rl 20 -c 10 -jsonl -o /tmp/nuclei.jsonl

# SQLMap only if authorized and non-destructive parameters are used; never --risk=3/--level=5
# by default. Prefer a manual comparison first.
```

Parse scanner output with `ingest_scan_output` rather than reading raw files into context:

- nmap XML (`nmap.xml`), nuclei JSONL, httpx JSONL, ffuf JSON are accepted by the existing
  ingestion tool (call it with the output kind and path). bbot output uses `ingest_bbot`.
- Ingestion writes assets/facts deterministically; a nuclei match, open port or banner is a
  **lead** — verify manually with recorded traffic before reporting any finding.
- Record coverage with `record_coverage` per tested surface/risk area. Do not mark route
  discovery clean without a `discovery_artifact` covering the bundled wordlist, nested paths,
  parameter checks, HTTP method matrix and static doc/JS review.

## Phase 5: Handoff

- Summarize the attack surface, live services, routes, parameters, technologies and open gaps into
  facts/assets so the planner and later workers can pick up without repeating work.
- If the intent includes vulnerability testing, continue with the relevant skill (`api-security`,
  `attack-jwt`, `attack-ssrf`, `attack-idor-automation`, `attack-graphql`, etc.) and bind
  baseline/proof traffic for every finding.
- If a phase is blocked (e.g. egress denied for passive OSINT, missing tool), stop retrying and
  use `ask_operator` with the exact command you need run, or record `needs_follow_up` coverage.

## Recon flow

```
Scope/assets (list_assets, ScopeSentry) -> Passive discovery (subfinder, crt.sh, bbot/wayback)
  -> DNS + live probing (dig, httpx) -> Crawl/JS/params (katana, ffuf, rg)
  -> Targeted scans (nmap, nuclei -ni) -> ingest_scan_output / ingest_bbot
  -> record_fact + insert_assets + record_coverage -> handoff / deeper testing
```

## Wordlists (bundled)

| Purpose | Wordlist |
|---|---|
| Generic directories/files | `/opt/wordlists/common.txt` (`$WORDLISTS_DIR/common.txt`) |
| API paths | `/opt/wordlists/api.txt` |
| Subdomains | `/opt/wordlists/subdomains.txt` |
| Parameter names | `/opt/wordlists/params.txt` |

If a larger SecLists list is needed, fetch it only under the task's egress policy or ask the
operator; do not treat an unavailable list as a completed check.

## References

- [OWASP WSTG: Information Gathering](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering)
- [ProjectDiscovery docs: subfinder / httpx / katana / nuclei](https://docs.projectdiscovery.io/)
- `skills/bbot-recon/SKILL.md`, `skills/api-recon/SKILL.md` for ARTEX's native deep-recon skills
