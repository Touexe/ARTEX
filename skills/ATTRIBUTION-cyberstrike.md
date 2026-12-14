# CyberStrike skill attribution

ARTEX includes 21 adapted skills derived from
[CyberStrike](https://github.com/CyberStrikeus/CyberStrike)
(`CyberStrikeus/CyberStrike`, upstream commit `3687711a904bc931c1bdd8fe50c456c1133db1fd`).

- **Upstream license:** GNU Affero General Public License v3.0 only (AGPL-3.0-only),
  Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/> (see the upstream `LICENSE`).
- **ARTEX license:** GNU Affero General Public License v3.0 (see repository `LICENSE`).
- **Adaptation:** each imported skill keeps a per-skill `ATTRIBUTION.md`, carries an
  "ARTEX adaptation notice" header in `SKILL.md`, uses ARTEX-supported frontmatter only, replaces
  CyberStrike-only tools with ARTEX tools/image binaries, and adds ARTEX scope, evidence-binding
  and coverage rules.

## Imported skills

| ARTEX skill | Upstream path | Notes |
|---|---|---|
| `attack-jwt` | `.cyberstrike/skill/attack-jwt/SKILL.md` | Replaced scripted flows with stdlib Python forge helper + ARTEX traffic/evidence flow |
| `attack-ssrf` | `.cyberstrike/skill/attack-ssrf/SKILL.md` | Replaced local callback listener with ARTEX `dnslog`; bounded-test and evidence rules |
| `attack-idor-automation` | `.cyberstrike/skill/attack-idor-automation/SKILL.md` | Captured-credential replay + `diff_identity` + `traffic_refs` |
| `attack-graphql` | `.cyberstrike/skill/attack-graphql/SKILL.md` | curl/GraphQL probes; bounded complexity/DoS checks |
| `attack-cors` | `.cyberstrike/skill/attack-cors/SKILL.md` | Replaced scripted checker with curl origin probes; no-exfiltration rules |
| `attack-open-redirect` | `.cyberstrike/skill/attack-open-redirect/SKILL.md` | Manual curl redirect/OAuth checks; benign redirect-target rules |
| `attack-race-condition` | `.cyberstrike/skill/attack-race-condition/SKILL.md` | Bounded concurrent curl/Python on test objects only |
| `attack-rate-limit-bypass` | `.cyberstrike/skill/attack-rate-limit-bypass/SKILL.md` | Small bounded curl loops; impact-budget rules |
| `attack-ssti` | `.cyberstrike/skill/attack-ssti/SKILL.md` | curl detection/fingerprinting; read-only impact proof only |
| `attack-subdomain-takeover` | `.cyberstrike/skill/attack-subdomain-takeover/SKILL.md` | subfinder/httpx/dig/curl workflow; no claiming without written authorization |
| `attack-xxe` | `.cyberstrike/skill/attack-xxe/SKILL.md` | Replaced callback listener with `dnslog`; no DoS payloads or public OOB |
| `recon-methodology` | `.cyberstrike/skill/recon-methodology/SKILL.md` | Rewritten for ARTEX's installed recon toolbox, asset graph, `ingest_scan_output` and `record_coverage` |
| `attack-cache-poison` | `.cyberstrike/skill/attack-cache-poison/SKILL.md` | Imported with ARTEX operating rules; review target-specific tool needs |
| `attack-host-header` | `.cyberstrike/skill/attack-host-header/SKILL.md` | Imported with ARTEX operating rules |
| `attack-prototype-pollution` | `.cyberstrike/skill/attack-prototype-pollution/SKILL.md` | Imported with ARTEX operating rules |
| `attack-request-smuggling` | `.cyberstrike/skill/attack-request-smuggling/SKILL.md` | Imported with ARTEX operating rules; raw-socket/desync requests need a recording path |
| `attack-websocket` | `.cyberstrike/skill/attack-websocket/SKILL.md` | Imported with ARTEX operating rules; ARTEX no-DoS rule overrides upstream load examples |
| `ad-security` | `.cyberstrike/skill/ad-security/SKILL.md` | Imported with ARTEX operating rules; use tooling actually bound in the executor/MCP |
| `kerberos-attacks` | `.cyberstrike/skill/kerberos-attacks/SKILL.md` | Imported with ARTEX operating rules |
| `ebpf-attacks` | `.cyberstrike/skill/ebpf-attacks/SKILL.md` | Imported with ARTEX operating rules; privileged lab access when applicable |
| `llm-security` | `.cyberstrike/skill/llm-security/SKILL.md` | Imported with ARTEX operating rules |

## Not imported

The upstream tree also contains third-party material with separate terms, including OWASP WSTG
content (CC-BY-SA-4.0) and CIS Benchmarks (proprietary/licensed). Those files are not copied here;
any future import must verify and carry its own license and provenance.

The remaining flat CyberStrike skills whose workflows are built around CyberStrike-only hook/audit
tools (cloud/k8s/host post-exploitation and CI audit skills) are intentionally not imported until
their commands are rewritten for ARTEX's executor and tooling. Likewise, the nested WSTG/CIS/NIST/
MITRE trees are not imported because ARTEX's loader is flat; selected WSTG docs can be adapted
into category skills later.

## Tooling

`scripts/import_cyberstrike_skills.py` is the allowlist importer for future skills. It flattens
`skills/<name>/SKILL.md`, normalizes frontmatter, attaches attribution, and refuses to write a
skill that still references `attack_script` without an explicit override. Run
`python scripts/import_cyberstrike_skills.py --check` to validate the imported set.
