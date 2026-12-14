# CyberStrike skill attribution

ARTEX includes adapted skills derived from [CyberStrike](https://github.com/CyberStrikeus/CyberStrike)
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
| `attack-jwt` | `.cyberstrike/skill/attack-jwt/SKILL.md` | Replaced `attack_script` flows with stdlib Python forge helper + ARTEX traffic/evidence flow |
| `attack-ssrf` | `.cyberstrike/skill/attack-ssrf/SKILL.md` | Replaced local callback listener with ARTEX `dnslog`; added bounded-test and evidence rules |
| `attack-idor-automation` | `.cyberstrike/skill/attack-idor-automation/SKILL.md` | Replaced `attack_script` testers with captured-credential replay + `diff_identity` + `traffic_refs` |
| `attack-graphql` | `.cyberstrike/skill/attack-graphql/SKILL.md` | Replaced tester with curl/GraphQL queries; reframed DoS checks as bounded complexity probes |
| `recon-methodology` | `.cyberstrike/skill/recon-methodology/SKILL.md` | Rewritten for ARTEX's installed recon toolbox, asset graph, `ingest_scan_output` and `record_coverage` |

## Not imported

The upstream tree also contains third-party material with separate terms, including OWASP WSTG
content (CC-BY-SA-4.0) and CIS Benchmarks (proprietary/licensed). Those files are not copied here;
any future import must verify and carry its own license and provenance.

## Tooling

`scripts/import_cyberstrike_skills.py` is the allowlist importer for future skills. It flattens
`skills/<name>/SKILL.md`, normalizes frontmatter, attaches attribution, and refuses to write a
skill that still references `attack_script` without an explicit override. Run
`python scripts/import_cyberstrike_skills.py --check` to validate the imported set.
