# Attribution: attack-ssrf

- **Upstream project:** CyberStrike (https://github.com/CyberStrikeus/CyberStrike)
- **Upstream path:** `.cyberstrike/skill/attack-ssrf/SKILL.md`
- **Upstream commit:** `3687711a904bc931c1bdd8fe50c456c1133db1fd`
- **Upstream license:** AGPL-3.0-only — Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>
- **ARTEX license:** AGPL-3.0-only (see repository `LICENSE`)
- **Changes:** Replaced the local `attack_script ssrf_listener` callback flow with the operator-configured ARTEX `dnslog` tool; kept SSRF phases, metadata and bypass payloads; added bounded-test, redaction and evidence-binding rules (baseline/proof traffic, `record_coverage`).
