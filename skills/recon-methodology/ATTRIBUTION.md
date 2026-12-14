# Attribution: recon-methodology

- **Upstream project:** CyberStrike (https://github.com/CyberStrikeus/CyberStrike)
- **Upstream path:** `.cyberstrike/skill/recon-methodology/SKILL.md`
- **Upstream commit:** `3687711a904bc931c1bdd8fe50c456c1133db1fd`
- **Upstream license:** AGPL-3.0-only — Copyright (C) 2026 Cyberstrike <https://cyberstrike.io/>
- **ARTEX license:** AGPL-3.0-only (see repository `LICENSE`)
- **Changes:** Rewrote the methodology around ARTEX's installed toolbox (subfinder, httpx, katana, ffuf, nuclei, nmap, bbot, dig, curl, jq, rg), bundled wordlists, recording proxy/noise policy, asset graph (`insert_assets`/`record_fact`), deterministic scan ingestion (`ingest_scan_output`/`ingest_bbot`) and `record_coverage` discovery-artifact requirements; removed examples that depend on tools not present in the image.
