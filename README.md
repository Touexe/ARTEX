# ARTEX (Touexe fork)

This repository is a fork of [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX), a self-hosted
platform for autonomous penetration testing.

This file describes only the changes in this fork. For the features, installation, configuration,
and operation of ARTEX, read the
[original README](https://github.com/BaaRai/ARTEX/blob/main/README.md).

## Changes in this fork

### OpSec check

**System → Settings → OpSec check** (or `GET /api/opsec`) audits the settings that identify your
deployment. This audit does not send traffic.

**Run active check** (or `POST /api/opsec/active`) tests the egress IP address, DNS blocklists,
the DNS resolver, and IPv6 exposure. You must configure the probes first. See
[docs/opsec-check.md](docs/opsec-check.md).

<p align="center">
  <img src="screenshots/opsec-check.png" alt="OpSec check" width="540">
</p>

### Fingerprint controls

| Variable | Effect |
| --- | --- |
| `ARTEX_SCANNER_UA` | Sets the User-Agent for the scanner wrappers. |
| `ARTEX_TARGET_FINGERPRINT` | `off` stops the automatic `GET` request to the goal URL at task creation. |
| `ARTEX_FINGERPRINT_PROBES` | Controls the extra `/login`, `/signup`, `/app`, and `/docs` probes. The default is off. `1` turns them on. `auto` uses the earlier console/CTF rule. |
| `ARTEX_UPDATE_CHECK_UA` | Replaces the User-Agent of the update check. |
| `ARTEX_PROXY_CHECK_UA` | Replaces the User-Agent of the proxy check. |
| `ARTEX_GLOBAL_PROXY_TEST_URL` | Replaces the URL for the global proxy test. An empty value turns off the third-party request. |

The panel image has wrappers for `ffuf`, `curl`, `httpx`, `nuclei`, `katana`, `dalfox`, `bbot`,
`sqlmap`, `wget`, and `git`. The worker image has wrappers for `ffuf`, `curl`, and `git` only.

The automatic `GET` request now obeys the noise profile. See [.env.example](.env.example) for all
variables, and [docs/http-fingerprints.md](docs/http-fingerprints.md) for the fingerprint audit.

Limits:

- An agent can bypass a wrapper if it calls the real program directly.
- WebFetch still sends `norma/0.4` as its User-Agent.
- The recording proxy certificate still identifies `mitmproxy`.

### CyberStrike skills

This fork adds 21 skills that are adapted from
[CyberStrike](https://github.com/CyberStrikeus/CyberStrike). The skills cover web attacks,
reconnaissance, Active Directory, Kerberos, eBPF, and LLM security. See
[skills/ATTRIBUTION-cyberstrike.md](skills/ATTRIBUTION-cyberstrike.md).

To import more skills, use `scripts/import_cyberstrike_skills.py`.

## Get this fork

Build the images from source. The prebuilt `ghcr.io/baarai/artex` images do not contain the changes
in this fork.

```bash
git clone -b feat/opsec-cyberstrike https://github.com/Touexe/ARTEX.git
cd ARTEX
cp .env.example .env    # set POSTGRES_PASSWORD and ARTEX_RUNNER_TOKEN
docker compose build artex artex-runner
docker compose --profile build-only build artex-worker artex-egress-proxy
docker compose up -d
```

## License and authorized use

The license is [AGPL-3.0](LICENSE), the same as the original project. Use ARTEX only on systems
that you own, or that you have explicit authorization to test. The
[original usage terms and disclaimer](https://github.com/BaaRai/ARTEX/blob/main/README.md#license-and-disclaimer)
apply.
