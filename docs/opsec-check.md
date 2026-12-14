# OpSec check

`GET /api/opsec` returns a read-only configuration audit of the fingerprints
ARTEX can leave. The same report is rendered by **System → Settings → OpSec
check**.

The check is deliberately passive. It reads the process environment, the live
manager state and `/etc/resolv.conf`; it does **not** send a request to a target,
a proxy, an echo service or any other third party. That keeps the audit from
becoming the leak it is trying to find.

![OpSec check card](../screenshots/opsec-check.png)

## What it reports

| Check | What it means |
|---|---|
| `isolation` | Whether the startup isolation self-test passed. A degraded start is critical. |
| `target_ua` | `ARTEX_TARGET_USER_AGENT` is unset, invalid, or set while the noise profile is `off` (so it is not applied). |
| `scanner_ua` | `ARTEX_SCANNER_UA` is unset, so the image wrappers leave ffuf/curl/httpx/nuclei/bbot/sqlmap defaults in place. |
| `target_fingerprint` | The automatic task-creation GET, and whether the extra `/login /signup /app /docs` probes are enabled. |
| `traffic_capture` | Capture is on, so HTTPS is re-signed by the recording CA and re-originated with Go TLS. |
| `panel_egress` | Panel-side clients (WebFetch, HTTP custom tools, enrich, target fingerprint) leave from the panel host; in sandbox mode Bash/scanners use the task proxy. Warns when no global proxy is configured. |
| `ambient_proxy` | `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` are present in the panel environment, so some clients may use them implicitly. |
| `dns_egress` | DNS enrichment resolves directly, not through the HTTP proxy. Warns on public resolvers and suggests `ARTEX_DNS_RESOLVERS=off` or an internal resolver. |
| `llm_session_header` | One or more LLM profiles send the internal transcript ID (for example `exp12-worker-i34`) in a session-routing header. |
| `llm_recording` | Raw prompts, responses, tool output and session IDs are stored, and task archives include `database/llm_records.ndjson`. |
| `noa_archive` | noa originals are stored under `data/noa/<session ID>` and are not part of the task-delete/archive paths in this version. |
| `browser` | The shared Chromium is on: headless, `navigator.webdriver`, no anti-bot flags. |
| `update_check` | The opt-in GitHub update check is on. |
| `global_proxy_test` | The global-proxy test contacts `api.ipify.org` unless a custom URL is configured. |

## Statuses

- `ok` — the safer state is active.
- `note` — deliberate behavior worth knowing; no action required.
- `warn` — a fingerprint is enabled or a setting is not applied.
- `critical` — isolation is degraded.
- `unknown` — the manager/database or a platform file is unavailable, so that
  check could not be evaluated.

## Limits

- It is a **configuration** audit, not an active leak test. It does not prove
  what a specific target or resolver observed.
- DNS resolver classification only recognizes literal public IPs. A hostname
  resolver is reported as unclassified.
- `panel_egress` explains the architectural split; it cannot know the public IP
  each path actually used.
- The MITM certificate remains detectable even if the OpSec card reports the
  capture setting as deliberate.

## Related settings

- `ARTEX_TARGET_USER_AGENT`
- `ARTEX_SCANNER_UA`
- `ARTEX_TARGET_FINGERPRINT`
- `ARTEX_FINGERPRINT_PROBES`
- `ARTEX_DNS_RESOLVERS`
- `ARTEX_GLOBAL_PROXY_TEST_URL`
- `ARTEX_UPDATE_CHECK_UA`
- `ARTEX_PROXY_CHECK_UA`
