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
| `scanner_ua` | `ARTEX_SCANNER_UA` is unset, so the image wrappers leave ffuf/curl/httpx/nuclei/katana/dalfox/bbot/sqlmap defaults in place. Calls by absolute path and script HTTP libraries bypass the wrappers. |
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

## Active probes

The passive report does not send traffic. **Run active check** (or
`POST /api/opsec/active`) runs the opt-in probes below. With no configuration,
the active report only says what is missing and touches no network.

| Probe | Configuration | What it verifies |
|---|---|---|
| `vpn_egress` | `ARTEX_OPSEC_ECHO_URL`, `ARTEX_EXPECTED_EGRESS_IP` | Fetches the echo URL through the global proxy when configured (otherwise direct over IPv4), reads the caller IP, and compares it with the expected VPN/proxy exit address or CIDR. Warns if the observed address is a local interface address. |
| `ip_ban` | `ARTEX_OPSEC_DNSBL_ZONES` (for example `zen.spamhaus.org`) | Reverses the observed IPv4 address and queries each DNSBL zone. A record in `127.0.0.0/8` means the address is listed; `127.255.255.0/24` (query refused, for example through a public resolver) and other answers count as unknown. This is a reputation/ban-list check, not proof that a specific target bans the address. IPv6 DNSBL checks are not implemented. |
| `dns_leak` | `ARTEX_OPSEC_DNS_PROBE_NAME`, `ARTEX_EXPECTED_DNS_IP` | Queries a TXT record whose authoritative server returns the resolver IP (for example `o-o.myaddr.l.google.com`) and compares the result with the expected VPN/proxy resolver. This sends a DNS query. |
| `ipv6_leak` | `ARTEX_OPSEC_IPV6_ECHO_URL`, `ARTEX_EXPECTED_EGRESS_IPV6`; otherwise the host interface list | Warns when the host has global IPv6 addresses. With an IPv6 echo URL, connects directly over IPv6 (never through the global proxy, so the echo service sees the host's own address), and compares the exit with the expected address. An IPv4-only proxy/VPN can be bypassed by clients that prefer IPv6. |

Echo requests send the proxy-check User-Agent (`ARTEX_PROXY_CHECK_UA`).

The egress probe uses the panel path (global proxy when configured, otherwise
direct). Bash and scanners use the task egress proxy in sandbox mode, so verify
a task path separately when that distinction matters.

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
