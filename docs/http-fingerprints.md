# HTTP Fingerprints and Opsec Leaks

Audit date: 2026-12-14

Scope: the ARTEX checkout, the pinned container images, the Go module cache
(Norma, ffuf, go-mitmproxy), and upstream source for ffuf, httpx, nuclei and
sqlmap. DeepWiki was used only to confirm bbot's shipped default User-Agent.

This document is a defensive inventory. It lists what a target, WAF, CDN,
third-party API, or anyone reading ARTEX artifacts can observe. It does not
attempt to be an evasion guide.

**Status:** the low-risk set is implemented in this tree — `ARTEX_SCANNER_UA`
scanner wrappers, target-fingerprint gating/pacing, the `i-34` artifact-name
prompt rule, and configurable update/proxy/global-test UAs. The WebFetch
`norma/0.4` UA and the `mitmproxy` leaf certificate still need a dependency
patch or the documented workarounds.

## Summary

The project leaves three classes of fingerprints:

1. **Exact strings** — `norma/0.4`, `Fuzz Faster U Fool v2.3.0`, `curl/7.88.1`,
   `ARTEX-Assessment/1.0`, `artex-proxy-check`, `artex-update-check`.
2. **Protocol fingerprints** — Go TLS and HTTP/2, OpenSSL/curl, Chromium, and
   the recording proxy's `mitmproxy` CA.
3. **Behavioral and artifact labels** — the automatic target-fingerprint
   request, the scanner path/timing patterns, and the `exp12-worker-i34`
   naming scheme.

The strongest identifiers are the WebFetch UA, the `mitmproxy` certificate,
and the fixed ffuf/curl UAs. The random browser UAs from httpx/nuclei/bbot are
often noisier because they mismatch their real TLS/HTTP stack.

---

## 1. Exact target-facing strings

| Surface | What the target sees | Where it comes from |
|---|---|---|
| **WebFetch** | `User-Agent: norma/0.4` | Hardcoded in `github.com/BaaRai/Norma v0.4.13`, `tool/webfetch.go:236` and again on the direct retry at `:243`. ARTEX wraps this tool at `agent/webfetch.go:48` but does not override the UA. This is the single most identifying string in the project. |
| **ffuf** | `User-Agent: Fuzz Faster U Fool v2.3.0` | ffuf sets this when no UA header is supplied (`pkg/runner/simple.go`). ARTEX pins `FFUF_VERSION=v2.3.0` in `Dockerfile:89-91` and `Dockerfile.worker:10-12`. No wrapper or `-H` is supplied. |
| **curl** | `User-Agent: curl/7.88.1` | Debian bookworm base. `Dockerfile.worker:44-49` installs curl; the panel runtime `Dockerfile:163-168` installs it too. No alias or wrapper sets a different UA. |
| **Go clients with no UA** | `User-Agent: Go-http-client/1.1` or `Go-http-client/2.0` | Every `net/http` client that does not set a UA. Confirmed in Go 1.26 source: `request.go:545` and `h2_bundle.go:7435`. This covers `enrich`, `target_fingerprint`, the HTTP custom tool when no UA header is configured, `mcphttp`, `notify`, `chatbridge`, `dnslog`, the LLM provider unless a custom UA is set, the model-list fetch, triage, the global-proxy test, and the internal Docker/K8s/Ghidra clients. |
| **httpx** | Random browser UA plus `Accept-Charset: utf-8` | Installed `httpx v1.12.0`. `-random-agent` defaults to `true` (`runner/options.go`), and `SetCustomHeaders` replaces the UA with `useragent.PickRandom()` (`common/httpx/httpx.go`). The `Accept-Charset: utf-8` header is added explicitly. ARTEX does not pass `-random-agent=false` or a fixed `-H "User-Agent: …"`. |
| **nuclei** | Random browser UA | Installed `nuclei v3.11.1`. `pkg/input/types/http.go` uses `useragent.PickRandom()` when no UA is present. Templates or `-H` can override it; ARTEX does not set a default. |
| **sqlmap** | `User-Agent: sqlmap/1.9.9#stable (https://sqlmap.org)`, `Accept: */*`, `Accept-Encoding: gzip,deflate` | Installed `sqlmap 1.9.9`; defaults in `lib/core/settings.py`. Panel image only; not in the worker image. |
| **bbot** | Shipped default is a Chrome/Edge UA: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) … Chrome/119.0.0.0 … Edg/119.0.2151.97`; fallback is `BBOT` | `bbot 3.1.0`. Requests go through BBOT's Rust `blasthttp` client, not Python `requests`. ARTEX does not pass `--user-agent`. |
| **dalfox / katana / subfinder** | Their own Go-client defaults | Pinned at `dalfox v3.2.4`, `katana v1.8.0`, `subfinder v2.17.0` in `Dockerfile:89-100`. ARTEX does not set a UA. Subfinder is mostly DNS/API, not direct target HTTP. |
| **Python** | `python-requests/2.32.3` or `Python-urllib/3.11` | Panel runtime pip-pins `requests==2.32.3` (`Dockerfile:170-179`), Python 3.12. The worker image has Debian bookworm's Python 3.11 and no `requests`, so scripts there use stdlib `urllib` (`Python-urllib/3.11`). |
| **wget** | `Wget/1.21.3` | Panel runtime only (`Dockerfile:163-168`); not in the worker. |
| **git** | `git/2.39.5` plus `Git-Protocol: version=2` | Debian bookworm git, used for HTTP(S) clones. Worker and panel both install it. |
| **SSH** | `SSH-2.0-OpenSSH_9.2p1 Debian-…` | Debian bookworm `openssh-client`, worker and panel. |
| **nmap** | Normally **not** stock Nmap | The worker's `nmap` is the custom `cmd/artex-nmap` binary (`Dockerfile.worker:69-73`), which does TCP connect via the task SOCKS5 proxy and sends no HTTP UA. If the agent explicitly runs `/usr/bin/nmap`, stock NSE sends `Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)`. |
| **Chromium / Playwright** | Chromium 159.0.8154.6 with Playwright 1.65.1; default headless UA/webdriver signals | Pinned at `Dockerfile:301-315`. No stealth flags: `server/sharedbrowser.go:303-330` explicitly avoids `AutomationControlled` and `HeadlessChrome` UA rewriting. Shared browser uses `--headless=new`, `--no-sandbox`, `--window-size=1280,800`, and `navigator.webdriver` remains true. Playwright MCP/CLI may use the headless-shell build, which can present `HeadlessChrome/159.0.0.0`. |
| **ARTEX assessment UA** | `ARTEX-Assessment/1.0` or `ARTEX-Assessment/1.0 (engagement=<ref>)` | `config/task_user_agents.go:15,58`. Applied only to the HTTP custom tool and the enrich probe (`intercept/assessment_identification.go`, `enrich/enrich.go:463`, `server/customtool.go:808`). Docs explicitly say WebFetch, shell/external tools, browser, model/search, MCP and management calls are outside this phase (`docs/scanner-user-agent.md:39`). |
| **Explicit self-identifiers** | `artex-proxy-check`, `artex-update-check` | `server/proxy_check.go:248,361`; `server/update_check.go:69`. |

Also relevant:

- `enrich` uses `InsecureSkipVerify`, `DisableKeepAlives`, and a pinned dialer
  (`enrich/enrich.go:230-250`).
- `target_fingerprint` clones `http.DefaultTransport` and dials through the gate
  (`server/target_fingerprint.go:327-335`).
- The HTTP custom tool uses `http.DefaultTransport` unless a proxy/gate is
  configured (`server/customtool.go:810-850`).

---

## 2. Protocol and transport fingerprints

### 2.1 Go TLS / HTTP/2 is the dominant fingerprint

Most of ARTEX's panel-side traffic uses Go `net/http`:

- `enrich` — Go TLS, generally HTTP/1.1, `Connection: close`,
  `Go-http-client/1.1`.
- `target_fingerprint` — Go default transport, so HTTP/2 where available,
  `Go-http-client/2.0`.
- HTTP custom tool with no UA — Go default transport, HTTP/2 where available.
- WebFetch — Go default transport; `norma/0.4`. Through the proxy/TLS variants
  it uses a dedicated `http.Transport`, which can fall back to HTTP/1.1.
- LLM/provider, notify, chatbridge, MCP HTTP, DNSLog, triage, model-list,
  global-proxy test — Go clients with Go TLS and Go's HTTP/2 settings.

A target or WAF that does JA3/JA4 plus HTTP/2 fingerprinting sees Go's
ClientHello, Go's ALPN/cipher ordering, Go's H2 SETTINGS, and Go's header
ordering — not a browser's. This is true even when the UA is a random browser
string.

`ffuf` is also Go but explicitly defaults to HTTP/1.1:
`ForceAttemptHTTP2: conf.Http2` and `Http2` defaults to `false`
(`pkg/ffuf/config.go`). It also sets `InsecureSkipVerify`, TLS minimum 1.0, and
does not follow redirects (`pkg/runner/simple.go`). So
`Fuzz Faster U Fool v2.3.0` + Go TLS + HTTP/1.1 is a very tight cluster.

`httpx` uses a custom transport with `TLSClientConfig`, a custom dialer,
`DisableKeepAlives: true`, and no `ForceAttemptHTTP2`; in practice it presents
Go TLS and generally HTTP/1.1, plus `Accept-Charset: utf-8`.

### 2.2 The recording proxy is a `mitmproxy` CA

When traffic capture is on, HTTPS goes through the recording proxy on `:8788`
(`traffic/traffic.go:385-388`). The generated leaf certificate is:

- Subject: `CN=<target host>`, `O=mitmproxy`
- Issuer: `CN=mitmproxy`, `O=mitmproxy`
- RSA 2048, `NotBefore = now - 48h`, `NotAfter = now + 365d`
- SAN = host (or IP SAN)
- Parent CA: `CN=mitmproxy`, `O=mitmproxy`, 3-year validity

ARTEX's CA template is in `traffic/ca.go:116-140`; the leaf is generated by
`go-mitmproxy v1.9.5` `cert.SelfSignCA.DummyCert`
(`cert/self_sign_ca.go:332-350`). The CA files are literally
`mitmproxy-ca.pem`, `mitmproxy-ca-cert.pem`, and `mitmproxy-ca-cert.cer`.

Consequences:

- Every captured HTTPS target sees `issuer=mitmproxy` and a Go TLS handshake.
- The original client's TLS/JA3 (curl/OpenSSL, Chromium, etc.) is **not**
  preserved to the target; the proxy re-originates with Go TLS.
- go-mitmproxy uses `ForceAttemptHTTP2: true` upstream
  (`proxy/attacker.go:57-65`), so the target may see Go HTTP/2, but with Go's
  SETTINGS, not Chrome's.
- This is a stronger and more generic fingerprint than the UA. A browser UA +
  `mitmproxy` issuer + Go H2 settings is an obvious mismatch.

### 2.3 Proxy-induced headers

- The task egress proxy strips `Proxy-Connection` and `Proxy-Authorization`
  (`sandbox/proxy.go:221-223`), and the recording proxy drops
  `Proxy-Authorization` before forwarding (`traffic/pace.go:35-44`). The pace
  and capture markers do **not** reach targets.
- For **plain HTTP** through the Go egress proxy, the proxy's
  `http.Transport` has `DisableKeepAlives: true` and compression enabled
  (`sandbox/proxy.go:228-234`). That can add `Connection: close` and, when the
  client sent no `Accept-Encoding`, `Accept-Encoding: gzip` — headers the
  original curl/ffuf command may not have sent.
- The MITM proxy uses `DisableCompression: true`
  (`proxy/attacker.go:60-61`), so it does not add `Accept-Encoding`; it
  forwards the client's headers as-is.
- `enrich` and `httpx` deliberately use `DisableKeepAlives: true`; expect
  `Connection: close`.
- No `Via` or `X-Forwarded-For` is added by the egress proxy.

### 2.4 Behavior and paths, not just headers

- **Task creation makes a target request before the agent starts.**
  `launchTask` calls `fingerprintTaskAsync` (`server/goals.go:29-34`), which
  does a `GET` to the goal URL with a 4s timeout. It is not wrapped by the
  egress governor, so it is **not paced** by the noise profile.
- If the goal/description matches the CTF/console pattern, or
  `ARTEX_FINGERPRINT_PROBES` is on, it also sends `HEAD` then possibly `GET`
  to `/login`, `/signup`, `/app`, `/docs`
  (`server/target_fingerprint.go:231-240,339-360`). That path burst is
  distinctive.
- `insert_assets` on an HTTP service enqueues an `enrich` `GET`
  (`agent/tools_insert.go:154-160`). That probe uses Go UA,
  `InsecureSkipVerify`, no redirects, and `Connection: close`.
- WebFetch refuses static assets by extension (`tool/webfetch.go`), so it does
  not request `.js/.css/.png` URLs; that absence can be behavioral.
- Noise profiles are off by default. When on, they impose 2/5/20 rps per host,
  1/2/4 in-flight, jitter, GET coalescing/cache, and 429/503 backoff
  (`egress/egress.go:48-78`). `ARTEX_TARGET_USER_AGENT` is applied **only**
  when the profile is non-`off` and the request has no UA
  (`egress/egress.go:471-473`). It never overrides ffuf/curl/nuclei.
- Bash scanners are paced only when capture is on and the proxy marker is
  present; raw scanners and commands that bypass the proxy are not
  (`README.md:712`, `egress/pace.go`).
- DNS enrichment is direct, not through the HTTP proxy (`docs/OPS.md`), so the
  authoritative DNS path is a separate egress boundary.
- OAST defaults to the operator-configured global DNSLog; the prompt guidance
  explicitly disables public Interactsh for nuclei (`-no-interactsh`) and bbot
  (`interactsh_disable=true`) (`agent/assembly.go:100`,
  `skills/nuclei-scan/reference.md:26`).

---

## 3. The `i-34` map

Generation is `WorkerSessionID(explorationID, intentID)` →
`exp12-worker-i34` (`agent/worker.go:111-112`). It is used as the Norma
transcript/session key at `agent/worker.go:833` and `:859`.

Where it appears:

| Location | Exact form | Notes |
|---|---|---|
| Transcript file | `data/transcripts/exp12-worker-i34.jsonl` | Norma writes `<dir>/<sessionID>.jsonl`. Subagents live under `data/transcripts/exp12-worker-i34/subagents/agent-<id>.jsonl`. |
| noa archive | `data/noa/exp12-worker-i34/` | When the experimental noa compaction is on (`agent/noa.go:48-52`). Contains `state.json` and archived originals. |
| Worker run dir | `data/tasks/12/i34` | `ensureRunDir` uses `i<intentID>` (`agent/worker.go:399-412`). |
| Worker sandbox cwd | `/workspace/i34` | `promptWorkDir` / `containerWorkdir` (`agent/worker.go:338-348`, `agent/sandbox.go:150-159`). This is what the model sees in the prompt and in `pwd`; it is the likely reason the agent reuses `i34` in its own filenames and keys. |
| LLM records | `llm_records.session_id = 'exp12-worker-i34'` | `llmrec/llmrec.go:125-145,405`. Full request/response bodies and raw wire bodies are stored when LLM recording is on. |
| LLM-records UI | `GET /api/llm/records?session=exp12-worker-i34` | `web/src/lib/api.ts:1686-1693`, `server/commands.go:58-70`. If a reverse proxy/access log retains query strings, the internal worker ID is visible there. |
| LLM session header | e.g. `X-Session-ID: exp12-worker-i34` | Only when the profile opts into `auto`/`custom` session-header mode. Auto mapping covers TokenHub, OpenRouter, Fireworks, Huawei MaaS, opencode (`llmpolicy/policy.go:80-90`). Default is `off`. |
| Prompt cache key | 64-char SHA-256 of `exp12-worker-i34` | `agent/session_affinity.go:195`. Stable across turns, but not the raw string. |
| Task archive | `files/transcripts/exp12-worker-i34.jsonl` and `database/llm_records.ndjson` | `server/task_archive_package.go:144-156`; `db/task_archives.go:19-21,630`. The tar name is `task-<id>-<archiveID>.tar.zst`, but the contents carry the session ID. |
| S3 archive | `artex/tasks/task-12-<archiveID>-<sha>.tar.zst` | The key has `artex` + task ID, not `i-34`; the NDJSON inside does. |
| Logs | `restore Norma session "exp12-worker-i34"`; `[noa] diagnostics session=exp12-worker-i34` | `agent/noa.go:13-14`; `agent/session.go:48-53`. |
| noa retention | `data/noa/exp12-worker-i34/` is **not** in the task-archive targets or the task-delete targets | `server/task_archive_package.go` archives task dir, task spill and transcripts only; `server/manager.go:2048-2075` deletes task dir, task spill and transcripts only. If noa is enabled, these directories appear to persist after task deletion. `browser-profiles/task-<id>` is in the same situation. |
| Browser profile | `data/browser-profiles/task-12` (task) or `session-…` (chat) | `server/sharedbrowser_guard.go:129-139`. Task workers use the task ID, not `i-34`. |
| Task spill | `data/spill/tasks/12` | Task-based, not `i-34`. Chat spill uses `spill/sessions/<sessionID>`. |
| UI activity session | `session=intent:34` | `server/server.go:3394-3417`. The UI uses the intent ID, not the full session string. |

Target-facing only if:

1. LLM session-header mode is enabled and the provider is a mapped endpoint; or
2. the agent puts `i34` or the full session string into a target URL, header,
   or uploaded filename; or
3. LLM records/archives are shared.

By default, `i-34` is internal, not on the wire to targets.

---

## 4. Panel, runner and proxy fingerprints

The panel is Go `net/http`, so it sends **no `Server` header**. It does send:

- `X-Content-Type-Options: nosniff`
- `Referrer-Policy: same-origin`
- `X-Frame-Options: SAMEORIGIN`
- `Content-Security-Policy: frame-ancestors 'self'; img-src 'self' data: blob:`
- `Strict-Transport-Security` only when known HTTPS
- Console documents additionally get `Permissions-Policy`,
  `Cross-Origin-Opener-Policy: same-origin`,
  `Cross-Origin-Resource-Policy: same-origin`
- JSON errors are exactly `{"error":"…"}` (`server/server.go:5057-5065`)
- CORS preflight: `Vary: Origin`,
  `Access-Control-Allow-Methods: GET,POST,PUT,DELETE,OPTIONS`,
  `Access-Control-Allow-Headers: Content-Type, Authorization, Last-Event-ID`
  (`server/server.go:5032-5050`)
- `GET /api/health` unauthenticated returns only `{"ok":true}`; authenticated
  returns `{"ok":true,"service":"artex","version":…,"build":…}`
  (`server/server.go:1241`)
- HAR export adds `X-ARTEX-HAR-Truncated`, `X-ARTEX-HAR-Exported`,
  `X-ARTEX-HAR-Matched`, and creator `"ARTEX"`
  (`server/traffic_har.go:123-129`, `traffic/har.go:833`)
- Static console assets use Next.js `/_next/…` paths, and the login document
  title is `ARTEX — Autonomous Penetration Testing Console`
  (`web/src/config/app-config.ts:12`)
- Panel binds `127.0.0.1:8787` by default; recording proxy `127.0.0.1:8788`
  (`cmd/artex/main.go:113-115`). `dev.sh` uses `-addr :8787`, which is
  developer-only.
- `artex-runner` and `artex-egress-proxy` also use Go `http.Server`, so no
  `Server` header; proxy errors are Go `http.Error` plain text with
  `X-Content-Type-Options: nosniff`.

If an operator puts the sample nginx config in front (`README.md:839-870`), the
`Server: nginx/...` and `X-Forwarded-*` headers are the operator's, not
ARTEX's.

---

## 5. Third-party-facing calls

| Destination | What it sees |
|---|---|
| `https://api.ipify.org` | Global proxy test: Go UA, proxy exit IP, latency (`server/server.go:4609-4645`). |
| GitHub releases API | `artex-update-check` + `Accept: application/vnd.github+json` (`server/update_check.go:14,69-70`). Opt-in. |
| Operator's echo URL | `artex-proxy-check` (`server/proxy_check.go:248,361`). No built-in echo host there, unlike the global-proxy test. |
| LLM provider/gateway | Go UA unless a custom UA is configured; provider headers; optional raw `X-Session-ID`-style header and SHA-256 `prompt_cache_key`; Bedrock gateway custom headers (`agent/provider.go:556-574`, `agent/session_affinity.go`, `agent/bedrock_gateway.go:35-45`). |
| Remote MCP server | Go UA; `Content-Type`, `Accept: application/json, text/event-stream`, `MCP-Protocol-Version`, `Mcp-Session-Id` (`mcphttp/client.go:600-611`). |
| Telegram / Slack / DingTalk / Feishu / Teams / WeCom / generic webhook | Go UA; JSON payload; custom headers for generic webhooks (`notify/http.go:263-267`, `chatbridge/telegram.go:301-306`). Telegram also has the bot token in the URL. |
| DNSLog/Interactsh server | Go UA + optional `Authorization`; owner is `task:<id>` for task runs, `chat:<session>` for chats (`server/dnslog.go:116-123,449-452`). |
| S3-compatible archive store | AWS SDK UA (`aws-sdk-go-v2`), `amz-sdk-*` headers, `X-Amz-*`; object key `artex/tasks/task-…`; metadata `sha256` (`archivestore/s3.go:142-143,192`). |
| Triage/decision endpoint | Go UA + `Authorization: Bearer`; body includes finding candidates (`agent/triage.go:163-169`, `server/triage.go:65-80`). |
| SMTP server | No `X-Mailer`; `EHLO` defaults to `localhost`; `Message-ID` random local part at the sender's domain (`notify/email.go:242-251`). |
| Build-time knowledge fetch | `artex-knowledge-build/1` (`scripts/knowledge/build.py:54`). |
| Build/update scripts | `curl`/`wget` UAs to GitHub. |

---

## 6. Ranked opsec failures and inconsistencies

1. **`norma/0.4` is immutable and unique.** Any WebFetch request is directly
   attributable to Norma/ARTEX. There is no ARTEX-side override.
2. **The recording proxy's `mitmproxy` CA.** Every captured HTTPS exchange is
   re-signed by a CA named `mitmproxy` and re-originated with Go TLS. This
   defeats client-level UA/stealth and is visible in the handshake.
3. **Fixed `Fuzz Faster U Fool v2.3.0` and `curl/7.88.1`.** These are pinned by
   the image/build and are not wrapped. They are the clearest scanner-side
   identifiers.
4. **Automatic target fingerprint at task creation.** A target gets a `GET`
   before the agent acts, unpaced by the noise profile, with Go UA. If the goal
   mentions console/CTF/flag, it also gets `/login /signup /app /docs`.
5. **Random browser UA + non-browser TLS for httpx/nuclei/bbot.** This is worse
   than a fixed scanner UA in some WAFs: the UA claims a browser, but the
   TLS/H2 fingerprint is Go/Rust, and httpx adds `Accept-Charset: utf-8`. It
   looks like an automated tool pretending to be a browser.
6. **`ARTEX_TARGET_USER_AGENT` is easy to misconfigure.** It applies only when
   the noise profile is not `off`, and only when the request has no UA. Setting
   it alone (default profile `off`) does nothing. It also never overrides
   ffuf/curl/nuclei. This is documented but easy to miss.
7. **Assessment UA coverage is partial.** It covers the HTTP custom tool and
   enrich, not WebFetch, Bash scanners, browser, MCP or model calls. A task can
   therefore emit `ARTEX-Assessment/1.0` and `norma/0.4`/`Fuzz Faster…` in the
   same window.
8. **`i-34` crosses boundaries.** With session-header mode enabled, a
   third-party LLM gateway receives the raw worker ID. The LLM-records UI also
   puts it in a query string. The task archive contains it in transcripts and
   `llm_records.ndjson`.
9. **Self-identifying third-party calls.** `artex-update-check`,
   `artex-proxy-check`, and the `api.ipify.org` global-proxy test are explicit.
   The first two are opt-in/operator-initiated; the ipify test runs when an
   operator tests the global proxy.
10. **Panel identity.** The login title, `/api/health` service/version
    (authenticated), `X-ARTEX-HAR-*`, and the distinctive security-header set
    identify the panel if it is exposed.

---

## 7. What already helps

- `ARTEX-Assessment/1.0` is a deliberate, origin-restricted identification
  mechanism, not a stealth feature (`docs/scanner-user-agent.md`).
- The noise governor paces WebFetch, custom tools and enrich, with jitter,
  caps, cache and backoff.
- DNSLog guidance disables public Interactsh for nuclei/bbot.
- Both proxies strip `Proxy-Authorization`/`Proxy-Connection`; the pace and
  capture markers do not reach targets.
- The panel has no `Server` header, same-origin CORS,
  `Referrer-Policy: same-origin`, `nosniff`, `X-Frame-Options`, a restrictive
  CSP, and no external analytics/fonts/CDNs in the web UI.
- The update check is opt-in and uses a generic UA.
- Panel and proxy defaults bind loopback; compose publishes only
  `127.0.0.1:8787`/`:8788`.
- Transcripts and noa archives are locked owner-only
  (`server/datadir_private.go`).

---

## 8. Recommended fixes, in priority order

1. **Make the WebFetch UA configurable.** Patch/fork Norma or wrap the client
   so `norma/0.4` can be replaced by a per-task assessment label or a neutral
   value. This is the highest-value change.
2. **Wrap or configure the scanners.**
   - ffuf: a wrapper that adds `-H "User-Agent: …"` unless the agent supplied
     one.
   - curl: a shell function/wrapper or `CURL_HOME` default; do not rely on
     environment alone.
   - httpx: `-random-agent=false -H "User-Agent: …"`.
   - nuclei: set a fixed `-H "User-Agent: …"` and keep `-no-interactsh`.
   - bbot: pass `--user-agent` and/or set `web.user_agent`.
3. **Decouple `ARTEX_TARGET_USER_AGENT` from the noise profile**, or at least
   warn loudly when it is set while the profile is `off`. Decide whether it
   should override existing scanner UAs or leave them alone.
4. **Make the task-creation fingerprint opt-in or use the task's declared UA.**
   Put it under the egress governor, and do not send
   `/login /signup /app /docs` unless the operator explicitly enabled extra
   probes.
5. **Neutralize the MITM CA naming.** At minimum, generate the CA/leaf with a
   deployment-specific `CN`/`O` instead of `mitmproxy`. Recognize that TLS
   interception is still detectable; consider passthrough for high-risk hosts.
6. **Stop exposing `i34` in the worker cwd.** Rename the sandbox working
   directory to an opaque value (e.g. `/workspace` or
   `/workspace/run-<random>`), or at least avoid using the intent ID as the
   visible leaf. This directly addresses why the agent reuses `i-34` in
   filenames/key names.
7. **Reduce `i-34` on HTTP boundaries.** Default the LLM session header to a
   hashed/opaque per-task ID, avoid `?session=exp12-worker-i34` in the
   LLM-records UI (use an opaque filter token), and consider omitting
   `session_id` from archives that leave the installation.
8. **Clean up noa and browser profiles with the task.** Add
   `data/noa/exp<id>-*` and `data/browser-profiles/task-<id>` to the
   task-delete/archive paths, or document that they intentionally outlive
   tasks.
9. **Add a "log signatures" page to the docs** with the exact strings below,
   so operators can search their WAF/CDN logs knowingly rather than discovering
   them later.

---

## 9. Quick log signatures

If you are searching Cloudflare/nginx/app logs, these are the high-signal
patterns:

```text
norma/0.4
Fuzz Faster U Fool v2\.3\.0
curl/7\.88\.1
Go-http-client/(1\.1|2\.0)
python-requests/2\.32\.3
Python-urllib/3\.11
sqlmap/1\.9\.9#stable
ARTEX-Assessment/1\.0
artex-(proxy-check|update-check)
HeadlessChrome/159
Accept-Charset: utf-8
X-ARTEX-
Mcp-Session-Id
MCP-Protocol-Version
session=exp[0-9]+-worker-i[0-9]+
```

TLS side:

```text
issuer O=mitmproxy / CN=mitmproxy
leaf CN=<target host>, O=mitmproxy, 1-year validity, NotBefore ~48h ago
Go TLS/JA3 + Go HTTP/2 SETTINGS
```

Behavioral side:

```text
GET /  (task creation, before agent work)
HEAD/GET /login /signup /app /docs  (only when extra probes are enabled)
GET <service URL> after insert_assets
plain-HTTP Connection: close + Accept-Encoding: gzip from the Go egress proxy
```

The most useful defensive takeaway: **`norma/0.4`, the `mitmproxy` issuer, and
the fixed ffuf/curl UAs are exact, low-noise identifiers.** The random browser
UAs from httpx/nuclei/bbot are actually noisier because they mismatch their
TLS/HTTP stack.
