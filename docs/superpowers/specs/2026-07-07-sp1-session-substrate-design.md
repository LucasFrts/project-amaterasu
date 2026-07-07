# SP1 — Session Substrate + Authenticated Hunting (Design Spec)

> **Parent:** `docs/superpowers/specs/2026-07-07-deep-app-assisted-hunting-macro-design.md` (macro map).
> **Status:** design spec. Next: `writing-plans` → subagent-driven implementation.
> **Scope:** the full SP1 as one spec — AuthContext substrate, injection, the
> `chrome-devtools-mcp` browser layer bring-up, assisted session capture, and the
> dashboard credential store. Producer B (fully-autonomous login driver) is
> explicitly deferred.

**Date:** 2026-07-07

## 1. Goal

Let amaterasu hunt the **authenticated** surface (painel, streamer profile, stream
room, account flows) — the surface where IDOR / Broken-Access-Control /
business-logic vulns live — and do it under bot-block. A per-apex authenticated
session, captured once by the operator in a real browser, is injected into every
outbound request of both the HTTP layer (arsenal tools + the hunt agent's Burp
requests) and reused by the browser layer.

Today there is **zero** session/cookie/login support anywhere in
`dispatch`/`orchestrator`/`tools`; the agent only ever sees the unauthenticated
public surface.

## 2. Components

Five components. The plan will sequence them so each is independently testable and
shippable, in this order: (1) AuthContext substrate → (2) injection → (3) chrome
bring-up → (4) assisted capture → (5) dashboard cred store.

### 2.1 AuthContext substrate

- **Model** (`agent/session.py`): a dataclass-backed record
  ```
  AuthContext = {
    "name":        str,          # e.g. "userA" (>=2 per apex, required by SP3)
    "origin_apex": str,          # the apex this session authenticates (scope key)
    "cookies":     dict[str,str],# name -> value
    "headers":     dict[str,str],# e.g. {"Authorization": "Bearer ...", "X-CSRF": "..."}
    "created_at":  str,          # ISO-8601 UTC
    "note":        str,          # free text (which user / how captured)
  }
  ```
- **Storage:** `targets/<apex>/sessions/<name>.json`, **gitignored** (add
  `targets/*/sessions/` to `.gitignore`). Load/save/list helpers in
  `agent/session.py`. `load(apex_dir, name) -> AuthContext | None`;
  `list_sessions(apex_dir) -> list[str]`.
- **Rendering helpers (pure, testable):**
  - `cookie_header(ctx) -> str` — `"k1=v1; k2=v2"` from `cookies`.
  - `header_args(ctx) -> list[str]` — the `Cookie:` line plus each custom header,
    ready to become CLI `-H` values.
- **Liveness / staleness (`session doctor`):** a `session_probe(apex_dir, name,
  runner_fn) -> bool` that fetches a known authed endpoint (a `probe_url` stored on
  the context, default the apex root) with the session and returns whether it still
  reads as logged-in (heuristic: 200 + absence of a login redirect/marker). Surfaced
  as a CLI subcommand `python3 -m amaterasu.agent.session doctor <apex>`. **No
  auto-refresh in v1** — a stale session is reported; the operator re-runs assisted
  capture.

### 2.2 Injection into the HTTP layer

- **CLI:** `--session <name>` on the orchestrator selects the AuthContext for the
  run. Unset = unauthenticated (today's behavior, unchanged).
- **Runner threading:** thread the loaded `AuthContext` through `_build_runner_fn`
  (exactly as `--egress` is threaded) into `run_tool`. `run_tool` appends the
  session's headers to the tool invocation **only when the target host is covered
  by the session's `origin_apex`** (scope-gated: a session for `stripchat.com` is
  never attached to a request to another apex).
- **Per-tool header mechanism:** add an optional `header_flag` field to each tool in
  `arsenal/tools.yaml` (mirrors `proxy_flag`) declaring how that tool takes a
  header, e.g. `httpx`/`katana`/`fetch`/`nuclei` → `-H`; `sqlmap` → `-H` (cookies
  via `--cookie`). The runner injects `header_flag '<Cookie: ...>'` and one per
  custom header. Tools without a `header_flag` are left unauthenticated (safe
  default). httpx/httpx-fp/katana/fetch already accept `-H` (added in the browser-
  headers fix) — the session headers append to those.
- **Hunt-agent (Burp) path:** the loaded session's `Cookie` + headers are injected
  into the hunt agent's context (its ROE/preamble) so the agent includes them on
  every Burp MCP request it sends. Deterministic tools get auth via the runner; the
  LLM agent gets it via context. Both act as the same authenticated user.
- **Post-PoC audit unchanged:** the existing scope audit still runs; a session never
  loosens scope (it only adds auth to already-in-scope requests).

### 2.3 Browser layer bring-up (`chrome-devtools-mcp`)

- Register `chrome` in `agent/mcp/amaterasu-mcp.json` alongside rag/burp/arsenal:
  `npx chrome-devtools-mcp@latest` with pinned version, launched with:
  - `--proxy-server=http://haproxy:8888` — **egress via the proxy tier** (native flag).
  - `--allowedUrlPattern=<in-scope patterns>` — **native browser scope-gate**; blocks
    navigations + subresource requests to out-of-scope URLs. Built from the apex
    scope patterns.
  - `--userDataDir=targets/<apex>/chrome-profile/` (gitignored) — persistent profile
    so the operator logs in once.
  - `--chromeArg=--force-webrtc-ip-handling-policy=disable_non_proxied_udp` (and
    `--chromeArg=--disable-features=WebRtcHideLocalIpsWithMdns` as needed) — prevent
    the WebRTC real-IP leak that `--proxy-server` alone does not stop.
  - `--headless` for autonomous crawl; headful for assisted capture.
  - `--no-usage-statistics` + `CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS=1`.
- **Egress leak-test gate (MANDATORY, mirrors the arsenal leak test):** before the
  browser layer is used for a run, navigate to the IP-echo (`api.ipify.org`) and
  assert the returned IP is a VPNGate/Proton exit, **not** the host IP. Fail closed:
  if the browser's egress IP is the host, the browser layer is disabled for the run.
  A `python3 -m amaterasu.agent.browser doctor` subcommand runs this check.
- **Bring-up script:** `arsenal/docker/` companion or a `browser-up` helper that
  starts the MCP-managed Chrome with the flags above for a given apex.

### 2.4 Assisted session capture (Producer A)

The bot-block bypass. Chrome's docs warn that WebDriver-controlled browsers are
often refused at login, so the operator uses a **real** (non-WebDriver) Chrome:

1. amaterasu starts a real Chrome for the apex: our launch, with
   `--remote-debugging-port=<p>`, `--proxy-server=http://haproxy:8888`,
   `--user-data-dir=targets/<apex>/chrome-profile/`, and the WebRTC-off args.
   (A `browser-up --assist <apex>` helper.)
2. The **operator manually logs in** each registered user (passes bot-check /
   CAPTCHA / 2FA) in that Chrome.
3. `chrome-devtools-mcp` **attaches** to it via `--browserUrl=http://127.0.0.1:<p>`
   (or `--autoConnect` on Chrome 144+).
4. amaterasu extracts the authenticated cookies/tokens from the browser's
   `list_network_requests` / cookie store and **writes** them to
   `targets/<apex>/sessions/<name>.json` (the AuthContext).
5. The persistent `--userDataDir` means the login survives; re-capture only when
   `session doctor` reports the session stale.

### 2.5 Dashboard credential store

- **Storage:** `targets/<apex>/credentials.json`, **gitignored** (the operator's own
  per-apex vault): `{"users": [{"label","username","password","note"}, ...]}` with
  **≥2 users**. Plaintext — it is the operator's local vault, visible only in their
  own dashboard, never leaves the machine, never committed.
- **API (FastAPI `dashboard/backend/main.py`):**
  - `GET /api/targets/{apex}/credentials` → the users (operator-visible).
  - `PUT /api/targets/{apex}/credentials` → replace the user list.
  - Path-safety guarded like the existing `evidence` route (apex dir containment).
- **UI (`dashboard/frontend`):** a "Credentials" tab per apex — a small table to add
  / edit / view the ≥2 users. These credentials seed assisted capture (§2.4).

## 3. Data flow

```
operator ──logs in (real Chrome, proxied, persistent profile)──▶ chrome-devtools-mcp
   │                                                                  │ extract cookies/tokens
   ▼ (credentials.json seeds which users)                             ▼
dashboard cred store                              targets/<apex>/sessions/<name>.json  (AuthContext)
                                                                      │  --session <name>
                                   ┌──────────────────────────────────┼───────────────────────┐
                                   ▼ (scope-gated to origin_apex)      ▼                        ▼
                          arsenal tools (-H Cookie/Auth)        hunt agent (Burp reqs,   browser layer
                          via _build_runner_fn                  session in context)      (reuses profile)
                                   └───────────────── authenticated hunt / validate ─────────────┘
```

## 4. Safety (binds all components)

1. **Egress leak-test** gates the browser layer (§2.3) — fail closed on host-IP leak;
   WebRTC disabled.
2. **Scope-gate** on both layers: HTTP injection only for `origin_apex` hosts;
   browser via `--allowedUrlPattern`. The existing pre-dispatch gate + post-PoC audit
   are unchanged.
3. **Secret secrecy:** sessions + credentials are gitignored; cookies/tokens/passwords
   are **scrubbed** from logs, `events.jsonl`, evidence, and reports (a scrub helper
   over known session values). A session value never appears in a PoC body.
4. **Version pinning** for `chrome-devtools-mcp`.

## 5. Testing strategy

- **Pure/unit (no network):** AuthContext load/save/list; `cookie_header` /
  `header_args`; scrub helper; the runner's scope-gated header injection (fake
  `run_tool` records the argv, assert `-H 'Cookie: ...'` present only for in-scope
  targets); `--allowedUrlPattern` builder from scope patterns; credentials API
  (FastAPI TestClient, tmp targets dir).
- **Integration (opt-in, real network, marked):** assisted-capture round-trip against
  a throwaway login; browser egress leak-test asserting a proxy exit IP.
- `--mock` path stays honest: no session ⇒ current unauthenticated behavior,
  identical to today.

## 6. Deferred (explicitly out of SP1)

- **Producer B** — fully autonomous login driver (agent fills the form). Falls back
  to assisted capture on bot/CAPTCHA/2FA; specced later.
- SP2 (deep crawl/endpoint harvest), SP3 (stateful multi-request), SP4 (co-pilot) —
  their own specs. SP1 only delivers the authenticated substrate they consume.

## 7. Open decisions (resolved here; noted for the plan)

- **AuthContext schema / expiry:** schema fixed in §2.1; no auto-refresh in v1 —
  `session doctor` reports staleness, operator re-captures.
- **Cred-store storage/UI:** plaintext per-apex vault + FastAPI GET/PUT + a
  Credentials tab (§2.5). Plaintext is acceptable: operator-local, gitignored.
- **Persistent-profile lifecycle:** one `--userDataDir` per apex; login once; re-login
  in place when stale.
- **Chrome egress:** native `--proxy-server` + WebRTC-off `--chromeArg` + leak-test
  gate (not a network-namespace container in v1 — revisit if a leak is observed).
