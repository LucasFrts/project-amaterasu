# Deep-App / Assisted Hunting — Macro Architecture Map

> **Status:** macro map (overview). Each sub-project below gets its own
> spec → plan → implementation cycle. This document fixes the shared
> architecture, the layering, the cross-cutting safety requirements, and the
> build order — NOT the per-sub-project implementation detail.

**Date:** 2026-07-07
**Origin:** the 2026-07-07 stripchat "cobaia" run. The pipeline analyzes at
**host level** (fingerprint + tool-runs on `https://host/`) but never goes deep
into an app: it does not render the SPA, walk the authenticated flows
(painel, streamer profile, stream room, account), or run the multi-request
tests that IDOR / Broken-Access-Control / business-logic vulns require. Some of
this is bot-blocking; most is missing capability.

---

## 1. The gap (diagnosed against current code)

| Missing capability | Why it blocks impact | Current state |
|---|---|---|
| **Authenticated context** | IDOR / BAC / business-logic are multi-user, post-login by nature; panel, streamer profile, stream room, account flows all sit behind login | ZERO session/cookie/login support in `dispatch`/`orchestrator`/`tools`. Agent only ever tests the unauthenticated public surface. |
| **Deep app navigation / flow map** | Vulns live on real routes + the XHR/fetch the app calls, not on `/` | Vision `browser-use` exists but is "last resort" (1 vision-LLM call/step), isolated from the hunt loop. Hunt tests the root URL. |
| **Stateful multi-request testing** | IDOR/BAC/logic need: 2 accounts, capture object refs from A, replay as B, diff; sequence + race | Model is one-shot ("1 surface item → 1 verdict"); cannot express multi-account / replay. |
| **Secrets scan on blocked hosts** | Leaked keys in JS bundles are high-impact | `leaklens` IS wired into fingerprint and runs (verified: 35.6s on go.stripchat.com), BUT deep-JS tools only run on **reachable 200/3xx** hosts — a 403/bot-blocked apex is never swept. `stripchat.com` apex (403) got NO katana/linkfinder/leaklens. |

Overlay: **Cloudflare bot-management** 403's the automated VPNGate exit even
when everything above is solved.

---

## 2. The architecture: two layers + a session spine

```
                     ┌──────────────────────────────────────────┐
  DASHBOARD           │        SESSION SUBSTRATE  (SP1)          │
  cred store (≥2 users│  per-apex AuthContext {cookies, bearer,  │
  user/pass per apex, │  headers, csrf, origin}, gitignored,     │
  visible to operator)│  scope-gated. Two producers below.       │
        │             └───────┬───────────────────────┬──────────┘
        │  assisted login     │ injects auth into      │ attach / persistent
        ▼  (bot-locked)       │ EVERY outbound request │ profile
  ┌───────────────┐           │                        │
  │ BROWSER LAYER │◀──────────┴─────────┐   ┌──────────┴───────────┐
  │ chrome-devtools│  network requests   │   │   HTTP LAYER          │
  │ -mcp (NEW)     │  = cookies/tokens   │   │   Burp + arsenal      │
  │ nav/flow, XHR  │  extracted to ──────┼──▶│   injection, param    │
  │ harvest, DOM-  │  the HTTP layer     │   │   tamper, replay,     │
  │ XSS, JS bundles│                     │   │   sqlmap, nuclei      │
  └───────┬────────┘                     │   └──────────┬───────────┘
          │ JS bundles from blocked hosts │              │
          ▼                               │              ▼
   leaklens (existing) ◀──────────────────┘         hunt / validate
   (closes the 403 secrets-blind gap)                 (7-Q gate) → report
```

- **Browser layer = `chrome-devtools-mcp`** (Google official MCP, public
  preview Sep-2025). New MCP hand alongside `rag`/`burp`/`arsenal`/`hackerone`
  in `agent/mcp/amaterasu-mcp.json`. Owns: authenticated navigation, flow
  walking, **deterministic** endpoint harvest (`list_network_requests` +
  `get_network_request` — no vision-LLM), DOM-XSS confirmation
  (`evaluate_script`), DOM/a11y snapshots, screenshots. The vision
  `browser-use` demotes to a fallback (or retires).
- **HTTP layer = Burp + arsenal** — where injection / param-tampering / replay
  / sqlmap actually prove IDOR/BAC/SQLi.
- **Session spine (SP1)** — the bridge: cookies/tokens harvested from the
  browser's network requests are injected into the HTTP layer, so both layers
  act as the same authenticated user.

**Design-philosophy fit:** the browser layer is deterministic (network panel +
DOM snapshots), not vision-LLM — consistent with "code where possible, LLM only
for judgment." Endpoint harvest, session injection, and replay-diffing are all
code; only the hunt/validate judgment stays LLM.

---

## 3. Cross-cutting safety (bind ALL sub-projects)

1. **Browser egress through the proxy tier — MANDATORY.** `chrome-devtools-mcp`
   drives a *local* Chrome whose traffic exits the **host network (no VPN)**,
   leaking the real IP. Chrome MUST launch with
   `--proxy-server=http://haproxy:8888` (or run inside the egress network
   namespace) so the browser layer inherits the same IP cover as the arsenal
   tools. Without this, the browser layer punches a hole through the entire
   egress design. A leak test (browser hits the IP-echo, assert it is a
   VPNGate/Proton exit, not the host) gates bring-up.
2. **Browser scope-gate + navigation audit.** `chrome-devtools-mcp` knows
   nothing of scope. `navigate_page` targets must be gated pre-navigation and
   the set of visited URLs audited post-hoc, mirroring the existing three
   safety layers (pre-dispatch gate, ROE, post-PoC audit).
3. **Credential + session secrecy.** Stored per-apex, gitignored, scrubbed from
   logs/evidence/events. Never promoted into a report or a PoC body.
4. **Version pinning.** `chrome-devtools-mcp` is a public preview (Chrome 144+
   for some features) — pin the npm version.

---

## 4. Sub-projects (each = its own spec → plan)

### SP1 — Session Substrate (keystone)

The spine of §2. Delivers the biggest single jump: unlocks testing the
authenticated surface (panel, profile, stream room) even under bot-block.

- **`AuthContext`** per apex: `{cookies, bearer, headers, csrf, origin}`, stored
  `targets/<apex>/sessions/<name>.json` (gitignored). ≥2 named contexts per apex
  (user A, user B) — required by SP3.
- **Dashboard credential store (user-requested).** A config tab per apex in the
  existing `dashboard/` where the operator registers **≥2 users** (username +
  password) for the target. These credentials are **visible to the amaterasu
  operator via the dashboard** (this is the operator's own vault, per-apex,
  gitignored). They seed the login producers below.
- **Producer A — assisted login capture (bot-locked path, user-requested).**
  For flows whose bot/CAPTCHA/2FA we cannot beat: amaterasu **opens the browser**
  (headful `chrome-devtools-mcp`, egress-proxied), the **operator performs the
  logins** for the registered users, and the resulting **cookies/session are
  saved** into the `AuthContext` for amaterasu to reuse. A persistent
  `--userDataDir` per apex means the operator logs in ONCE and the warmed,
  bot-passed profile persists across runs.
- **Producer B — autonomous login driver (later).** `chrome-devtools-mcp` fills
  the login form with a registered user's credentials and captures the same
  `AuthContext`. Falls back to Producer A on bot-check/CAPTCHA/2FA.
- **Injection.** `AuthContext` threaded into every outbound hunt request —
  Burp MCP request headers + arsenal runner tool args — reusing the injectable
  `_build_runner_fn` pattern that already threads `--egress`.

### SP2 — Deep app crawl + endpoint/flow harvest

Turn "test the root" into "test the N real authenticated endpoints."

- Drive the authenticated browser (`navigate_page`/`click`/`fill_form`) through
  the app's flows; harvest the real XHR/fetch endpoints + params + bodies via
  `list_network_requests` / `get_network_request`; map routes via
  `take_snapshot`. Feed ranked authenticated surface items into the hunt
  worklist.
- **Closes the secrets-blind-on-403 gap:** the browser captures the live JS
  bundles even on hosts that 403 the raw fetcher; those bundles feed the
  existing `leaklens` scanner, so a bot-blocked apex finally gets a secrets
  sweep. (Minor adjacent cleanup: `linkfinder` is a no-op today — 55ms, wrong
  input shape — katana carries endpoint harvest; fix or retire linkfinder.)

### SP3 — Stateful multi-request harness

Express what one-shot cannot.

- Consumes the ≥2 `AuthContext`s (user A / user B) from SP1. IDOR/BAC: capture
  object refs while acting as A, replay as B, diff the responses. Business-logic
  / race: sequence + concurrency primitives. A new hunt "case" type carries the
  multi-account / replay shape through the pipeline to the validator.

### SP4 — Assisted co-pilot

The interactive human-in-loop mode, built on the `dashboard/` (which already
ingests directives and serves the graph).

- `chrome-devtools-mcp` attaches to the operator's **live** Chrome via
  `--browserUrl` / `--wsEndpoint`: operator drives, agent observes the proxied
  traffic + DOM live, and RAG+LLM suggests and executes targeted probes on the
  shared session. The operator passes bot-check/login; the agent does the
  enumeration/replay/analysis.

---

## 5. Build order

**SP1 → SP2 → SP3 → SP4.** Each delivers standalone value. SP1 (with the
dashboard cred store + assisted capture) alone unlocks authenticated testing of
the surface that matters most, and works under bot-block. SP2 makes the surface
real and deterministic (and closes the secrets gap). SP3 unlocks the
inherently-multi-user vuln classes. SP4 makes the whole thing an
operator-assisted pentest co-pilot for the hardest targets.

## 6. Open decisions (resolved in each sub-project's own spec)

- SP1: exact `AuthContext` schema + refresh/expiry handling; dashboard cred-store
  storage + UI; persistent-profile lifecycle per apex.
- SP2: crawl budget + depth; how harvested endpoints are ranked into the worklist.
- SP3: the multi-account case schema; race/concurrency primitive design.
- SP4: dashboard interaction surface; live-traffic ingestion channel (Burp vs
  Caido vs chrome network events).
- Whether `browser-use` (vision) is retired or kept as a narrow fallback.
