# SP4 — Assisted Co-pilot — Design Spec

> **Status:** design spec (approved for planning). Part of the deep-app / assisted
> hunting macro map (`2026-07-07-deep-app-assisted-hunting-macro-design.md`, §4 SP4).
> The full architecture + slice decomposition is fixed here; **Slice 1 is detailed**.
> Slices 2+ get their own spec-refinement → plan when reached.

**Date:** 2026-07-08
**Depends on:** SP1 (AuthContext + `browser.attach_argv` + egress leak-test), SP2
(live crawl + endpoint harvest + `endpoints_to_surface`), SP3 (replay engine +
`replay`/`replay_race` MCP tools), the `dashboard/` (FastAPI + React + WebSocket
event stream + `directives.jsonl` — the only dashboard→agent write path today).

---

## 1. The gap SP4 closes

SP1–SP3 made amaterasu test the **authenticated** surface autonomously. But the
hardest targets defeat full autonomy: Cloudflare/bot-management 403s the automated
VPNGate exit, CAPTCHA/2FA/device-checks block the login driver, and some flows only
exist behind human-shaped interaction. On those, autonomy stalls.

SP4 is the human-in-the-loop answer: the **operator drives their own live browser**
(passing bot-check/login/nav that the agent cannot), while amaterasu **attaches,
observes the proxied traffic + DOM live, suggests probes (RAG+LLM), and — on an
explicit hand-off — drives the shared session** to enumerate/replay/analyze. It
turns amaterasu into an operator-assisted pentest co-pilot for the targets where SP1–
SP3's autonomy can't reach.

---

## 2. Architecture — attach + observe + shared-drive

Three concurrent capabilities over **one browser: the operator's live, headful
Chrome**. The operator always drives freely; the other two layer on top.

```
   ┌─────────────────────────── OPERATOR'S LIVE CHROME ──────────────────────────┐
   │  headful · egress-proxied (--proxyServer) · --remote-debugging-port=<p>      │
   │  operator drives freely at ALL times (login, bot-check, nav)                 │
   └───────────────┬─────────────────────────────────────────────┬───────────────┘
                   │ --browserUrl attach (attach_argv)            │
                   ▼                                              │
        ┌──────────────────────┐                                 │ control token
        │  BrowserBackend       │  observe_network / snapshot_dom │ (hand-off)
        │  (CDPBackend now;     │◀─── read-only, always-on ───────┤
        │   Lightpanda/Burp     │  navigate / click / evaluate ◀──┘ (only while
        │   swappable later)    │        (only when agent holds the lock)
        └───────┬───────────────┘
                │ live surface + AuthContext harvest
                ▼
   ┌───────────────────────┐        ┌──────────────────────────┐
   │  OBSERVE (always-on,  │───────▶│  ADVISORY (always-on)     │
   │  read-only)           │        │  RAG+LLM → suggestion     │
   │  network + DOM +      │        │  cards in the dashboard   │
   │  AuthContext harvest  │        └──────────┬───────────────┘
   └───────────────────────┘                   │ operator hand-off
                                                ▼
                              ┌────────────────────────────────────────┐
                              │  SHARED-DRIVE (agent holds the lock)    │
                              │  browser-native: navigate/click/evaluate│
                              │  + SP3 replay/replay_race (HTTP, egress) │
                              │  scope-gated + visited-URL audit         │
                              └────────────────────────────────────────┘
```

### 2.1 The three modes coexist (not a toggle)

- **Free-drive (operator):** the operator drives their real Chrome unconditionally.
  Nothing amaterasu does can (or should) block their hands.
- **Advisory (agent, always-on):** the agent continuously observes and posts
  suggestion cards. Zero session mutation. This is the "insert suggest/advisory"
  the operator asked for — it runs regardless of who holds the drive lock.
- **Shared-drive (agent, gated):** on an explicit operator hand-off, the agent
  drives the shared tab (browser-native actions) and/or fires SP3 HTTP replays. The
  operator reclaims control at any moment.

### 2.2 The control lock is a coordination signal, not a hard mutex

It is the operator's **real** Chrome; a software lock cannot physically stop the
operator from clicking. The lock is therefore an **advisory coordination token** made
loud in the UI ("AGENT DRIVING — hands off" / "YOU HAVE CONTROL"), not a guarantee of
exclusive access. Both the agent's chrome-devtools-mcp commands and the operator's
manual actions physically hit the same tab. The design minimizes collision windows
(short agent-driving bursts, explicit hand-back) and never assumes the lock is a
mutex. Out-of-band SP3 HTTP replay (no tab contention) is preferred for pure
enumeration/replay; browser-native driving is reserved for what genuinely needs the
DOM (DOM-XSS confirmation, JS-only flows).

---

## 3. `BrowserBackend` abstraction (the decoupling requirement)

The operator explicitly wants chrome-devtools-mcp **easily swappable** (planned move
to [Lightpanda](https://lightpanda.io/docs/) later; Burp as a redundant traffic
source). So the browser/traffic layer sits behind ONE thin interface.

```python
class BrowserBackend(Protocol):
    # read-only observation (always available)
    def observe_network(self, *, since=None) -> list[dict]: ...   # [{method,url,headers,status,...}]
    def get_request(self, ref) -> dict: ...                       # full req/resp for one row
    def snapshot_dom(self) -> dict: ...                           # a11y/DOM tree for the current page
    def current_url(self) -> str: ...
    # driving (only while the caller holds the control lock)
    def navigate(self, url: str) -> dict: ...
    def click(self, uid: str) -> dict: ...
    def evaluate(self, script: str) -> dict: ...
    # lifecycle
    def close(self) -> None: ...
```

- **`CDPBackend`** — the only implementation built now. Wraps the existing
  chrome-devtools-mcp seams (`crawl.LiveBrowser` / `live_driver` / `browser.parse_network_rows`
  / `parse_response_body`), attached to the operator's Chrome via `attach_argv`.
- **Future impls behind the same seam (NOT built now):** `LightpandaBackend`
  (headless CDP-compatible — relevant to the autonomous SP2/SP3 paths, since the
  operator's driven browser stays headful), `BurpBackend` (a redundant *traffic*
  source: full HTTP history + intercept via the existing Burp MCP hand).
- **Rule:** all SP4 co-pilot logic talks to `BrowserBackend`, never to
  chrome-devtools-mcp directly. Swapping the backend must not touch the observe /
  advisory / shared-drive logic. The traffic-source half (`observe_network` /
  `get_request`) is separable so Burp can feed traffic while CDP still drives.

---

## 4. Ingestion channels

- **Now:** chrome-devtools-mcp network panel (`observe_network`/`get_request` via
  `CDPBackend`). Same egress path SP1 capture + SP2 crawl already use; deterministic;
  no new dependency. Limitation: only captures what's seen while attached — no full
  pre-attach history.
- **Redundant (later slice):** Burp as a second `BrowserBackend` traffic source —
  full request history + interception via the existing `burp` MCP hand. Chosen for
  richness/auditability where the operator already runs Burp. Behind the same seam so
  the co-pilot logic is unchanged. (Note: Burp MCP needs `BURP_MCP_JAR`; historically
  a silent "Burp not reachable" when unset — a fixable preflight, tracked separately.)
- **Redundancy model:** the two sources can run together — CDP drives + observes,
  Burp mirrors traffic history. The advisory layer merges both surfaces (dedup by the
  SP2 `endpoint_key`).

---

## 5. Cross-cutting safety (binds every SP4 slice — the macro map §3, extended)

1. **Operator browser egress through the proxy — MANDATORY.** The operator's headful
   Chrome MUST launch with `--proxyServer=<egress>` and pass an **egress leak-test at
   bring-up** (reuse `browser.egress_leak_ok`: the browser's observed exit IP must be
   a VPNGate/Proton exit, not the host's real IP). No leak-verified browser ⇒ the
   co-pilot refuses to attach (fail-closed). This is the whole reason the operator
   doesn't just use their normal browser.
2. **Scope-gate + navigation audit on AGENT-driven actions.** Every agent
   `navigate`/`click`-induced navigation is scope-gated pre-action; the set of
   agent-visited URLs is audited post-hoc (mirrors the three existing safety layers).
   The **operator's own** free-drive navigation is NOT gated (it's the human's
   session) but IS recorded for the post-hoc audit and for scope-awareness in the
   advisory layer (out-of-scope operator nav → the agent advises, never probes there).
3. **Credential + session secrecy.** AuthContext harvested from the live session is
   stored per-apex, gitignored, scrubbed from logs/events/evidence; never promoted
   into a report/PoC body. Reuse SP1 `session.scrub`.
4. **Agent probes stay behind the existing gates.** SP3 replay from the co-pilot
   still routes through `replay.build_send_fn` (leak-guarded egress) + scope gate +
   justification rail. Browser-native agent driving is scope-gated as in (2). The
   co-pilot adds NO new bypass of the three deterministic safety layers.
5. **Version pinning.** chrome-devtools-mcp stays pinned (`CDP_MCP_PIN`). A future
   Lightpanda/Burp backend pins its own version.

---

## 6. Slice decomposition (build order)

Each slice delivers standalone value; observe-before-act ordering.

- **Slice 1 — Co-pilot spine: attach + observe + advisory (DETAILED in §7).**
  Leak-gated co-pilot launcher, `BrowserBackend` + `CDPBackend`, read-only observe
  loop (network + DOM + live AuthContext harvest), advisory suggestion engine, and
  the dashboard surface that shows the live surface + suggestion cards. **The agent
  does NOT drive yet.** Value: amaterasu watches the operator's authenticated live
  session and tells them what to hit.

- **Slice 2 — Shared-drive + hand-off lock + autonomous driving loop.** Control token
  + dashboard hand-off UI ("give control" / "take control" — the take-control is a
  hard **revoke = kill switch**), the loud driver-status banner, and an **autonomous
  LLM driving loop under the lock**: snapshot → the LLM picks ONE next action →
  scope-gate (fail-closed) + lock-check → execute via `BrowserBackend`
  (`navigate`/`click`/`evaluate`) and/or SP3 `replay`/`replay_race` → repeat, until
  the LLM is done, the bound is hit, or the operator revokes. Bounded by max-steps +
  wall-clock; every agent-driven nav is scope-gated pre-action + visited-URL audited
  post-hoc. **Design: a deterministic harness, not a free MCP agent** — the LLM
  supplies only the next-action judgment; the harness gates, bounds, executes, and
  audits (consistent with "deterministic where possible; LLM only for judgment", and
  it makes the per-action scope-gate + the operator revoke a hard, code-enforced stop
  rather than best-effort). This merges what was previously split as "Slice 2
  (bounded one-card)" + "later autonomous hand-off" — the operator chose autonomous
  driving under the lock as the Slice-2 target.

- **Slice 3 — Burp redundant traffic channel (read-only history merge).** A
  `TrafficSource` sub-protocol (`observe_network` + `get_request`) split out of
  `BrowserBackend` — `CDPBackend` already satisfies it; a new `BurpBackend` implements
  it as a **thin adapter over injected `history_fn`/`detail_fn` seams** (the co-pilot's
  Burp integration is LLM-driven today, with no deterministic Python client, and the
  Burp MCP Server's history output format is not known here — so the real Burp-MCP SSE
  call + format-normalization is a **deferred live-wiring seam**, NOT a speculative
  parser, matching how SP1/SP2/SP3/SP4-s1 landed their live seams). `copilot.observe_once`
  merges multiple `TrafficSource`s (CDP + Burp), deduped by the SP2 `endpoint_key`, so a
  bot-blocked / not-yet-attached CDP view is backfilled by Burp's history and vice-versa.
  Co-pilot Burp readiness reuses the existing `preflight.burp_ready`.
  **Already resolved (not slice-3 work):** the `BURP_MCP_JAR` preflight — `preflight.py`
  already accepts `BURP_MCP_PROXY_JAR` + legacy `BURP_MCP_JAR` and distinguishes
  `no_jar` from `unreachable` with correct messages.
  **Deferred to a later slice:** Burp **interception** (modifying requests in-flight) —
  a heavier capability with its own UI, out of scope for this read-only-source slice.

- **Later (own specs when reached):** `LightpandaBackend` swap for the autonomous
  paths; richer co-pilot chaining / multi-session supervision. (The autonomous
  driving loop moved INTO Slice 2 per the operator's decision — see above.)

---

## 7. Slice 1 — Co-pilot spine (attach + observe + advisory) — DETAILED

**Goal:** amaterasu attaches to the operator's leak-verified live Chrome, observes the
authenticated traffic + DOM read-only, harvests the AuthContext, and surfaces
RAG+LLM probe suggestions in the dashboard — **without ever driving the session.**

### 7.1 Components

| Unit | File (proposed) | Responsibility |
|---|---|---|
| **Co-pilot launcher** | `agent/copilot.py` (`launch_operator_browser`) | Spawn the operator's headful Chrome with `--proxyServer` + `--remote-debugging-port`; **egress leak-test gates it** (refuse on leak). Returns the debug port. |
| **`BrowserBackend` + `CDPBackend`** | `agent/browser_backend.py` | The §3 Protocol + the chrome-devtools-mcp impl (attach via `attach_argv`, wrap `LiveBrowser`/`live_driver`/network parsers). Slice 1 exercises only the READ-ONLY methods. |
| **Observe loop** | `agent/copilot.py` (`observe_once`) | Poll `backend.observe_network()` → normalize to SP2 endpoints (`crawl.to_endpoint`/`endpoint_key`, param NAMES only) → scope-tag → harvest AuthContext from the live `Cookie:`/auth headers (reuse SP1 capture parsing) → emit to the blackboard/events. Deterministic; no LLM. |
| **Advisory engine** | `agent/copilot.py` (`suggest`) | Given the live surface + fingerprint, run RAG (`rag_search`) + one bounded LLM call → ranked suggestion cards `{vuln_class, url, param, why, confidence}`. The ONE judgment step; fail-open (no suggestion is never fatal). |
| **Dashboard surface** | `dashboard/backend/main.py` + `dashboard/frontend/` | A "Co-pilot" tab: live surface table + suggestion cards, fed by the existing WebSocket event stream / a new read endpoint. Read-only in Slice 1 (no hand-off controls yet). |
| **CLI entry** | `agent/copilot.py` (`main` / `browser up --copilot`) | `python3 -m amaterasu.agent.copilot <apex>` (or `browser up --copilot <apex>`): launch → attach → observe loop → advisory → stream to dashboard. |

### 7.2 Data flow (Slice 1)

```
browser up --copilot <apex>
  └─ launch_operator_browser(apex)  ── egress leak-test ──▶ refuse if leak
        │ headful Chrome (proxy + remote-debug port p)
        ▼  operator logs in / passes bot-check by hand
  CDPBackend.attach(port=p)                       (attach_argv --browserUrl)
        │
  loop:  observe_once(backend)                    (read-only, always-on)
        │   ├─ observe_network → endpoints (endpoint_key dedup, param NAMES)
        │   ├─ harvest AuthContext (cookies/token) → session.save (gitignored, scrub)
        │   └─ scope-tag each endpoint (in/out) + emit events
        ▼
  suggest(surface, fingerprint)                   (RAG + 1 LLM call, fail-open)
        │   └─ suggestion cards {vuln_class,url,param,why,confidence}
        ▼
  dashboard "Co-pilot" tab  ◀── WebSocket / read endpoint ── live surface + cards
```

### 7.3 Safety in Slice 1

- **Egress leak-test gates bring-up** (§5.1): `launch_operator_browser` refuses to
  return a usable session unless the browser's exit IP ≠ host IP. Reuses
  `browser.egress_leak_ok` + the existing IP-echo probe.
- **Read-only ⇒ no scope-gated driving yet** (agent doesn't navigate in Slice 1). The
  operator's own nav is recorded + scope-tagged for advisory awareness; out-of-scope
  operator surface is shown but marked "out-of-scope — no probe."
- **AuthContext secrecy** (§5.3): harvested session stored gitignored + scrubbed from
  events; reuse SP1 `session.scrub` / the events scrubber.

### 7.4 Determinism & test seams

- `launch_operator_browser`, `CDPBackend`'s live methods, and the dashboard WebSocket
  are **injected/`# pragma: no cover` live seams** (real Chrome / MCP stdio). The
  end-to-end attach+observe is a **documented deferred live smoke** (as SP1/SP2/SP3
  landed their live seams).
- Unit-tested offline: the `BrowserBackend` Protocol conformance of `CDPBackend` over
  a fake MCP client; `observe_once`'s endpoint-normalization + AuthContext harvest +
  scope-tag (over canned network rows); `suggest`'s card assembly (over an injected
  provider + `query_fn`); the dashboard read endpoint (over a canned surface).

### 7.5 Slice 1 Definition of Done (proposed, finalized in the plan)

- `browser up --copilot <apex>` launches a leak-verified headful operator Chrome and
  attaches chrome-devtools-mcp; refuses on egress leak.
- `BrowserBackend` Protocol + `CDPBackend` (read-only paths) — offline conformance
  tested; all co-pilot logic goes through the Protocol, never chrome-devtools-mcp
  directly.
- `observe_once` harvests live endpoints (dedup by `endpoint_key`, param names only) +
  the AuthContext (gitignored, scrubbed) + scope-tags, deterministically.
- `suggest` produces ranked suggestion cards (RAG + 1 bounded LLM call, fail-open).
- Dashboard "Co-pilot" tab renders the live surface + suggestion cards (read-only).
- Full offline suite green; the live attach+observe smoke is documented + deferred.

---

## 8. Open decisions (from the macro map §6) — resolved

- **Dashboard interaction surface:** a new read-only "Co-pilot" tab in Slice 1 (live
  surface + suggestion cards); hand-off controls added in Slice 2. Reuses the existing
  WebSocket event stream; the `directives.jsonl` write-path is reused for Slice 2's
  hand-off signal.
- **Live-traffic ingestion channel (Burp vs Caido vs chrome network events):**
  chrome-devtools-mcp network events now (via `CDPBackend`), Burp as a redundant
  source in Slice 3; both behind the `BrowserBackend` seam. Caido dropped (least
  integrated).
- **Is `browser-use` (vision) retired?** Yes — already retired to a narrow fallback in
  SP2; SP4 uses the deterministic chrome-devtools-mcp network+DOM panel, not vision.
- **Backend decoupling / Lightpanda:** the `BrowserBackend` Protocol is the swap seam;
  only `CDPBackend` is built now; Lightpanda/Burp are future impls behind it.

## 9. Non-goals (Slice 1)

- No agent driving of the operator's tab (Slice 2).
- No control lock / hand-off UI (Slice 2).
- No Burp channel (Slice 3).
- No Lightpanda backend (later).
- No autonomous long-running co-pilot bursts (later).
