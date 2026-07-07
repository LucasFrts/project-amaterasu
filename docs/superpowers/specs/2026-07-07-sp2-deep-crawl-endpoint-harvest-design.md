# SP2 — Deep App Crawl + Endpoint/Flow Harvest (Design Spec)

> **Parent:** `docs/superpowers/specs/2026-07-07-deep-app-assisted-hunting-macro-design.md` (macro map, §4 SP2).
> **Depends on:** SP1 (session substrate + browser layer), **DONE + live-verified** —
> `agent/browser.py` (chrome-devtools-mcp bring-up, egress-proxied, leak-tested),
> `agent/session.py` (AuthContext), HTTP-layer injection, `session doctor`.
> **Status:** design spec. Next: `writing-plans` → slice plans → implementation.

**Date:** 2026-07-07

## 1. Goal

Turn "test the root URL of a host" into "test the **N real authenticated
endpoints** the app actually calls." Drive the authenticated browser (SP1) through
the app's flows, **deterministically** harvest the real XHR/fetch endpoints +
params + bodies from the network panel, map the routes, and feed a ranked
**authenticated surface** into the existing hunt worklist. As a side effect, close
the **secrets-blind-on-403 gap**: the browser captures live JS bundles even on
hosts that 403 the raw fetcher, and those bundles feed the existing `leaklens`
scanner.

Today (`agent/fingerprint.py`) the deep-JS tools (katana/linkfinder/leaklens) run
**only on reachable 200/3xx hosts** (`DEEP_JS_OK`), and the hunt tests the endpoint
map from those tools — never the post-login XHR surface, never a 403 apex's JS.

## 2. Design philosophy fit (respect this)

The browser layer harvest is **deterministic code**, not vision-LLM:
`list_network_requests` + `get_network_request` + `take_snapshot` are code. Route
mapping, endpoint dedup/normalization, and ranking are code. An LLM is used ONLY
for the flow-walk **judgment** (which links/buttons to click to reach the
authenticated surface) — and even that is bounded and optional (a deterministic
same-origin link crawl is the floor; the LLM flow-walk is an opt-in enhancement).
The vision `browser-use` retires to a narrow fallback (§7).

## 3. Components

Four components, sequenced so each is independently testable and shippable:
(1) deterministic endpoint harvest → (2) worklist feed + ranking → (3) 403 JS-bundle
→ leaklens bridge → (4) bounded flow-walk (LLM-guided nav).

### 3.1 Deterministic endpoint harvest (`agent/crawl.py`)

- **Input:** an apex + host, an AuthContext (SP1 `--session`), the in-scope gate.
- **Drive:** launch the browser layer (SP1 `browser.launch_argv`, egress-proxied,
  authenticated via the persistent profile / injected session), navigate the host
  root, then a **same-origin deterministic link crawl**: read `take_snapshot` for
  in-scope `<a href>` targets, visit up to the crawl budget (§4), depth-bounded.
- **Harvest (the core):** after each navigation, read `list_network_requests` and
  `get_network_request` for every request; parse into a normalized record:
  ```
  Endpoint = {
    "method":   str,          # GET/POST/PUT/PATCH/DELETE
    "url":      str,          # absolute, in-scope only
    "path":     str,          # path component
    "params":   list[str],    # query keys + JSON/form body keys (names only, not values)
    "resource": str,          # xhr | fetch | document | script | ...
    "status":   int,
  }
  ```
  Reuse `browser.parse_network_list` / `parse_network_request` (SP1). Bodies/params
  are **key names only** — values are never stored (secret hygiene, SP1 §4.3).
- **Normalize + dedup:** collapse to a **path template** (numeric / UUID / hex
  segments → `:id`) so `/api/user/12` and `/api/user/34` are one endpoint. Dedup by
  `(method, path_template, sorted(params))`. Scope-gated: out-of-scope hosts dropped.
- **Output:** `list[Endpoint]` + a route map (`take_snapshot`-derived list of
  in-scope routes) written to the blackboard / `targets/<apex>/<host>/crawl.json`.

### 3.2 Worklist feed + ranking (`agent/rank.py` extension)

- Convert each harvested `Endpoint` into a **surface item** the hunt already
  understands: `{"url", "host", "param", "vuln_class", "case": "authed-endpoint",
  "source": "crawl"}`. One item per `(endpoint, param)` for param-bearing
  endpoints; one bare item otherwise.
- **vuln_class** is assigned by the existing deterministic triage signals
  (`triage.py`) over the endpoint's shape — NOT invented here. A state-changing
  method (POST/PUT/PATCH/DELETE) with an id-like param ranks toward IDOR/BAC; a
  reflected query param toward XSS/injection; an auth/token path toward
  auth-bypass. Unknown → generic, low confidence.
- **Ranking (deterministic, `rank_surface` extension):** authenticated + XHR +
  state-changing + id-param endpoints rank **above** the unauthenticated root and
  static assets. Rank key adds: `+authed`, `+state_changing`, `+has_id_param`,
  `+xhr`. Static (`.js/.css/.png/...`) and third-party ranked to the floor.
- Feed via the existing `seed_surface` / `add_surface` path in `orchestrator.run()`
  — the crawl produces `seed_surface`, the pipeline ranks + hunts best-first under
  the existing budget. **No change to the hunt loop itself.**

### 3.3 403 JS-bundle → leaklens bridge (closes the secrets gap)

- When a host is **bot-blocked / 403 to the raw fetcher** (`status not in
  DEEP_JS_OK` in fingerprint) but the **browser** can render it (Cloudflare passes a
  real Chrome), the crawl collects the live **JS bundle URLs** from
  `list_network_requests` (`resource == script`) and their bodies via
  `get_network_request` (response body) / direct proxied fetch through the browser.
- Those bundle bodies are written to a temp dir and fed to the **existing
  `leaklens`** runner (same `_leaklens_secrets` parser as fingerprint). The
  resulting secrets merge into the host fingerprint's `js.secrets`.
- **Result:** a 403 apex (e.g. `stripchat.com`) finally gets a secrets sweep — the
  exact gap the macro map named. Deterministic; no new scanner.

### 3.4 Bounded flow-walk (LLM-guided nav) — the one judgment step

- Optional enhancement over §3.1's deterministic link crawl: an LLM decides which
  in-scope links/buttons to click to reach the **authenticated** surface (panel,
  profile, stream room, account) that plain `<a href>` crawling misses (SPA
  buttons, JS-router links). It emits a bounded **click plan** (a list of
  `take_snapshot` UIDs to click), executed deterministically; after each click the
  harvest (§3.1) runs.
- **Bounded:** max clicks per apex (§4), read-only (no form submit beyond the
  already-completed login, no destructive buttons — an ROE preamble + a deny-list
  of destructive labels: delete/remove/pay/confirm/logout). Fail-open to the
  deterministic crawl if the LLM step is disabled or budget is spent.

## 4. Budgets (resolved — deterministic caps)

- **Crawl budget:** `max_pages = max(20, 10 * hosts_in_scope)` navigations per run,
  hard cap 200. **Depth:** ≤ 3 from each host root. Per-page network-request read
  cap 300. These are config constants (`agent/config.py`), overridable by a
  directive, NEVER by an LLM.
- **Flow-walk budget:** `max_clicks = max(1, ceil(hosts/3))` LLM click-plans per
  run, ≤ 8 clicks each. One flow-walk per host. Disabled by default on the
  cheap/no-signal tier; enabled when a session is present (authenticated run).
- **Wall-clock:** the existing per-hunt watchdog covers hunts; the crawl gets its
  own bound — `crawl_timeout = 180s` per host, fail-open (partial harvest is still
  fed). No unbounded browser session.

## 5. Data flow

```
SP1 AuthContext (--session) ─┐
                             ▼
  browser.launch_argv (egress-proxied, authed profile)
                             │
         ┌───────────────────┼─────────────────────────────┐
         ▼ take_snapshot     ▼ list/get_network_requests    ▼ script bodies (403 hosts)
   route map            Endpoint[] (normalized, deduped)   JS bundles ──▶ leaklens
         │                   │                                   │  (js.secrets)
         │                   ▼ triage vuln_class + rank          │
         │        authenticated surface items ──▶ seed_surface ──┼──▶ hunt worklist
         └────────────────── crawl.json (blackboard) ────────────┘   (7-Q gate) → report
```

## 6. Safety (binds all components — reuses SP1's three layers)

1. **Egress:** the crawl uses the SP1 browser layer — proxy-tier egress + WebRTC
   off + leak-test gate (`browser doctor`) already enforced. No new egress surface.
2. **Scope-gate:** every navigated URL and every harvested endpoint is passed
   through the existing in-scope gate; out-of-scope hosts are never visited (browser
   `--allowedUrlPattern` on Chrome 149+, plus the code-level gate always) nor
   harvested. The post-nav visited-URL audit (macro §3.2) runs.
3. **Read-only ROE:** the flow-walk never submits forms (beyond login) or clicks
   destructive controls (deny-list). Harvest stores param **names only**, never
   values — no session/secret value is written to `crawl.json`, events, or reports
   (SP1 `session.scrub` applies to any emitted text).
4. **Determinism:** budgets/depth/dedup/ranking are code constants, never LLM
   judgment. The single LLM step (flow-walk click choice) is bounded + fail-open.

## 7. Open decisions (resolved here)

- **`browser-use` (vision) fate:** **retired to a narrow fallback.** The
  deterministic browser layer (SP1 `agent/browser.py` + this crawl) replaces it for
  endpoint harvest and nav. `browser-use` stays only as an explicit last-resort for
  a target the deterministic crawl cannot render (kept behind a flag, not in the
  default pipeline). Not deleted in SP2 — demoted.
- **`linkfinder` cleanup (macro §4 minor):** `linkfinder` is a no-op today (wrong
  input shape, 55ms). The browser crawl (§3.1) supersedes its intent (endpoint
  harvest). **Retire `linkfinder`** from the fingerprint deep-JS set (remove the
  `runner_fn("linkfinder", …)` call), leaving katana for the unauthenticated pass
  and the browser crawl for the authenticated pass. One-line removal + test update.
- **Crawl budget / depth / ranking:** fixed in §4 / §3.2.

## 8. Slice breakdown (each = its own plan → implementation)

- **Slice 1 — deterministic harvest core (`agent/crawl.py`).** §3.1 normalize +
  dedup (path-template, `(method,path,params)` key) + the Endpoint model + route
  map, all **pure/offline-testable** over captured `list/get_network_request` text
  fixtures (reuse SP1 parsers). The live browser-drive seam is injectable (like
  SP1). **Ships first; biggest deterministic value.**
- **Slice 2 — worklist feed + ranking (§3.2).** Endpoint→surface-item conversion,
  triage vuln_class assignment, `rank_surface` extension, wired into
  `orchestrator.run()` via `seed_surface`. Offline-testable.
- **Slice 3 — 403 JS-bundle → leaklens bridge (§3.3) + `linkfinder` retire (§7).**
  Offline-testable (fake runner + fixture bundles); one live smoke on a 403 host.
- **Slice 4 — bounded flow-walk (§3.4).** The one LLM step; bounded + fail-open.
  Offline-testable with a FakeProvider click-plan.

## 9. Testing strategy

- **Pure/unit (no browser):** path-template normalization; `(method,path,params)`
  dedup; Endpoint parsing over SP1 `get_network_request` text fixtures; scope-gate
  drop; ranking order (authed/xhr/state-changing above root/static); endpoint→surface
  conversion; 403-bundle→leaklens wiring with a fake runner; flow-walk click-plan
  bounding with a FakeProvider.
- **Integration (opt-in, marked):** a live crawl against a captured-session app —
  harvest N endpoints, assert the authenticated surface is non-empty and in-scope;
  a 403-host JS-bundle sweep asserting leaklens ran on browser-captured bundles.
- **`--mock` stays honest:** no session / no browser ⇒ today's unauthenticated
  fingerprint-only surface, byte-identical.

## 10. Deferred (out of SP2)

- **SP3** — stateful multi-request harness (2-account IDOR/BAC replay, race). SP2
  only makes the authenticated surface **real + ranked**; SP3 consumes it.
- **SP4** — assisted co-pilot.
- **Producer B** (SP1) — still deferred.
