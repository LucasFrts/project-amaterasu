# auth_hunt browser-transport — design

**Date:** 2026-07-10
**Status:** approved-for-planning

## Problem

`auth_hunt` cannot hunt Cloudflare-bot-managed targets (e.g. stripchat.com). Both
its liveness probe and its replay sweep send over **raw HTTP** (`replay.build_send_fn`
→ httpx through the egress proxy). On a CF-challenged target every such request
returns **403 with a JS-challenge page**, regardless of valid session cookies —
because a raw HTTP client cannot solve the challenge and its `cf_clearance` (short-
lived, IP-bound) is stale after any egress rotation.

Consequence today:
- `_auth_live_contexts` (orchestrator) probes each saved AuthContext via
  `_egress_probe_runner(build_send_fn())` → CF 403 → `session_probe` reads not-live →
  `live_ctxs == []` → `auth_hunt_skipped` → empty report. The phase silently no-ops
  even when the sessions are genuinely live.
- Even if liveness were forced, the replay sweep's cross-account requests would also
  CF-403.

Proven working path (manual, 2026-07-10): a headless Chrome launched with the same
hardening as `chrome_launch_argv` (egress proxy + WebRTC-off + per-context profile),
navigated to the origin so Chrome solves the CF challenge and mints fresh
`cf_clearance` in the context jar, then an **in-page `fetch()`** (via CDP
`evaluate_script`) returns real 200 authed responses. The browser's real TLS/JA3
fingerprint + solved challenge is what beats CF; the raw client never can.

## Goal

Route `auth_hunt`'s liveness probe **and** replay sweep through the same browser
in-page-fetch transport that is already proven to pass CF, reusing the existing
per-identity browser infrastructure. After this, `auth_hunt` runs its full stack
(strategist brief, memory recall, impact-validation 7-Q gate, report, telemetry) on
CF-protected targets — no hand-rolled scripts.

Non-goals: the unauth hunt path, `--mock`, and existing raw-replay tests stay
unchanged. No change to `replay()` / `sweep()` signatures.

## Existing seams reused (no new browser stack)

- `agent/browser.py:chrome_launch_argv` — hardened native-Chrome argv (egress proxy,
  WebRTC-off, per-context persistent profile, CDP port).
- `agent/crawl.py:live_capture_factory` — already spawns **one hardened Chrome per
  AuthContext** and holds an `AgentBrowserSession` per context; `close_all()` tears
  them down after the sweep. Each context's profile is the identity (auth rides the
  profile; navigation warms CF).
- `agent/browser_backend.py:AgentBrowserBackend(session).evaluate(script)` — runs JS
  in that live, challenge-passed context. This is the in-page-fetch primitive.
- `agent/replay.py:replay(instance, identity=ctx, send_fn=…)` — unchanged. It injects
  the identity as a `Cookie:` header via `session.header_args`, then calls
  `send_fn(method, url, headers, body)`.

## Design

### 1. New unit: `browser_send_fn` (new file `agent/browser_transport.py`)

A factory that returns a `send_fn(method, url, headers, body) -> {status, headers, body}`
with the **same contract** as `replay.build_send_fn`, but executing each request as an
in-page fetch.

```
make_browser_send_fn(backends_by_cookie: dict[str, Backend],
                     *, eval_fn=None) -> send_fn
```

- `backends_by_cookie` maps a **distinguishing cookie value** (each identity's
  `stripchat_com_sessionId` value, or more generally the first cookie value from that
  identity's `session.header_args`) → the `AgentBrowserBackend` for that identity's
  warmed context.
- `send_fn` behaviour per call:
  1. Parse the incoming `Cookie:` header into name=value pairs.
  2. Find which identity this request is for by matching any cookie value against
     `backends_by_cookie`. No match → return `{"status": 0, "refused":
     "no-identity-context"}` (fail-closed: never send an ambiguous/unknown identity).
  3. Build a fetch JS snippet: method, url (same-origin path preferred), remaining
     headers **minus** `Cookie` (the context jar owns identity + cf_clearance),
     `credentials: "include"`, body when present.
  4. `backend.evaluate(js)` → parse `{status, len, body}` JSON → normalise to the
     `{status, headers, body}` record shape.
- Pure/testable: `eval_fn` (or the backend) is injected; unit tests pass a fake
  backend map + assert routing, Cookie-stripping, and response normalisation with **no
  browser**.
- The emitted JS is small, self-contained, and returns a JSON string
  `{"status":…, "body":…, "headers":{…}}`; a fetch/JSON error inside the page yields
  `{"status":0,"error":…}` → normalised to a refused record (fail-closed).

### 2. Routing key builder

A pure helper `identity_cookie_value(ctx: dict) -> str | None` returning the value the
router keys on for an AuthContext (first non-empty cookie from `header_args`, or a
named preference like `stripchat_com_sessionId` when present). Used to build
`backends_by_cookie`. Unit-tested against sample AuthContext dicts.

### 3. Orchestration change (`_auth_hunt` region of `orchestrator.py`)

New ordering when a browser is available (a live target run, not `--mock`):

1. Build the per-identity capture factory (`live_capture_factory`) **before** the
   liveness check, and warm one context per **registered** AuthContext by navigating
   it to the origin it will fetch against (the probe_url's host for the liveness
   check; the swept host for the sweep) so CF is solved and the in-page fetch stays
   same-origin. An in-page `fetch()` is origin-sensitive: the context must be on the
   request's origin (or same-site with `credentials:"include"`) before the fetch runs.
2. From those warmed contexts, build `backends_by_cookie` and the routing
   `browser_send_fn`.
3. Liveness: `_auth_live_contexts` uses a `_egress_probe_runner(browser_send_fn)` (the
   probe now passes CF). `live_ctxs` = the subset that reads logged-in.
4. Sweep + capture: reuse the **same** `browser_send_fn` as the sweep's `send_fn`, and
   the same factory for `capture_contexts`.
5. `factory.close_all()` in a `finally`.

Fallback: when no browser is available (`--mock`, tests, or a `--auth-transport raw`
opt-out), keep today's `build_send_fn()` raw path verbatim. A single branch selects
the transport; everything downstream is unchanged.

### 4. Config / flag

- `--auth-transport {browser,raw}` on the orchestrator CLI, default `browser` for live
  runs, forced `raw` under `--mock`. (Name/placement finalised in the plan.)

## Error handling / safety

- Fail-closed routing: unknown identity → refused record, never an unattributed send
  (a cross-account test that silently ran as nobody would be a bogus IDOR verdict).
- Egress: the browser is launched only via the hardened argv (egress proxy +
  WebRTC-off) — same IP cover as the raw path. No new leak surface; the host has no
  VPN, so a non-hardened launch is never introduced.
- Scope gate unchanged: the post-nav / post-PoC scope audit remains the active gate
  (browser scope-gate flag needs Chrome 149+, already handled).
- Bounded output: the in-page fetch reads a bounded slice of the body (mirror the
  existing `_bounded` cap in the replay MCP) so a large response can't balloon state.

## Testing

- `browser_transport` unit tests (no browser): routing by cookie value; Cookie-header
  stripping; response normalisation; fail-closed on unknown identity; mutating-method
  passthrough of body.
- `identity_cookie_value` unit tests over sample AuthContexts (named cookie present /
  absent / empty).
- Orchestration: a thin seam test with a fake factory + fake backends asserting the
  same `browser_send_fn` is handed to both the probe and the sweep, and that
  `close_all()` runs on both success and exception.
- Regression: existing raw-replay + `--mock` tests must stay green (transport
  branch defaults to raw under mock).
- Live acceptance (manual, documented): `auth_hunt` on stripchat.com reports
  `live_contexts >= 1` (no longer `auth_hunt_skipped`), and the cross-account sweep
  produces real 200/403 verdicts through the browser.

## Blast radius

New file `agent/browser_transport.py` + its tests; one branch + warm-first reorder in
the `_auth_hunt` region of `orchestrator.py`; one CLI flag. `replay.py`, `auth_hunt.py`
assembly, `crawl.py`, and all their tests untouched.
