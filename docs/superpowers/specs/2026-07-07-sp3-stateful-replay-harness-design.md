# SP3 — Stateful multi-request harness (2-account IDOR/BAC + race replay)

Date: 2026-07-07
Sub-project: SP3 of the deep-app / assisted-hunting macro design
(`2026-07-07-deep-app-assisted-hunting-macro-design.md`).
Depends on: SP1 (session substrate — `AuthContext`, cred store, browser bring-up)
and SP2 (deep crawl — `agent/crawl.py`, `crawl_live`, endpoint harvest).

## 1. Problem

amaterasu today hunts what a **single one-shot request** can express. IDOR, broken
access control (BAC), and race / business-logic bugs are *inherently multi-user or
multi-request*: to show "user B can read user A's object" you must capture a real
object reference while acting as A and replay it as B, then diff the responses. To
show a double-spend you must fire the same state-changing request concurrently.
Neither is expressible in the current pipeline.

SP2 harvests authenticated endpoints, but stores **param NAMES only, no values**
(`crawl.py` header comment). So the seeded surface cannot be replayed — the real
object ids are discarded. SP3 closes this.

## 2. Goal

A deterministic **capture → replay → diff** substrate plus **race primitives**,
exposed two ways:

1. **A tool the hunt agent drives mid-hunt** (operational autonomy — the agent
   drives pages, spots a ref, replays it in-context).
2. **A deterministic sweep hung on the dual-context crawl** (coverage — everything
   the navigation surfaced gets replayed + diffed, fail-open).

The two entry points are unified by a new **`auth_hunt` pipeline phase** (§4.8): the
deterministic sweep is a *step inside* that phase (its first act is navigation — the
dual-context crawl), and the tool is what the phase's hunt loop drives. So the
replay never fires in a vacuum — it lives inside a phase that owns the navigation
flow + accounts + tests. That is the bar for belonging in the pipeline (a
navigation-encompassing flow, not a bare test-runner). The same engine backs both.

Confirmation path (per the brainstorm): the deterministic diff **flags and ranks**
candidates; the **LLM hunt agent decides** and drives follow-up; the existing 7-Q
**validator re-runs the replay** to kill flakes before promotion.

## 3. Non-goals

- SP4 assisted co-pilot (live-Chrome attach) — deferred.
- Autonomous login driver (Producer B) — still deferred; A/B contexts come from
  SP1 assisted capture / warmed `--userDataDir` profiles.
- Replacing the host-level hunt loop. SP3 adds a case type and a new `auth_hunt`
  phase, and gives the standard `hunt` a light anonymous nav pass (§4.9); it does
  not otherwise change how single-host unauth hunting decides findings.

## 4. Design

### 4.1 Components

| Module | Purpose |
|---|---|
| `agent/replay.py` | Deterministic engine: reconstruct captured request → strip stored identity → inject chosen identity (AuthContext A / B / none) → send via egress proxy → capture full response. Plus race primitives. Scope-gated pre-send + scope-audited post-send. All network I/O behind an injectable `send_fn` seam. |
| `agent/diff.py` | Deterministic 3-way diff (own / cross / unauth) → scored `replay_case` candidate. No LLM. |
| `agent/crawl.py` (extend) | Persist **concrete** object-scoped request instances per identity; dual-context crawl driver. |
| `skills/idor-replay/SKILL.md` | New hunt skill: when/how the agent drives the replay tool. |
| `agent/mcp/amaterasu-mcp.json` (+ bridge) | Register `replay` + `replay_race` MCP hands, backed by `replay.py`. |
| `agent/config.py` (extend) | `REPLAY_*` constants. |

### 4.2 Capture (concrete instances)

During crawl, an instance is **object-scoped** when its normalized path took an id
substitution (`:id` from `crawl.normalize_path`) OR it carries ref-looking query /
body keys (id, uuid, `*_id`, ref, token, order, account, etc.). Persist those to:

```
targets/<apex>/replay/<context>/instances.jsonl
```

Each record:

```json
{
  "method": "GET",
  "url": "https://app.example.com/api/orders/8412",   // REAL id preserved
  "headers": { "...": "..." },                          // identity headers STRIPPED
  "body": null,
  "endpoint_key": "GET /api/orders/:id ()",
  "captured_as": "userA",
  "baseline_status": 200,
  "baseline_len": 1873,
  "baseline_body_ref": "targets/<apex>/replay/userA/bodies/<hash>.txt"
}
```

- **Identity headers (`Cookie`, `Authorization`, and any AuthContext header names)
  are stripped on store.** They are re-injected from the chosen `AuthContext` at
  replay time. This keeps captures identity-neutral and lets one instance be
  replayed as A, B, or none.
- The crawl's own live response is the **owner baseline** (status, length, body).
- **Dual-context** = run `crawl_live` once per `AuthContext`, each with its own
  persistent `--userDataDir` profile (A, B). chrome-devtools-mcp has no
  per-request cookie tool (SP1 finding), so identity = a warmed profile per
  context. Captures are tagged by owner.
- Per-host instance count capped at `MAX_REPLAY_INSTANCES` (dedup by
  `endpoint_key`, keep first concrete instance per key per owner).

### 4.3 Replay matrix + diff

For each object-scoped instance owned by owner `O` with ref `R`:

| Identity | Expectation | Meaning if it 200s with O's object |
|---|---|---|
| **own** (replay as `O`) | still works, matches baseline | control — confirms the replay is faithful |
| **cross** (replay as the other context) | denied (401/403/404) | **IDOR / BAC** |
| **unauth** (no auth) | denied | **missing-authentication BAC** |

`diff.py` scores deterministically from:

- **status class** (2xx vs 401/403/404 vs other),
- **body similarity** to the owner baseline (normalized-JSON equality when both
  parse as JSON; else token/shingle Jaccard over `BODY_SIM_THRESHOLD`),
- **content-length delta ratio**,
- **owner-unique token present** in the cross/unauth response (the real object id
  `R`, and any owner-identifying value known from the `AuthContext`, e.g. the
  registered username/email from the cred store).

Verdict → `strong | weak | none`:

- **strong** = cross (or unauth) returns 2xx **and** body ~matches owner baseline
  **and** differs from the replayer's OWN-object response (rules out "everyone sees
  the same public page") **and** owner-unique token present.
- **weak** = 2xx + partial similarity, or missing one signal → flagged for the LLM
  agent, not auto-anything.
- **none** = properly denied.

### 4.4 Candidate / case schema

New blackboard case item, carried through the pipeline to the validator:

```json
{
  "type": "replay_case",
  "vuln_class": "idor",            // idor | bac | race
  "method": "GET",
  "url": "https://app.example.com/api/orders/8412",
  "ref": "8412",
  "captured_as": "userA",
  "replay_as": "userB",            // or "none"
  "baseline_status": 200,
  "replay_status": 200,
  "body_sim": 0.98,
  "owner_token_present": true,
  "confidence": "strong",
  "evidence_refs": ["targets/<apex>/replay/.../<hash>.txt", "..."],
  "why": "userB read userA's order object (200, body matches A baseline, differs from B's own order)"
}
```

`replay.cases_to_surface(cases)` maps these into hunt surface items (matching the
blackboard `add_surface` key shape, the same pattern as SP2
`endpoints_to_surface`), so the LLM hunt agent consumes them through the existing
worklist.

### 4.5 Race primitives (in `replay.py`)

All bounded by config constants; all emit `replay_case` with `vuln_class:"race"`.

- **`burst(instance, n, identity)`** — fire `n` concurrent copies of a captured
  state-changing request as one identity; collect all statuses. Signal =
  successes > `expected_max` (default 1). Double-spend / coupon reuse / TOCTOU.
- **`cross_burst(instance, n)`** — `n` concurrent copies alternating A/B
  identities; two-identity races on one limited resource.
- **`sequence(instances[], identities[])`** — ordered replay of a captured chain to
  exploit a state transition (business logic: skip a step, reuse a one-time token).
  The chain is **LLM-proposed** (reuses SP2 flow-walk's single judgment step —
  `provider` proposes the ordered uids/instances), then the engine executes it
  **deterministically**. Signal = final-state anomaly (a step that should have been
  rejected returns success). Bounded by `SEQUENCE_MAX_STEPS`.

Concurrency uses an **injectable executor** (`ThreadPoolExecutor` in prod, a
deterministic fake in tests) so race tests never flake.

### 4.6 Entry points

**Tool (hunt autonomy).** Two MCP hands backed by `replay.py`:

- `replay(instance, as="B"|"none")` → returns the diff verdict + evidence refs.
- `replay_race(instance, mode="burst"|"cross", n)` → returns the burst outcome.

Registered in `amaterasu-mcp.json` and exposed to the hunt agent. `skills/idor-replay/SKILL.md`
documents the trigger (agent drove a page, holds a concrete object-scoped request,
wants to test cross-access or a race). This is where the agent's page-driving
autonomy is preserved — it tests in-context, at the moment of judgment.

**Sweep (deterministic coverage).** `replay.sweep(apex, *, provider, scope_gate, send_fn)`:

1. loads `instances.jsonl` for each context,
2. builds the replay matrix (own / cross / unauth per instance),
3. runs `diff.py`,
4. emits `replay_case` candidates → `cases_to_surface` → worklist.

**Fail-open**: any capture/replay/diff error yields no candidate, never raises — the
rest of the run proceeds. The sweep is **step 4 of the `auth_hunt` phase** (§4.8) —
it runs only after that phase's dual-context crawl produced captures, never
standalone.

### 4.7 Confirmation path

Flagged candidates (strong + weak) enter the worklist. The **LLM hunt agent**
(seeded with the `replay_case` + the `idor-replay` skill) decides and drives
follow-up. A promoted candidate then passes the existing **7-Question validator**,
which **re-runs the replay** (re-testing the flaky signal) before the finding is
confirmed. Out-of-scope or non-reproducing candidates are killed there.

### 4.8 Pipeline integration — the `auth_hunt` phase

SP3's engine and SP1/SP2's navigation are wired into a new **authenticated hunt
phase** that runs *after* the existing (unauth / host-level) `hunt` phase:

```
recon → fingerprint → triage → hunt (unauth)  →  auth_hunt  → validate → report
                                  │  ▲               ▲
                anon nav pass ────┘  └─ feedback edge ┘
                (§4.9: light         (an unauth item that 401s / needs a session
                 unauth crawl         is re-tagged authed and picked up by auth_hunt)
                 feeds hunt)
```

`auth_hunt` is a real phase because it **owns a navigation-encompassing flow +
accounts + tests** — not a bare replay step. Its steps:

1. **Precondition + liveness.** Requires ≥1 `AuthContext` (SP1 cred store +
   assisted capture). **None → the phase is a logged no-op** (never silently
   missing). Each context is checked with SP1 `session doctor`
   (`session_probe` / `_looks_logged_out`); dead ones are skipped/flagged for
   re-capture. **≥2 live contexts** unlock cross-account IDOR / cross-burst /
   sequence; **1 context** still runs authenticated surface + the unauth-diff BAC
   case.
2. **Dual-context crawl.** `crawl_live` (SP2) once per live context, each with its
   own persistent `--userDataDir` profile → endpoints + concrete instances (§4.2).
3. **Seed authenticated surface.** `endpoints_to_surface` (SP2) + object-scoped
   instances → worklist, impact-ranked.
4. **Replay sweep.** The §4.6 sweep — matrix + `diff.py` → `replay_case`
   candidates → worklist.
5. **Authenticated hunt loop.** The LLM hunt agent works the *authenticated*
   worklist with the full tool ensemble available in one context:
   **chrome-devtools-mcp** (navigate / click / snapshot — SP2) + **`replay` /
   `replay_race`** (SP3) + burp + rag. This is where "the tool speaks to the
   navigation tools": the agent can navigate to establish state → capture a fresh
   instance → replay it cross-account, a full chain in one turn. `AuthContext` is
   injected into every outbound request (SP1 `_build_runner_fn` / `-H`).
6. **Validate + report.** `replay_case` and authenticated candidates pass the 7-Q
   validator, which **re-runs the replay** to kill flakes, then report.

**Shared worklist, tagged (not forked).** One blackboard `surface`. Each item
carries `auth_level: "unauth" | "authed"` and `source: "fingerprint" | "crawl" |
"replay"`. The `hunt` phase works `unauth` items; `auth_hunt` works `authed` items.
Ranking, resume (`state.json`), and telemetry stay unified. The **feedback edge**:
a `hunt`-phase item that comes back needing a session (401/redirect-to-login) is
re-tagged `authed`, so `auth_hunt` picks it up — the phases chain, not merely
sequence.

**Separate authenticated budget.** `auth_hunt` computes its **own** hunt budget,
independent of the unauth `hunt` budget, from the live-context / authed-host count
(`compute_auth_hunt_budget`, floors ≥1 per live context, same floor discipline as
`compute_hunt_budget`). This isolates high-impact authenticated testing from unauth
churn — the unauth hunt cannot starve it, and vice-versa. Impact-first ranking still
applies *within* the authenticated worklist.

**Phase selection.** `auth_hunt` is in the **default phase list** (after `hunt`),
but precondition-gated: inert + logged when no accounts exist, so it is never
forgotten yet never fires without creds. Skippable/selectable via `--phases` like
any phase.

### 4.9 Unauthenticated navigation in the standard `hunt` phase

Navigation is not only for authenticated flows: every site has public endpoints,
JS-rendered forms (login / signup / search / contact), and unauth screens that the
deterministic recon/fingerprint miss. The standard (unauth) `hunt` phase gets a
**light, bounded, anonymous navigation pass** so it captures that value — without
any login and without touching protected endpoints.

- **Anon nav pass (a `hunt` pre-step).** Run `crawl_live` (SP2) with **no
  `AuthContext`** (anonymous), bounded by a lighter cap than `auth_hunt`
  (`CRAWL_UNAUTH_MAX_PAGES`, shallower depth). Harvest public endpoints **and forms**
  (`<form>` actions + input names, incl. JS-rendered) + JS bundles → `endpoints_to_surface`
  → the **unauth** worklist (`auth_level:"unauth"`, `source:"crawl"`). The
  403-JS-bundle → leaklens bridge (SP2) already applies here.
- **Navigation tool subset in the unauth hunt loop.** The unauth hunt agent gets
  the **discovery** tools — chrome-devtools-mcp (navigate / click / snapshot /
  `evaluate_script` for DOM-XSS) — for in-context testing of what it finds. It does
  **not** get `replay` / `replay_race` (no identity to replay as).
- **Scope of unauth navigation = unauth vuln classes only:** reflected/DOM XSS,
  open redirect, SSRF/injection on public params, form-based injection, JS secret
  leaks, unauth info disclosure. **Explicitly NOT** IDOR / BAC / race / cross-account
  replay / protected-endpoint access — those require an identity and live only in
  `auth_hunt` (§4.8).
- **Default-on but light + fail-open.** The pass runs by default in `hunt`, bounded
  small (browser cost is real but low at this cap); if the browser/egress is
  unavailable it is a logged skip, never a hard failure. `--crawl off` disables it.

This reuses SP2's crawl machinery; the SP3-new part is formalizing the anonymous
pass as a standard `hunt` step (with form discovery) and scoping the unauth agent's
tool set. The intense, identity-driven navigation stays in `auth_hunt`.

## 5. Safety (three deterministic layers, extended to replay)

1. **Scope gate** on every replay URL **pre-send** + **post-replay scope audit**
   (including any `Host:` header in the reconstructed request) — an out-of-scope
   replay is never promoted (reuses `scope_gate` / `scope_audit`).
2. **Egress**: every replay routes through the egress proxy (host loopback
   `127.0.0.1:8888`, SP1). Replay **refuses a real target with no egress**, same
   fail-closed rule as the arsenal runner.
3. **Destructive guard**: GET / idempotent replay runs freely (reads — the IDOR
   read case). **State-changing methods (POST/PUT/DELETE/PATCH) and ALL race
   bursts mutate state** → they require explicit `--confirm` (reuses the
   aggressive-tool gate). No mutating replay or race without it.
4. **Identity scrub**: AuthContext secrets scrubbed from `events.jsonl` / logs
   (reuse `session.scrub`).

## 6. Config constants (`agent/config.py`)

| Constant | Default | Meaning |
|---|---|---|
| `RACE_BURST_N` | 20 | copies per burst |
| `RACE_TIMEOUT` | 10 | seconds, whole burst |
| `BODY_SIM_THRESHOLD` | 0.85 | Jaccard cutoff for "body matches baseline" |
| `MAX_REPLAY_INSTANCES` | 40 | per-host cap on captured instances |
| `SEQUENCE_MAX_STEPS` | 6 | max steps in an ordered chain |
| `REPLAY_EXPECTED_MAX_SUCCESS` | 1 | successes above this in a burst = race signal |
| `AUTH_HUNT_PER_CONTEXT` | 3 | auth-hunt budget floor per live AuthContext (feeds `compute_auth_hunt_budget`) |
| `CRAWL_UNAUTH_MAX_PAGES` | 15 | page cap for the light anonymous nav pass in the standard `hunt` (§4.9) |

(Constants, not env — same policy as `CRAWL_*`.)

## 7. Slices (build order)

Each slice: offline tests + full agent suite green; live-verify at slice end
against a real egress-proxied target (SP2 style).

1. **Concrete-instance capture** — object-scoped detection, `instances.jsonl`
   persistence (identity-stripped, baseline captured), dual-context crawl driver
   (per-context `--userDataDir`). No replay yet.
2. **Replay engine + 3-way diff** — `agent/replay.py` (reconstruct → inject
   identity → send via `send_fn` → capture response; scope + egress + destructive
   gates) and `agent/diff.py` (deterministic verdict). Single-request IDOR/BAC
   end-to-end over injected seams.
3. **Race primitives** — `burst`, `cross_burst`, `sequence` (injectable executor;
   LLM-proposed chain reusing flow-walk).
4. **`auth_hunt` phase + entry points** — the new authenticated hunt phase (§4.8):
   precondition/liveness gate, dual-context crawl, seed authed surface,
   `replay.sweep` + `cases_to_surface`, authenticated hunt loop with the tool
   ensemble. Includes: MCP `replay`/`replay_race` hands + `idor-replay` skill
   (autonomy path); shared tagged worklist (`auth_level` / `source`) + the
   unauth→authed feedback edge; `compute_auth_hunt_budget` (separate budget);
   default-but-gated phase selection; validator replay re-run for `replay_case`.
   Also wires the §4.9 anonymous nav pass into the standard `hunt` (SP2 crawl
   reuse, no AuthContext + form discovery) and scopes the unauth agent's tool
   subset (navigation/discovery, no replay).

## 8. Testing

- Injectable seams everywhere: `send_fn` (network), `driver_fn` (browser),
  `provider` (`FakeProvider`), race `executor`. `--mock` runs the whole SP3 path
  offline.
- `diff.py`: table-driven unit tests over crafted (baseline, cross, unauth)
  response triples → asserted verdicts, incl. the "public page for everyone" and
  "B legitimately owns it" false-positive controls.
- Race: injected deterministic executor returns scripted statuses → assert
  signal / no-signal without real concurrency.
- Scope + destructive gates: assert an out-of-scope replay URL and a POST replay
  without `--confirm` are both refused.

## 9. Open decisions (resolved here)

- **Capture mode**: dual-context (A+B) **plus** unauth replay. (Chosen for
  strongest diff + missing-auth coverage.)
- **Replay engine**: new deterministic module, not the arsenal CLI or Burp.
- **Confirmation**: deterministic diff flags → LLM hunt agent decides → validator
  re-runs.
- **Phase vs tool**: shared engine, **two entry points** unified by the
  `auth_hunt` phase (§4.8) — the sweep is a phase step, the tool is used in the
  phase's hunt loop. No bare phase.
- **Race primitives**: all three (burst, cross-burst, sequence) in first SP3.
- **`auth_hunt` in phase list**: **default, precondition-gated** (inert+logged
  without accounts) — not opt-in-only.
- **Budget**: `auth_hunt` gets a **separate** budget (`compute_auth_hunt_budget`,
  floor per live context), isolated from the unauth hunt budget.
- **Unauth navigation** (§4.9): the standard `hunt` gets a **light, default-on,
  fail-open** anonymous nav pass (form + endpoint discovery, `CRAWL_UNAUTH_MAX_PAGES`)
  and the discovery tool subset — **no** identity-dependent tests (those stay
  `auth_hunt`).

## 10. Dependencies / risks

- **Two warmed profiles per apex** (A, B) required for dual-context capture — the
  operator logs in as both via SP1 assisted capture. Documented as an operator
  prerequisite.
- **`--allowedUrlPattern` inert on Chrome 147** (SP1 finding) — the post-nav /
  post-replay scope **audit** remains the active gate; unchanged risk posture.
- **Body-similarity false positives** on templated pages — mitigated by the
  "differs from replayer's own-object response" control and the owner-unique-token
  signal; residual ambiguity flows to the LLM agent as `weak`, never auto-promoted.
