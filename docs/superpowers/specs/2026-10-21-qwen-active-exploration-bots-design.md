# qwen-driven active-exploration mini-bots — Design

**Date:** 2026-10-21
**Status:** draft, awaiting approval
**Scope:** a new, explicitly opt-in exploration capability that organically uses a
target like a real user — including writes to resources it creates itself — driven
by a weak/cheap local LLM (qwen via Ollama). Companion to, not a replacement for,
the parallel "agentic parallelism" track (hunt/auth_hunt judgment) and the parallel
"perceive → think → act loop" primitive spec. Neither of those is touched here.

## Intent / why

Everything amaterasu does today against a target is either deterministic code
(recon, fingerprint, triage's rule-based signals, `battery.py`'s seeded probes) or
an LLM given a narrow, already-scoped judgment call (hunt a ranked lead, validate a
candidate). Nothing in the pipeline **acquires knowledge about the app the way a
real user would** — by wandering in with no prior knowledge, using a feature
end-to-end, and noticing along the way what that use exercised.

The operator's own framing: the difference between a bot that just walks into a
SaaS store and runs scripts against it, versus a bot that actually goes there,
creates a product, visits other screens, edits things, and organically picks up
knowledge of the system — its endpoints, and the many test cases that only become
visible once you're using the thing. A fixed script (even a good one) can only
exercise the paths someone already thought to write down. Walking through a UI with
per-step judgment is what surfaces the paths nobody wrote down — the second "edit
quantity" field that turns out to accept negative numbers, the screen that's only
reachable after a product exists, the hidden admin toggle that only shows up once
you've created something.

This needs real per-action LLM judgment, not a recorded macro, for two reasons:
1. **To look organic.** A script is instantly recognizable by its rigidity — same
   clicks, same order, same timing, every run. A model deciding the next move one
   step at a time, from what's actually on the current page, naturally varies.
2. **To notice things a script's author didn't anticipate.** The whole value is
   surfacing endpoints and test-case hypotheses nobody hardcoded in advance.

Why qwen (cheap/local) and not DeepSeek/Claude for this: this is high-volume,
low-stakes, per-step judgment ("what's the next plausible thing a real user would
click here") — exactly the mechanical-tier decision the hybrid provider's
`MODEL_CHEAP` lane exists for, at a cost per action that must stay near zero because
a session is dozens of actions. It is deliberately kept OUT of hunt/auth_hunt's
judgment loop — that stays a separate track (see Non-goals).

### Prior art already in this repo (read, not duplicated)

This is not a greenfield idea — the shape already exists once, just for a
different purpose:

- **`agent/copilot.py`'s `drive_loop`** is, today, the closest thing to a
  perceive → think → act loop in amaterasu: `observe_once` (perceive: merge
  browser network + DOM snapshot into scope-tagged surface) → `decide_action`
  (think: the ONE LLM call, returns one structured action) → `gate_action`
  (fail-closed scope check before the action runs) → `execute_action` (act) →
  post-action `current_url()` scope audit. It is built for a *different* job —
  handing control to an **operator's own authenticated browser** for a bounded,
  revocable hand-off (`COPILOT_MAX_STEPS=12`, `COPILOT_WALLCLOCK_S=180`,
  `control_fn` checked before every action) — not autonomous exploration, and its
  `gate_action` hard-refuses `evaluate` outright (`"evaluate-disabled"`).
- The parallel **"perceive → think → act loop" design** (expected at
  `docs/superpowers/specs/2026-10-21-perceive-think-act-loop-design.md`, not yet
  present as of writing) is, per the brief, meant to generalize this shape into a
  shared primitive. **Assumed interface, needs reconciliation:** this doc assumes
  that primitive will expose roughly `perceive(backend) -> observation`,
  `think(observation, goal, provider) -> action`, `act(action, backend) -> result`,
  with scope-gating as a wrapper the caller supplies (matching `gate_action`'s
  shape) — i.e. a generalized, provider-agnostic `drive_loop`. If the real
  primitive differs, the bot described here adapts to call it; it does not fork
  its own copy of `observe_once`/`decide_action`/`execute_action`.
- **`agent/lightpanda_probe.py`** (SP-Lightpanda Phase 2) is explicitly the wrong
  pattern for this: zero-LLM, one-shot, deterministic probes. It's cited in the
  brief only for its backend-factory discipline (`get_browser_backend()`,
  always-close, fail-safe-on-exception) — this bot reuses that discipline, not its
  zero-judgment design.
- **`docs/superpowers/specs/2026-10-18-deterministic-exploit-battery-design.md`**
  sets the house style for a new autonomous pre-hunt/alongside-hunt module:
  injectable deps, scope-gated, `--mock`-testable, reuse-don't-fork existing
  primitives (`send_fn`, `payload_mutate`, `payload_gate`, blackboard shapes).
  This bot is NOT zero-LLM like `battery.py`, but matches its wiring discipline.

## Goals

- A bot that, given a target (+ optionally an authenticated session), explores it
  the way a real user would: browses, uses a feature end-to-end (including a
  genuine write — e.g. creating a product), visits other screens, edits things —
  driven by qwen's per-action judgment, not a fixed script.
- Everything it learns lands in the existing blackboard shapes amaterasu already
  reads downstream (surface/suspected), so triage, crawl's worklist, and hunt
  benefit from it without a new parallel storage mechanism.
- Three concrete anti-detection behaviors — timing jitter, wandering navigation,
  and request-rate discipline — applied specifically to this bot's "explore +
  write" shape, not just inherited generically from the shared loop.
- Every action auditable after the fact via the existing event log, because the
  operator is explicitly accepting real-target risk in exchange for full logging.
- A bot crash degrades to "exploration incomplete," never to a corrupted
  `state.json` or a dead orchestrator run.

## Non-goals

- Inserting qwen (or any model) into hunt's or auth_hunt's core judgment loop.
  That is the separate "agentic parallelism" track. This bot's output is a
  blackboard **input** to that pipeline (more surface, more suspected classes),
  never a change to how hunt/auth_hunt itself decides things.
- Sending actual attack payloads (SQLi strings, XSS markup, path traversal, etc.).
  That is `payload_forge`'s job, downstream, once a hypothesis this bot surfaces
  gets picked up as a lead. This bot's writes are **plausible, benign-looking
  values** — see the ROE section; this line is the single most important one in
  this document.
- Building a new browser driving surface from scratch. It drives through
  `BrowserBackend` (via `get_browser_backend()`) exactly like every other browser
  consumer in this repo.
- Solving "is the target an authenticated SaaS app" generically. If an
  authenticated session already exists (`session.py`/`auth_hunt.py`'s existing
  wiring), the bot uses it; if not, it explores whatever is reachable anonymously
  and skips write-type actions that would require auth it doesn't have.
- Re-opening the "expand local model beyond the 3 cheap phases" question that was
  explicitly NON-GOALed in the 2026-10-19 hybrid-default/circuit-breaker design
  (`project_ollama_inflow_cuda_oom` memory). That non-goal was about silently
  routing *existing* orchestrator phases through Ollama. This bot is a **new**,
  explicitly operator-approved, explicitly opt-in capability whose only LLM
  consumer is its own per-action decide step — it does not change what model any
  existing phase uses.

## Anti-goals (would make this a failure even if it "works")

- A write that is reckless, spammy, or distinguishable from legitimate usage —
  e.g. creating 40 products in 90 seconds, hammering `POST /checkout` to see what
  happens, or sending obviously-malicious field values ("hi'; DROP TABLE—") in the
  course of "exploring." This is a failure **even if it technically produces a
  finding**, because of the stripchat precedent (see ROE section) — a banned
  account/IP is worse than a missed bug.
- A bot that mutates or deletes data it did not itself create (another user's
  listing, another user's review, a shared/global setting) in the name of
  "exploration." Even reversible, this crosses from "using the product" into
  "tampering with the product," which the ROE's "no destructive actions" line
  already forbids regardless of reversibility.
- A bot whose write actions require a human to notice and manually clean up
  irreversible side effects on a real target (sent an email, charged a card,
  posted publicly) under the banner of "it was just a test."
- A bot that silently burns through Ollama's VRAM budget and produces garbage
  actions instead of failing loud, re-creating the exact failure mode documented
  in `project_ollama_inflow_cuda_oom` (CUDA OOM → HTTP 500 → silently-wrong
  behavior) for a NEW consumer that memory file didn't anticipate.
- Treating "I got a 200 back" as success. A write-type action's result is only
  useful if the bot actually looks at what it triggered (new endpoints called,
  response shape, any client-side validation bypassed) — a bot that fires actions
  and never examines their effects isn't exploring, it's scripting with extra
  latency.

## Current state (verified in this repo)

- `agent/browser_backend.py` — `BrowserBackend` Protocol: `observe_network`,
  `get_request`, `snapshot_dom`, `current_url`, `navigate`, `click`, `evaluate`,
  `set_cookies`, `close`. **No `fill`/`type` method exists today.**
  `get_browser_backend()` is the only sanctioned way to obtain a backend —
  it prefers `LightpandaBackend` while quota allows, falls back to `CDPBackend`.
- `agent/copilot.py` — `drive_loop` + `decide_action`/`gate_action`/
  `execute_action`/`observe_once`, described above under Prior art.
  `gate_action` hard-disables `evaluate` (`"evaluate-disabled"`).
- `agent/scope_gate.py` — `ScopeGate.allows(host_or_url)`, fail-closed; plus
  `scope_audit(text, gate)` for post-hoc text scans (catches `Host:` header
  smuggling too).
- `agent/blackboard.py`'s `Subdomain` — per-host `state.json` with
  `surface` (list, deduped by `(url, param, vuln_class)` via `add_surface`),
  `suspected` (list of `{vuln_class, signal, confidence, evidence}` via
  `set_suspected`), `hypotheses` (gate-demoted candidates via `add_hypothesis`),
  `battery` (deterministic-battery brief), `probe_memory`, `candidates`,
  `confirmed`. Writes are atomic (`_save_atomic`: write `.tmp`, then `replace`).
- `agent/ollama_provider.py`'s `HybridProvider` — on `MODEL_CHEAP`, tries Ollama;
  on empty/exception result, silently falls back to DeepSeek and records
  `provider_hybrid` telemetry; after `LOCAL_DEAD_CONSECUTIVE_CAP` (=3) consecutive
  local failures, latches local off for the rest of the run and emits one loud
  `provider_health` event.
- `agent/payload_gate.py` — deterministic, regex-based, **unconditional** deny
  list for destructive filesystem/DB verbs ("proof-only, never destructive").
  Exists today for `payload_forge`'s output; reusable as a backstop filter on
  anything this bot ever types into a field, even though its values are meant to
  be benign by construction.
- `agent/telemetry.py`'s `EventLog.subsystem(name, *, host=, phase=, **counters)`
  appends one record per call to `events.jsonl` — the audit trail the operator is
  explicitly relying on to accept real-target risk.
- No existing timing-jitter, wander-budget, or per-endpoint rate-limit primitive
  exists anywhere in `agent/`. This is new.
- CLAUDE.md's `OPTIONAL_PHASES` is currently an empty list, "kept only as a
  landing spot for a future phase that genuinely needs to stay opt-in." This is
  that phase.

## Design

### Anchor scenario, end to end

A SaaS virtual-store target, no prior knowledge, optionally with an authenticated
session already captured by the existing session wiring:

1. **Arrive.** `navigate()` to the seed URL (same `target_url(host)` helper
   `lightpanda_probe.py` already uses). Perceive: DOM snapshot + observed network.
2. **Wander (nav pattern anti-detection).** Rather than beelining for "create
   product," the decide-step is given the goal *and* an instruction to browse
   plausibly first. It visits 2–4 (operator's call, see Stopping/Open Questions)
   in-scope screens a real new user would plausibly hit first — catalog, a
   product detail page, account/profile — each one perceived and logged, each one
   jittered-delayed from the last.
3. **Find the target flow.** Via a nav link (not a guessed URL — this bot does not
   invent endpoints the way `project_hunt_invented_api_versions` flagged as a bug
   in hunt), it reaches "create product" (or whatever create/edit flow is
   reachable).
4. **Act — a genuine write, on a resource it owns.** It fills the form with
   plausible, benign fake data (a realistic product name, a normal-looking price,
   a normal-looking description — generated by qwen itself, not hardcoded, so
   wording varies run to run) and submits. This is the one step that needs a
   Protocol capability that doesn't exist yet (see Constraints).
5. **Observe what that triggered.** Perceive again: what request(s) did the
   submit fire? What did the response look like? Any client-side validation that
   ran (or conspicuously didn't)?
6. **Edit the thing it just created.** Navigates to its own new product, edits one
   field (e.g. the price), observes the request that fires. This is the
   "manipulate-basket"/"product-tampering" shaped surface the eval harness
   already has challenge classes for — this bot's job is to *surface* that shape
   as a hypothesis, not to confirm it's exploitable.
7. **Record.** Two kinds of knowledge land on the blackboard (see below):
   the endpoints the flow actually called, and a hypothesis like "the price field
   on `PATCH /api/products/:id` accepted a value with no visible server-side
   bounds check in the client-rendered response — worth a server-side check."
8. **Wander again, then stop** per the Stopping condition below.

### Knowledge accumulation — reuse, don't fork

Two existing blackboard lists already have exactly the right shape:

- **Endpoint discovery → `surface`** (via `Subdomain.add_surface`). Every request
  the bot's actions actually triggered (not guessed) gets normalized the same way
  `crawl.py`'s `to_endpoint`/`endpoint_key` already do, and pushed through
  `add_surface`, deduped by `(url, param, vuln_class)` exactly like every other
  surface producer. Tagged with a `discovered_via: "active_exploration"` field (an
  additive key on the dict, not a new list) so downstream consumers and the
  eventual eval/telemetry story can tell this surface apart from recon/crawl's.
- **Test-case hypotheses → `suspected`** (via `Subdomain.set_suspected`, merged
  the same way triage already merges `tech_signals` + sector-intel + the
  js-heavy-route advisory into one list — `triage.py`'s `by_class` merge pattern
  is the thing to reuse, not fork). The bot's hypothesis is a signal exactly like
  `{"vuln_class": "business-logic", "signal": "price field editable post-creation
  with no observed bounds check", "confidence": 0.3, "evidence": "<request +
  before/after values>"}` — same shape, same confidence semantics (advisory, never
  a vuln class on its own) as the existing js-heavy-route signal in `triage.py`.
  Low, triage-tier confidence by design: this bot *noticed* something worth
  testing; it never confirms anything (same "advises only" boundary every other
  advisory role in this repo already respects).

No new storage mechanism, no new file, no new state.json field beyond the one
additive tag on existing surface items. This is also where the output feeds back
into the rest of the pipeline exactly like the brief asked: triage's merge already
reads `suspected`; `crawl.py`'s worklist-building and `auth_hunt.py`'s authed
worklist already read `surface`.

### The 3 anti-detection behaviors, concretely for this bot

The shared loop (parallel spec) may define timing/navigation/rate primitives
generically. This bot's requirements on top of whatever that provides:

**(a) Timing.** Every action (think-step included) waits a jittered delay before
executing, never a fixed interval. A sensible default shape: short delays (a few
seconds) between most actions, with occasional longer pauses (tens of seconds) to
mimic "reading the page" — never literally instant back-to-back requests. **Exact
curve (distribution, min/max, how often the long pause fires) is left to the
builder** — this is explicitly called out below and in Open Questions because it's
the one anti-detection parameter cheap to get wrong and expensive to discover wrong
(see the stripchat precedent).

**(b) Navigation pattern.** A per-session "wander budget": before the first write
action, and again between any two write actions, the bot must visit at least
`N_WANDER` in-scope screens that are not required to reach the write (chosen by the
decide-step from the live nav, never invented/guessed URLs). This directly answers
the operator's own description ("não vai direto no óbvio... visita outras telas").
**Exact `N_WANDER` is the operator's call** (see Open Questions); 2–4 is a
reasonable starting default to react to, not a number to treat as final.

**(c) Request-pattern / rate.** No more than `K_HAMMER` requests to the same
`(method, normalized_path)` — reusing `crawl.py`'s existing `endpoint_key`/
`normalize_path`, not a new normalizer — within a rolling window `T_HAMMER`. This
caps both the bot's own retries (e.g. a flaky submit) and any temptation for the
decide-step to "poke the same endpoint a few more times to be sure." **Exact
`K_HAMMER`/`T_HAMMER` are the operator's call** (see Open Questions); something
like "3 requests per 5 minutes per normalized endpoint" is a reasonable default to
react to.

All three are enforced as **deterministic code wrapping the think-step's chosen
action**, not left to qwen's judgment to self-regulate — matching this repo's
Design Philosophy ("deterministic code wherever possible; an LLM only where
judgment is genuinely required"). qwen decides *what* a plausible next action is;
deterministic code decides *whether* it's allowed to fire yet, same separation of
concerns `gate_action` already draws between `decide_action` (LLM) and the scope
check (code).

### Stopping condition (operator's call — two reasonable options to react to)

1. **No-new-knowledge streak.** Stop after `M` consecutive actions (wander or
   target) that added nothing new to `surface` or `suspected` — the bot has
   plausibly exhausted what this screen/flow teaches it. `M` itself is the
   operator's call; something in the 3–5 range is a reasonable default to react
   to.
2. **Screen/flow coverage cap.** Stop once the bot has completed one full
   create→view→edit cycle on `F` distinct feature flows (operator's call — even
   `F=1` for a first, conservative version is defensible, given this write to a
   real target).

These compose fine as a belt-and-suspenders pair (stop on whichever fires first),
alongside a hard backstop budget (max actions, max wall-clock) in the same spirit
as `COPILOT_MAX_STEPS`/`COPILOT_WALLCLOCK_S` — a bot must never run unbounded
regardless of how the knowledge-based stopping condition is tuned.

### Model tier + fallback

- Primary: qwen via `HybridProvider` on `MODEL_CHEAP`, reusing the existing
  circuit breaker verbatim — no new fallback logic to write.
- On the breaker tripping mid-session (3 consecutive local-dead cheap calls):
  **two options, operator's call** (see Open Questions):
  1. Let it ride — `HybridProvider` already silently serves DeepSeek-flash for
     the rest of the session once latched, and already emits the loud
     `provider_health` event once. The bot keeps exploring, just at a slightly
     higher (still cheap) per-action cost.
  2. Pause the bot entirely on the loud alarm and mark the session
     `degraded: "local-dead"` rather than silently spending DeepSeek budget on a
     capability whose whole premise was "near-zero cost." This matches the
     "never silent, never surprising" spirit the 2026-10-19 hybrid design shipped
     for every other cheap-tier consumer.
  Given this bot's whole premise is "near-zero-cost, OK to run generously because
  it's basically free," option 2 (pause + report degraded, no silent DeepSeek
  spend) is the better fit for its intent — but it's the operator's call, not a
  default this document decides unilaterally.

### Scope/ROE boundary — the most important section

**In-bounds writes:**
- Creating a new resource (product, post, comment, list item — whatever the
  target's domain supports) the bot itself initiates, using plausible, benign,
  non-malicious field values that a qwen-generated "realistic new user" would
  plausibly type.
- Editing a field on a resource **the bot itself created in this same session**
  (its own product's price, its own comment's text), to observe what that edit
  triggers.
- Values must never be attack payloads. No SQL/NoSQL syntax, no script tags, no
  path-traversal strings, no command-injection metacharacters, no deliberately
  oversized inputs chosen to probe limits. If a hypothesis like "this field might
  not validate server-side" is worth testing with an actual payload, that is
  exactly the hand-off point to `payload_forge`/hunt — a confirmed vuln_class
  signal in `suspected`, not a payload this bot sent itself. `payload_gate.py`'s
  existing destructive-verb filter is a reusable backstop on anything the bot
  types, even though by construction nothing it generates should ever trip it.

**Out-of-bounds writes (never, regardless of what qwen's judgment suggests):**
- Editing, deleting, or otherwise mutating a resource the bot did not itself
  create in this session — another (real or seeded) user's data, shared/global
  config, anything pre-existing on the target.
- Anything irreversible at scale: mass-creating resources, triggering outbound
  side effects (emails, webhooks, payments, notifications to real third parties),
  account-level actions (password change, account deletion, plan/billing
  changes) even on the bot's own throwaway identity if that identity is shared
  with the operator's real account anywhere.
- Repeating the exact failure mode in `project_stripchat_trust_gate_and_ban.md`:
  ~11 messages across 4 rooms in ~3 minutes got the operator's own aged,
  real-email-bound account permanently banned for "Spam." The lesson generalizes
  directly: **any write-capable exploration must assume the account/IP is a
  scarce, easily-burned resource**, never something to spend at script speed.
  This bot's whole anti-detection section exists because of that precedent.
- Using the operator's real/valuable account identity for this bot's sessions at
  all, where a throwaway account is available/creatable. Where no account system
  exists or the target requires the operator's own credentials, the bot's action
  budget on auth-gated write flows should be the most conservative of any setting
  in this document.

The boundary in one sentence: **a write this bot makes must be indistinguishable,
after the fact, from a real new user genuinely trying the product** — never a
probe, never a test string, never touching anything it doesn't own.

### Constraints

- Opens browser sessions **only** via `get_browser_backend()` — never constructs
  `LightpandaBackend`/`CDPBackend` directly, same rule `lightpanda_probe.py`
  documents and follows.
- Every navigate/write-type action is scope-gated fail-closed through
  `ScopeGate.allows()` before it fires, and `scope_audit()`-style post-action
  checking applies the same way `drive_loop`'s post-action `current_url()` check
  does — a landed-out-of-scope page stops the session, it doesn't get explored.
- Every action — perceive, think (decide+why), gate result, act, timing jitter
  applied, wander/target classification — is logged via `EventLog.subsystem()`
  into `events.jsonl`. This is the operator's explicit condition for accepting
  real-target risk ("se perdermos algo é na nossa conta do programa... se tivermos
  tudo registrado"): the log must be complete enough to reconstruct exactly what
  the bot did, in what order, with what values, if a program operator asks.
  `_record`/`_emit_provider_health`'s existing pattern (never let telemetry
  itself raise and crash the run) applies to this logging too.
- Package rooting / injectable deps / `--mock` offline testability, matching every
  other autonomous module in `agent/` (`battery.py`'s house style, `provider.py`'s
  `LLMProvider` Protocol pattern): the backend factory, the provider, the clock
  (for jitter), and the scope gate are all injected, never hardcoded, so this is
  unit-testable without a live browser or a live Ollama.
- **Protocol gap to close, not route around:** `BrowserBackend` has no way to type
  text into a field today. `CDPBackend`'s underlying transport (chrome-devtools-mcp)
  already exposes `fill`/`fill_form`/`type_text` tools; `AgentBrowserBackend` and
  `LightpandaBackend` need an equivalent narrowly-scoped `fill(uid, value)` (plain
  text input only) added to the Protocol and both backends. This is deliberately
  **not** the same thing as re-enabling `evaluate` — `copilot.py`'s `gate_action`
  hard-disables `evaluate` as a safety measure precisely because it's arbitrary JS
  execution; a scoped `fill` that only ever sets a named field's value is a much
  smaller, auditable surface and should stay that way. Do not reach for `evaluate`
  as a shortcut to fill a form.
- Egress: an exploration session is exactly the "rotated recon" shape CLAUDE.md
  already defines (`--egress proxy`), not the "trusted PoC" shape (`--egress
  direct`) — it's volume-y, interactive, exploratory traffic, not a one-shot
  confirmed-finding replay.
- A bot crash/exception at any single action must degrade to "exploration
  incomplete for this host" (logged, session marked `stopped: "error"`), never
  propagate and corrupt `state.json` — `Subdomain._save_atomic`'s tmp-then-replace
  pattern already guarantees the file itself can't half-write; the bot's own loop
  needs the same per-action try/except discipline `lightpanda_probe.py` already
  models (a probe failure never crashes the caller).
- Phase wiring: **superseded by the operator's Decisions section below** — ships
  as a default `--phases` token from the start (same posture as `battery`/
  `strix_exploit`), not via `OPTIONAL_PHASES`. (This paragraph originally
  recommended opt-in-only given the real-write risk; the operator decided
  otherwise during reconciliation — kept here struck-through-in-spirit so the
  reasoning that was overridden stays visible, not silently deleted.)

### What this is not reusing from `dispatch.run_agent`

The hunt/validate/report path dispatches full personas via
`dispatch.run_agent` — persona + matching A2 skill injection, `build_roe`, a
dedicated-role budget. This bot's think-step is a **lean, single-purpose
decide prompt**, architecturally closer to `copilot.py`'s `decide_action` (one
structured-JSON action per call, no skill injection, no persona) than to a
dispatched hunt sub-agent. Giving it the full `run_agent` treatment would be
over-engineering a per-action micro-decision that needs to run dozens of times
per session at near-zero cost.

## Left to the builder

- Exact timing-jitter distribution/curve (shape, min/max, long-pause frequency).
- Exact wander-budget number (`N_WANDER`) and hammer limits (`K_HAMMER`,
  `T_HAMMER`) — defaults proposed above, operator confirms (see Open Questions).
- Exact stopping-condition threshold(s) (`M` no-progress actions, `F` flow-
  coverage cap) — operator confirms (see Open Questions).
- Exact prompt wording for qwen's decide step (the "what would a plausible new
  user do next, given this screen and this goal" prompt) — follow
  `copilot.decide_action`'s schema-first, "return ONE action as JSON, nothing
  else" pattern; tune wording empirically against a real/sandboxed target.
- The exact fake-data generation approach for write values (qwen-generated
  per-field vs. a small deterministic faker library seeded per session) — either
  is fine as long as values stay visibly plausible and never attack-shaped;
  weigh LLM cost vs. variety.
- Exact shape of the `fill(uid, value)` Protocol addition and its three backend
  implementations (CDP, agent-browser, Lightpanda raw-CDP input events).
- Whether the bot gets its own `agent/explore.py` module or lands inside
  `agent/copilot.py` alongside `drive_loop` once the shared loop primitive exists
  — depends entirely on what that parallel spec actually ships as its interface.
- Whether an authenticated session is a hard precondition for write-type actions,
  or the bot degrades to read-only wandering when none is available (this
  document assumes the latter — degrade gracefully, don't block the whole bot on
  auth being present — but the builder should confirm against how `auth_hunt.py`
  already decides "do I have a usable authed surface").

## Decisions (operator, 2026-10-21)

- **Circuit-breaker fallback (was Q5):** when Ollama dies mid-session, do NOT
  pause. Alternate between `deepseek-flash` and Claude `haiku` as the fallback
  tier, and this alternation is the DEFAULT behavior (not an opt-in flag) —
  applies as soon as the hybrid tier's existing circuit-breaker latches, same
  trigger as today (`LOCAL_DEAD_CONSECUTIVE_CAP` consecutive failures).
- **Resource cleanup (was Q8):** leave created content in place at the end of a
  session — no self-delete step. A bot-created resource becoming visible to
  other real users is in-bounds; don't build a cleanup/delete action for v1.

- **Phase wiring (was Q6):** ships as a default orchestrator `--phases` token
  from the start — not a manual-standalone-first rollout. Same default-on
  posture as `battery`/`strix_exploit`.
- **Account/identity policy (was Q7):** no restriction — the bot may act using
  the operator's own real credentials when no throwaway account exists on a
  target. Whatever it does with that account stands (ties to the earlier
  "leave created content in place" decision) — no special-cased refusal.

## Backlog — gated on live measurement, not decidable up front

Per the operator (2026-10-21): these items can only be tuned AFTER real-target
runs produce data, not guessed now. Builder picks a conservative starting
default (named in the body above) and ships with it; revisit once runs produce
telemetry to look at.

1. Timing-jitter curve exact ranges — needs observed detection/ban signal across
   several real-target sessions before tuning past "short delay + occasional
   long pause."
2. Wander budget (`N_WANDER`) — 2–4 is the starting default; whether that's
   enough to look organic is only answerable from live-run behavior, not a guess.
3. Hammer limit (`K_HAMMER`/`T_HAMMER`) — "3 per 5 minutes" is the starting
   default; the right aggressiveness ceiling depends on per-program ToS/rate
   tolerance observed in practice, not a number set in the abstract.
4. Stopping condition numbers (`M` no-new-knowledge streak, `F` flow-coverage
   cap) — start conservative (`F=1`, one full flow then stop); only loosen once
   a few real runs show the bot reliably stops at a sane point without missing
   obvious surface.
