# Perceive → Think → Act Loop — Design

**Date:** 2026-10-21
**Status:** draft — one of 3 parallel design docs split from tonight's brainstorming
session (this is Track 1: the shared loop primitive; Track 2 = mini-bots, Track 3 =
agentic parallelism/MCP-session fix). Needs a reconciliation pass against Track 2's
doc before either is planned for implementation.
**Baseline SHA:** main @ `74a5fcf` (Lightpanda Cloud default browser backend)

## Intent / why

Tonight's correction: someone wired `agent/fingerprint.py` / `agent/triage.py` tonight
with a *new*, zero-LLM pair of browser probes (`agent/lightpanda_probe.py` —
`spa_detector`, `endpoint_liveness_batch`). Those are exactly right for what they do
(cheap, deterministic, "is this an SPA, does this route render"), but they are not what
the operator asked for here. The operator wants a loop that makes a real **judgment
call** about what to do next on a live screen — click this, fill that field, create a
resource, navigate deeper — backed by an actual (cheap) LLM, not a heuristic standing
in for one.

That judgment call is needed in more than one place:

- **Track 2's mini-bots** drive real write-actions against real targets (create a
  product, edit it, navigate between screens) to build organic knowledge of the app —
  endpoints, forms, workflows, test-case hypotheses — while staying under the radar
  of bot-detection (see Safety below; this repo has a real ban incident on file).
- Today's only comparable consumer, `amaterasu-explore` / `agent/flow.py`
  (`browser-use` sidecar), is a **vision-LLM, step-by-step, last-resort, manually
  invoked** pattern ("1 vision-LLM call per step", explicitly the expensive fallback
  when deterministic tools can't find the surface). It's a fine pattern for rare,
  human-triggered visual exploration; it is not a primitive other code can call
  cheaply and repeatedly.
- Nothing in the codebase today lets code say "drive this browser forward one
  judgment-bearing step, cheaply, repeatedly, safely" without either (a) writing full
  vision-LLM wiring per caller, or (b) faking judgment with more deterministic
  heuristics (the lightpanda_probe.py pattern, which is right for signal collection
  but wrong for "what should I click next").

So the loop is designed **once**, as infrastructure, rather than being hand-rolled
inside Track 2's bot code and then needing to be re-invented for the next caller that
needs the same shape (a future authed-crawl-with-judgment, a future "poke this form and
see what breaks" primitive, etc).

## Goals

- One reusable **capture → analyze → decide → act** primitive, callable as a plain
  function/class, that drives `BrowserBackend` (not a new browser abstraction).
- The model tier is **swappable/injectable** — same pattern the rest of the codebase
  already uses (`provider` injection in `dispatch.py`/`orchestrator.py`,
  `backend_factory` injection in `lightpanda_probe.py`). Track 2's qwen/Ollama cheap
  tier is the primary intended caller, but the loop itself does not hardcode Ollama,
  qwen, or any specific model id.
- The 3 anti-detection requirements (timing jitter, non-linear navigation, per-endpoint
  rate/cooldown tracking) are first-class, baked into "act" — not bolted on by each
  caller.
- Fails safe exactly like `lightpanda_probe.py`: a loop failure degrades to a clean
  result object, never raises into the caller, never crashes a hunt/bot run.
- Every real action goes through the existing scope gate and ROE — no bypass, no
  matter which model tier is driving.

## Non-goals

- This is **not** a replacement for the deterministic-code-first philosophy
  (`fingerprint.py`/`triage.py`/`lightpanda_probe.py`/the arsenal battery stay exactly
  as they are — pure code, no LLM, cheap signal collection). This loop exists
  specifically for the cases that are NOT signal collection: "given this screen, what
  do I do next" is genuinely judgment, which `CLAUDE.md`'s Design Philosophy explicitly
  carves out as the one place an LLM call is warranted.
- Not a second hunt/validate loop. It does not decide "is this a vulnerability" or
  write candidates — that judgment stays in `hunt.py`/`auth_hunt.py`/the 7-Question
  Gate. This loop's "decide" step outputs a *browser action*, not a *finding*.
- Not a replacement for `amaterasu-explore`/`flow.py`. That vision-LLM path stays for
  what it's good at (manually-invoked, screenshot-grade visual exploration, evidence
  capture). This loop is cheaper and structured (DOM/network/text in, not pixels), and
  meant to run unattended, repeatedly, driven by code rather than a human command.
- Not itself the exploration *strategy* — it does not decide the bot's overall goal
  ("map the checkout flow"), it executes one step of whatever goal the caller hands it.
  Track 2 owns the goal/campaign layer; this loop is what Track 2 calls per step.

## Anti-goals (shipping this must not do these)

- Must never let a model tier choice loosen scope/ROE enforcement. A cheap/weak model
  recommending an out-of-scope or destructive action must be blocked by the same
  deterministic gate a strong model's recommendation would hit — the gate sits between
  "decide" and "act", unconditionally.
- Must never bypass `get_browser_backend()`'s quota/fallback logic by constructing a
  backend directly (the exact discipline `lightpanda_probe.py`'s docstring calls out).
- Must never silently retry/hammer on failure — a stuck loop that keeps re-probing the
  same screen after an error is itself a detection risk (repeated identical traffic) and
  a cost risk (repeated LLM calls).

## The loop's shape

Four stages, run in order, one iteration = one step:

### 1. Capture

Produces a **structured bundle**, not a screenshot — this is DOM/network/text input to
a cheap text-only (or optionally vision-capable, but not assumed) model, matching the
"DOM-only, no vision" posture `config.py` already documents for `FLOW_MODEL`
(`"DeepSeek drives browser-use, DOM-only (no vision)"`). Built entirely from the
existing `BrowserBackend` Protocol methods — no new backend method needed:

```python
@dataclass
class Capture:
    url: str                    # backend.current_url()
    dom: str                    # backend.snapshot_dom() — a11y/DOM tree text
    network_tail: list[dict]    # backend.observe_network(since=<last capture's cursor>)
    step_index: int             # which iteration of the run this is
    # NOT included: screenshots/pixels (text-only by default, matching FLOW_MODEL's
    # DOM-only posture) and NOT the full action history (that lives in LoopState,
    # passed to "analyze" separately so Capture stays a cheap, single-step snapshot)
```

`snapshot_dom()` already returns an a11y/DOM tree with clickable-element refs (the
`uid` that `click(uid)` consumes) — that's the structured affordance list the model
reasons over, the same shape `CDPBackend`/`AgentBrowserBackend` already produce for
every other driving consumer. Capture never raises: like `lightpanda_probe.py`, a
`snapshot_dom()`/`observe_network()` failure degrades that field to `""`/`[]` rather
than aborting the step.

### 2. Analyze (the judgment call — this is the part that needs a real LLM)

Takes the `Capture`, the loop's `goal` (a short natural-language string the caller
supplies — "create a new product and note every field/validation error", "navigate
toward account settings"), and a bounded slice of `LoopState.history` (prior
steps-and-outcomes, so the model doesn't repeat itself or loop on a dead end).

The model call itself is **provider-injected**, same shape as `LLMProvider.complete()`
(`agent/provider.py`) / the Ollama `HybridProvider` tier routing
(`agent/ollama_provider.py`) — this loop does not open its own HTTP client to Ollama or
DeepSeek. The caller hands in a `provider` + a `model` tier string (e.g.
`MODEL_CHEAP`/qwen for Track 2's normal case; nothing stops a caller from passing
`MODEL_MID` for a harder step). The loop's own code has zero Ollama-specific or
DeepSeek-specific logic — exactly the separation `HybridProvider`'s fallback-to-DeepSeek
and circuit breaker already model: the *caller* picks the tier, the *provider* picks
how that tier is actually served (local qwen vs. DeepSeek fallback), the loop just
calls `provider.complete(prompt, model=model_tier, ...)`.

### 3. Decide

The **output contract** of "analyze" — a small structured object, not free text (the
prompt asks for a fenced ```json``` block, same convention `dispatch.extract_json()`
already parses):

```python
@dataclass
class Decision:
    action: str          # "click" | "type" | "navigate" | "submit" | "wait" | "stop"
    target: str | None   # a DOM uid (for click/type/submit) or a URL (for navigate)
    value: str | None    # text to type, or None
    rationale: str       # one line — why this step, for telemetry/debugging
    confidence: float    # 0..1 — low confidence can gate a cooldown/backoff in "act"
    new_knowledge: list[str]  # endpoints/forms/fields the model noticed worth recording,
                               # independent of what it chose to act on this step —
                               # this is the "organic knowledge" Track 2 wants out of
                               # the loop even on steps that don't act on that knowledge
```

A model reply that doesn't parse to a valid `Decision` is **not a loop failure** — it's
treated as `action: "stop", rationale: "unparseable reply"` and the loop ends that run
cleanly (mirrors `dispatch.extract_json()` returning `None` being a normal, handled
case, not an exception).

### 4. Act

Drives the chosen action through `BrowserBackend` (`navigate`/`click`/`evaluate` for
`type`/`submit` via DOM manipulation — exact mapping is implementer's call, see below).
This is where the three anti-detection requirements live, and where the scope gate sits:

1. **Scope gate, unconditionally, before every action.** The `Decision.target` (URL or
   the DOM uid's resolved destination where knowable) is checked against the same
   `ScopeGate`/`scope_audit` this repo already uses everywhere else
   (`agent/scope_gate.py`). An out-of-scope decision is refused and recorded as a
   blocked step, not executed, *regardless of model tier or confidence* — a cheap qwen
   call gets exactly the same gate a strong model's call would.
2. **Timing jitter.** Before issuing the action, sleep a randomized delay — never
   fixed, never instant. The loop owns a jitter function with a sane default
   distribution (e.g. a bounded log-normal or simple uniform range skewed toward
   "human read-then-act" timing), **injectable** so Track 2 or the operator can swap
   the curve after live testing. The exact distribution/parameters are explicitly
   *not* pinned here (see "Left to the builder").
3. **Non-linear navigation as a decide-time option, not an act-time hack.** Rather
   than "act" silently inserting detours, the prompt given to "analyze" names
   wandering as a *legitimate decision*: the model can choose to navigate to an
   intermediate/adjacent screen instead of the most direct path to the goal, and
   `Decision.rationale` records why. This keeps the wandering behavior inspectable
   (it shows up in history/telemetry as a real decision) instead of being an invisible
   act-time randomization the analyze step can't see or learn from. `LoopState`
   tracks a simple "steps since last wander" counter the prompt can reference, so the
   model has the information needed to actually vary its pattern rather than drifting
   back to shortest-path by default.
4. **Per-endpoint rate/cooldown tracking.** `LoopState` (or a small persisted
   structure keyed by `(host, normalized_path_or_action_type)`) counts recent hits;
   "act" refuses (or defers to a longer forced delay) an action that would be the Nth
   hit on the same endpoint inside a short window — the concrete N and window are an
   implementer/operator-tuned default, not invented here. This is the same shape as
   the existing `host_budget.py`/token-bucket style budgeting already used elsewhere
   in the pipeline (not reusing that module directly — it's host-level hunt budget,
   not per-endpoint timing — but matching its "deterministic code enforces the
   budget" posture).

Act never raises on a backend error (navigate/click/evaluate failure) — it returns a
failed-step result and the loop's stopping logic decides whether to continue or stop,
exactly like `lightpanda_probe.py` degrading a single failed probe without aborting the
batch.

### Stopping condition — **open question, not decided here**

The operator didn't settle this during brainstorming. Two candidate mechanisms, either
or both:

- **Max iterations** — a hard step cap per run (mirrors `FLOW_MAX_STEPS = 40` for the
  vision-LLM flow recorder, `HUNT_WAVE_WIDTH`/turn-cap patterns elsewhere in
  `config.py`).
- **No-new-information stopping** — end the run once N consecutive steps produce no
  `new_knowledge` and the model itself returns `action: "stop"` or keeps proposing
  actions the loop has already tried in this run (per `LoopState.history`).

Both are cheap to build; the open question is which is primary and what the numbers
are. Named explicitly in "Open questions for the operator" below — do not invent a
number.

## Interface contract for Track 2

**This is my proposed contract. Track 2's doc is being written in parallel and may ask
to change this shape — treat it as a starting point for a reconciliation pass, not
final.**

```python
# agent/perceive_think_act.py (proposed module name/location — sits next to
# lightpanda_probe.py / flow.py, same agent/ package)

def run_loop(
    host: str,
    goal: str,
    *,
    scope_gate: ScopeGate,              # required — no scope file, no run (fail-closed,
                                         # same posture as ScopeGate itself)
    provider,                           # injected LLMProvider — same Protocol as
                                         # agent/provider.py's LLMProvider
    model_tier: str = MODEL_CHEAP,      # a config.py tier constant, not a raw model id —
                                         # caller picks the tier, provider resolves it
    backend_factory=get_browser_backend,  # same injection pattern as lightpanda_probe.py
    max_iterations: int | None = None,  # None = rely on no-new-information stopping only
                                         # (see Open Questions — no default number here)
    jitter_fn=None,                     # injectable timing-jitter callable; None = loop's
                                         # built-in default distribution
    rate_tracker=None,                  # injectable per-endpoint cooldown tracker; None =
                                         # loop's own in-memory default (per-run only
                                         # unless the caller supplies a persisted one)
    auth_ctx: dict | None = None,       # an AuthContext dict (session.py shape) to inject
                                         # before the first navigate, for logged-in flows
    event_log=None,                     # EventLog, optional — same telemetry hook as
                                         # every other phase (llm_call, step events)
) -> LoopResult: ...

@dataclass
class LoopResult:
    status: str              # "completed" | "stopped" | "blocked" | "error"
    steps: list[dict]        # one entry per iteration: {capture_summary, decision,
                              # acted: bool, blocked_reason: str | None}
    knowledge: list[str]     # the union of every step's new_knowledge — this is the
                              # "organic knowledge" payload Track 2's worklist/memory
                              # wiring consumes
    cost_usd: float          # summed from provider.last_cost_usd across steps
    why: str                 # human-readable summary for telemetry (mirrors flow.py's
                              # `why` field on a stalled/unavailable result)
```

Design choices worth flagging to Track 2 explicitly:

- `run_loop` returns a result dict/dataclass, never raises — same contract as
  `flow.record()` and `lightpanda_probe.py`'s functions. Track 2's bot-dispatch code
  should not need a try/except around this call for the loop's own failures (only for
  genuinely unexpected errors in the caller's own glue code).
- `model_tier` is a `config.py` constant (`MODEL_CHEAP` etc.), not a bare string like
  `"qwen"` or `"qwen3.5:2b"` — keeps the loop decoupled from which model actually backs
  a tier, consistent with every other phase's `model_for(phase)` pattern.
- `auth_ctx` reuses `session.py`'s existing `AuthContext` shape rather than inventing a
  new credential-passing mechanism — Track 2's write-actions will almost always need to
  be logged in, and `session.py`/`credentials.py`/`login_config.py` already own that.
- The loop does **not** own retries/backoff on a 429 or WAF block from the *target* —
  that's a detection-risk decision, and belongs in "act"'s rate/cooldown logic (a
  blocked response should feed back into the cooldown tracker, not trigger an
  immediate retry).

## Constraints

- **Scope gate / ROE apply to every action, no exceptions for model tier.** The gate
  check in "act" is deterministic code (`scope_gate.py`), never an LLM self-check — a
  weak OR strong model's decision passes through the identical gate.
- **Must degrade safely like `lightpanda_probe.py`.** A backend-open failure, a
  navigation failure, a malformed model reply, a provider exception — every one of
  these ends the current step/run cleanly (`LoopResult.status` reflects it) and never
  propagates as an exception into the caller.
- **Must go through `get_browser_backend()`**, never construct `LightpandaBackend`/
  `CDPBackend`/`AgentBrowserBackend` directly — preserves the quota tracking and
  Lightpanda→Chrome fallback this repo already depends on.
- **ROE header injection** (`agent/roe.py`'s `HackerOne:` header for programs that
  mandate it) must reach actions this loop drives, same as it already does for arsenal
  tool traffic — browser-originated requests are the documented gap (`roe.py`'s own
  docstring flags this), so this loop inherits that gap rather than closing it; closing
  it is out of scope here but should be named, not silently ignored.
- **Must not introduce a second scope-checking implementation.** Reuse
  `agent.scope_gate.ScopeGate`/`scope_audit` exactly as-is.

## What's left to the builder

Named explicitly, not silent gaps:

- **Exact prompt template(s) for "analyze"** — how the goal, capture bundle, and
  history slice are assembled into the prompt text, and how much history to include
  before it crowds out a cheap model's limited context (the same `OLLAMA_NUM_CTX`
  budget-awareness `ollama_provider.py` already has to manage).
- **Exact `type`/`submit` → `BrowserBackend` mapping.** The Protocol has
  `click`/`navigate`/`evaluate`/`set_cookies` but no native `type_text`/`fill_form` —
  the builder decides whether `type`/`submit` are implemented via `evaluate()` (DOM
  manipulation script) or whether `BrowserBackend` gains new methods (a Protocol
  change, which should be minimal and additive).
- **Timing-jitter distribution and parameters.** The design says "never fixed, bounded,
  injectable, defaults chosen sensibly" — the actual curve/min/max is the builder's
  starting point, tuned by the operator after live testing (exactly as the operator's
  own framing put it tonight).
- **Rate/cooldown window and threshold (the N and the window).** Same posture — pick a
  conservative starting default, expect operator tuning.
- **Whether `rate_tracker` state persists across loop runs** (e.g. written to
  `targets/<apex>/` like `token_store.json` already does) or is purely in-memory
  per-run. In-memory-only is simpler and safer to ship first; cross-run persistence is
  a natural follow-up once Track 2's bots run repeatedly against the same host.
- **How `new_knowledge` strings get consumed downstream** (fed into `crawl.py`'s
  worklist? a dedicated memory write via the existing `memory` MCP? both?) — this is
  explicitly Track 2's call since it owns what the "organic knowledge" feeds.
- **Whether "analyze" is ever given a screenshot/vision capability** as an optional
  upgrade path for a step the DOM snapshot can't explain (a canvas-rendered widget, a
  CAPTCHA-adjacent control) — the default design is text-only/DOM-only; a vision
  escalation path, if wanted, is additive and left for later.

## Open questions for the operator

1. **Stopping condition — which is primary: max-iterations, no-new-information, or
   both together?** And if max-iterations, what's the starting cap (the design
   deliberately names no number)?
2. **Does `run_loop` need to produce a visible/replayable step log immediately** (for
   operator review of what a mini-bot actually did on a real target), or is
   `event_log`/telemetry sufficient at first and a dedicated viewer a later add?
3. **Should the per-endpoint rate/cooldown tracker persist across separate loop runs
   against the same host** (so two different bot sessions hours apart still respect
   each other's recent hits), or is per-run, in-memory tracking acceptable for v1?
4. **Is a vision-capable escalation path (screenshot → vision-LLM, falling back to
   `amaterasu-explore`'s pattern) wanted for steps the DOM snapshot can't explain, or is
   text/DOM-only acceptable as a hard limitation of this primitive for now?**
5. **For write-actions specifically (create/edit a resource): does the operator want
   an explicit allow-list of write-capable action types/goals per target** (e.g. "this
   bot may create products but never delete them" — mirroring the `--confirm`-gated
   destructive-tool pattern the arsenal already uses), or is "whatever the goal string
   says" sufficient operator control for v1?
