# Plan: decompose `orchestrator.run()` into a RunState + per-phase functions (v2 redo)

Status: PLAN ONLY. No source edits yet. Target: `agent/orchestrator.py` (4715 lines,
`run()` spans **lines 1394–3422**). Branch `refactor/orchestrator-run-decomposition-v2`
off main `6c0f8b8`. Implementer is Haiku-tier: follow line numbers and names exactly.

## 0. Architectural finding (re-verified against the CURRENT 4715-line file)

`run()` is a shallow, inline phase machine ~2030 lines long. Each phase is a bare
`if "<phase>" in phases:` block mutating shared locals in place; to understand any one
phase you must hold the whole function in your head (no **locality**, no **depth**). The
fix: give the run one **deep module** per phase behind a thin **interface** `_phase_<name>(rs)`,
carrying cross-phase state in one **RunState** carrier (not scattered locals).

The false-deep interface is still here, grown. The hunt-lead result handler is the nested
closure **`_process_hunt_result` at lines 2580–2806** (227 lines). Its declared signature is
`(hres, item, key, lk, cands_before, probes_before, fresh_intel, no_progress, lead)` — 9 params
— but it silently closes over ~30 enclosing names (listed in §4). A small **adapter** object
with those deps as named fields converts that false-deep interface into a real one.

Its sibling closure **`_reflect` at lines 2569–2578** (closes over `strategist, pending,
worklist, sd, sub`) folds onto the same object.

`RunContext` is **taken** (`agent/memory/run_context.py`, used at line 1474 as
`RunContext.begin(...)`). Carrier MUST be named **`RunState`**. The per-host lead adapter MUST
NOT be `RunContext`/`HuntContext`-colliding; use **`_LeadProcessor`**.

Helpers already lifted to module scope (good **leverage**, do NOT re-extract; call as-is):
`_validate_candidate` (383), `_run_consult` (584), `_lead_outcome` (648),
`_next_no_progress` (721), `_verdict_reasoning` (805), `_persist_inflight` (882),
`_hunt_one_lead` (1137), `_battery_bridge` (1343), plus all the small free functions 98–1136.

## 1. Canonical phase set (config.py:PHASES line 117–118), confirmed against run()

```
recon, fingerprint, triage, battery, explore_bot, cve_analyst,
hunt, auth_hunt, strix_exploit, validate, report
```
`OPTIONAL_PHASES = []` (config.py:138). Every `_set_phase(...)` call in `run()` matches this
list, plus two *intra-hunt* toggles (`"analyst"` 2926, `"hunt"` 2946) and inline `"validate"`
(2669, 2778) that are NOT top-level phases and must stay inside the hunt body.

Phase → line map in current `run()` (guard line → block end):
| phase | set_phase | block | notes |
|---|---|---|---|
| recon | 1533 | 1536–1563 | egress fail-closed → `hosts=[]` (1537–1543) |
| fingerprint | 1568 | 1567–1681 | egress fail-closed marks `fingerprint_failed` (1580–1591); `_job` 1593 |
| (policy_gate default) | — | 1687–1688 | **binds BEFORE triage**; hunt-loop gates read it even if triage not in phases |
| triage | 1695 | 1694–2002 | reassigns `policy_gate`; `_rag_query_fn` 1772, `_triage_score` 1777, `_merge_screenshots` 1783 |
| battery | 2009 | 2008–2012 | tiny; `_battery_phase` module fn |
| explore_bot | 2029 | 2028–2078 | `_explore_backend_factory` 2044; FakeProvider offline branch |
| cve_analyst | 2087 | 2086–2132 | writes `_cve_analyst_hosts_ran` (consumed at 2202) |
| (steering drain) | — | 2139–2186 | guarded `if "hunt" in phases`; directives + swarm_bus |
| (hunt setup) | — | 2188–2300 | budget, strategist build, S0 anon crawl, host alloc, run-scoped gates |
| hunt (per-host loop) | 2300(`_hi`)–3108 | | `_reclaim_budget` 2271, `_host_score` 2253, `_reflect` 2569, `_process_hunt_result` 2580, wave loop 2852 |
| auth_hunt | 3114 | 3113–3220 | `try/finally close_all`; `_capture_fn`/`_burst_fn`/`_sweep_fn` 3141–3164 |
| strix_exploit | 3229 | 3228–3317 | `_strix_rehunt`/`_ol`/`_gate_fn`/`_validate_fn` 3281–3312 |
| validate (drain) | 3325 | 3324–3366 | residual drain, dedup |
| (distill+rollup) | — | 3368–3373 | strategist.distill + apex.rollup |
| report | 3375 | 3374–3416 | fallback report + source-hypotheses append |
| (finalize) | — | 3417–3422 | `reason` from `hunts/unhunted`; session_end |

## 2. `RunState` dataclass

Add near top of `orchestrator.py` (after imports, before the free helpers, ~line 97).
It is a mutable `@dataclass`. Fields are grouped; **every name below was verified present in
the current `run()`** — do not invent or drop.

```python
@dataclass
class RunState:
    # --- immutable config / injected seams (from run() signature) ---
    apex_host: str
    apex: "Apex"
    in_scope: list
    out_scope: list
    phases: list
    provider: object
    senior_provider: object
    senior_model: str | None
    model: str | None
    tier: str
    egress: str
    compaction: bool
    session: dict | None
    runner_fn: object            # already instrumented (after _instrument_runner, 1481)
    query_fn: object
    vpn_check_fn: object
    seed_surface: list | None
    fingerprint_workers: int
    browser_driver: str
    crawl_anon: bool
    auth_transport: str
    auth_hunt_compact: bool
    always_on: bool
    recon_strategist_enabled: bool
    param_discovery_enabled: bool
    scanner_drive_enabled: bool
    payload_forge: bool
    sandbox: bool
    battery_enabled: bool        # the run() `battery:` bool (renamed; see gotcha G7)
    battery_send_fn: object
    reachability_send_fn: object
    verify_fn: object
    # --- shared services built in run() prologue (1456–1525) ---
    gate: "ScopeGate"
    elog: "EventLog"
    run_ctx: "RunContext"
    memory_writer: object
    mem_drain: object
    heavy: str
    strategist: object = None
    # --- CROSS-PHASE mutable state (the real reason the carrier exists) ---
    mock: bool = False                       # isinstance(provider, FakeProvider), set once in prologue
    policy_gate: object = None               # default PolicyGate() set in prologue; triage overwrites
    cve_analyst_hosts_ran: int = 0           # cve_analyst → ConsultLedger(cve_analyst_hosts=)
    max_hunts: int = 0                        # computed in hunt setup; read at finalize
    hunts: int = 0                            # mutated IN-PLACE across hunt + used at finalize
    unhunted: int = 0                         # same
    # helpers bound as methods below

    def set_phase(self, phase: str) -> None:   # replaces closure _set_phase (1527)
        old = self.apex.state.get("phase")
        self.apex.set_phase(phase)
        self.elog.note_position(phase=phase)
        self.elog.emit("phase_change", phase=phase, detail={"old": old, "new": phase})

    def pick(self, phase, **kw):               # replaces closure pick (1454)
        return self.model if self.model else model_for(phase, **kw)
```

Notes / decisions:
- `think(...)` is already a module-level function (line 579) — keep calling it directly, do NOT
  move onto RunState.
- `pick` and `set_phase` become methods so every extracted phase calls `rs.pick(...)` /
  `rs.set_phase(...)`. Callees that currently take a `pick`/`_set_phase` *callable*
  (`_validate_candidate`, `_run_consult`) keep taking a callable — pass `rs.pick` / `rs.set_phase`.
- `hunts`/`unhunted`/`max_hunts` MUST live on `rs` and be mutated as `rs.hunts += 1`,
  `rs.unhunted += ...`, `rs.max_hunts = compute_hunt_budget(...)`. A plain local would not
  propagate the increment back to the finalize `reason` computation (G1).
- `battery:` param renamed to `battery_enabled` on RunState to avoid clashing with the
  `sd.state["battery"]` dict key and the `_battery_phase`/`_battery_bridge` reads (G7).

## 3. Rewritten `run()` skeleton (the thin orchestration shell)

After extraction `run()` is: prologue (1456–1533, builds `rs`) then a straight-line driver:

```python
rs = RunState(...)                       # all of 1456–1525 feeds this
# prologue side-effects that MUST stay in order: runlock.write, copilot_control,
# session_refresh.ensure_fresh, elog.start_heartbeat, provider.event_log wiring (1494–1525)
rs.policy_gate = _PolicyGate()           # the 1687–1688 default, hoisted before phases
rs.set_phase("recon")
if "recon" in rs.phases:        _phase_recon(rs)
if "fingerprint" in rs.phases:  _phase_fingerprint(rs)
if "triage" in rs.phases:       _phase_triage(rs)
if "battery" in rs.phases and rs.battery_enabled:  _phase_battery(rs)
if "explore_bot" in rs.phases:  _phase_explore_bot(rs)
if "cve_analyst" in rs.phases:  _phase_cve_analyst(rs)
if "hunt" in rs.phases:         _phase_hunt(rs)          # includes steering drain + setup + loop
if "auth_hunt" in rs.phases:    _phase_auth_hunt(rs)
if "strix_exploit" in rs.phases: _phase_strix_exploit(rs)
if "validate" in rs.phases:     _phase_validate_drain(rs)
if rs.strategist is not None:   rs.strategist.distill(...)   # 3368–3370 stays in run()
rs.apex.rollup(); rs.elog.note_position(host=None)           # 3372–3373 stays in run()
if "report" in rs.phases:       _phase_report(rs)
# finalize 3417–3422 stays in run(), reads rs.hunts/rs.unhunted
return rs.apex
```

Keep the `phases`-validation (1442–1449) and `max_hunts`/budget pieces where they belong:
budget (2190–2191) moves INTO `_phase_hunt` (sets `rs.max_hunts`), because the steering drain
and strategist build are hunt-prologue and already gated by `"hunt" in phases`.

Each `_phase_<name>(rs)` is a module-level `def` placed immediately AFTER `run()` (before
`_source_hypotheses`), body = the corresponding block moved **verbatim**, with purely
mechanical rewrites: local `apex`→`rs.apex`, `elog`→`rs.elog`, `gate`→`rs.gate`,
`in_scope`→`rs.in_scope`, `provider`→`rs.provider`, `_set_phase(...)`→`rs.set_phase(...)`,
`pick(...)`→`rs.pick(...)`, `policy_gate`→`rs.policy_gate`, `memory_writer`→`rs.memory_writer`,
`mem_drain`→`rs.mem_drain`, `strategist`→`rs.strategist`, `heavy`→`rs.heavy`,
`senior_provider`/`senior_model`→`rs.…`, `mock`→`rs.mock`, module aliases (`recon_mod`,
`fingerprint_mod`, …) unchanged. `think` unchanged. No logic edits.

## 4. The false-deep closure → `_LeadProcessor` (hunt phase, riskiest)

`_process_hunt_result` (2580–2806) + `_reflect` (2569–2578) are per-host closures. Convert to a
per-host object constructed inside `_phase_hunt`'s host loop. Names it closes over, to become
fields (verified by reading 2569–2806):

Per-host: `sub`, `sd`, `worklist`, `pending`, `_iv_ids`, `_iv_send_fn`, `_battery_capped`,
`_scanner_has_budget`, `_scanner_reserve`, `_attempts`, `_lateraled` (latter two feed the
3-attempt rule in the *merge loop*, not the processor — keep them in `_phase_hunt`).
Run-scoped (take from `rs` or pass once): `apex, elog, gate, in_scope, provider,
senior_provider, senior_model, strategist, ledger, heavy, phases, verify_fn, runner_fn,
policy_gate, session, mem_drain, scanner_drive_enabled`.
Module-level (import/ref, not fields): `consult_mod, parse_verdict, evidence_mod, pivots_mod,
scanner_drive_mod, normalize_vuln_class, _proof_check, PROOF_REQUIRED, _run_consult,
_verdict_reasoning, _persist_inflight, _is_impact, _record_off_lead, _lead_outcome,
_next_no_progress, _validate_candidate, _judgment_provider, think`.

```python
class _LeadProcessor:
    def __init__(self, rs, *, sub, sd, worklist, pending, iv_ids, iv_send_fn,
                 battery_capped, scanner_has_budget, scanner_reserve, ledger):
        self.rs = rs; self.sub = sub; self.sd = sd; self.worklist = worklist
        self.pending = pending; self.iv_ids = iv_ids; self.iv_send_fn = iv_send_fn
        self.battery_capped = battery_capped
        self.scanner_has_budget = scanner_has_budget; self.scanner_reserve = scanner_reserve
        self.ledger = ledger

    def reflect(self, trigger, lead_key):            # was _reflect (2569)
        ...

    def process(self, hres, item, key, lk, cands_before, probes_before,
                fresh_intel, no_progress, lead):     # was _process_hunt_result (2580)
        # body moved VERBATIM; the EARLY RETURN on killed verdict (2614) and the
        # final `return no_progress, cut, bool(reasoning.get("surface_reached"))`
        # (2806) are preserved exactly. self._reflect→self.reflect.
        ...
```

In the merge loop (3021–3066) the call `no_progress, _outcome, _reached =
_process_hunt_result(...)` becomes `proc.process(...)`. `proc` is rebuilt per host (sd, sub,
worklist change). `_reflect(...)` call-sites become `proc.reflect(...)`.

Keep `_phase_hunt`'s own host-scoped locals (NOT on the processor): `remaining`, `_alloc`,
`_host_score`, `_reclaim_budget`, `_wave_width`, `_arm_b`, `_surface_gate`, `_pd_hosts_done`,
`_strategy_calls`, `_director_budget`, `_provider_retries`, `analyst_cache`,
`_seen_no_specialist`, `_host_quota`, `_host_spent_start`, `_lead_probe_cache`, the `_on_lap`
closures (2955/2964), `_run_one` (3004), the analog/strategy blocks (2345–2436). `_alloc` and
`remaining` are reassigned by reclaim/reorder — fine as locals (hunt-internal only). Only
`rs.hunts`/`rs.unhunted`/`rs.max_hunts` cross out.

## 5. Staging order (simplest/self-contained first; hunt last)

Run the named tests after EACH stage; all must stay green (behavior-preserving refactor).

| Stage | Extract | Risk | Run after |
|---|---|---|---|
| 0 | Add `RunState`, build it in `run()` prologue, convert `_set_phase`→`rs.set_phase`, `pick`→`rs.pick` in place (no phase moved yet) | med | `test_orchestrator_phases.py`, `test_orchestrator.py` |
| 1 | `_phase_recon(rs)` | low | `test_orchestrator_phases.py::test_recon_*`, `test_orchestrator_scope_env` |
| 2 | `_phase_fingerprint(rs)` | low | `test_orchestrator_phases.py::test_fingerprint_*` |
| 3 | `_phase_battery(rs)` | low | `test_orchestrator_phases.py`, `test_battery_authz_route` |
| 4 | `_phase_explore_bot(rs)` | low-med | `test_explore_bot_phase_wiring.py`, `test_explore_bot.py` |
| 5 | `_phase_cve_analyst(rs)` (writes `rs.cve_analyst_hosts_ran`) | med | `test_orchestrator_phases.py::test_cve_analyst_*`, `test_two_confirmed_cves_*` |
| 6 | `_phase_triage(rs)` (overwrites `rs.policy_gate`) | med | `test_orchestrator_phases.py::test_triage_*`, `test_recon_strategist*` |
| 7 | `_phase_auth_hunt(rs)` | med | `test_orchestrator_auth_hunt.py`, `test_auth_hunt_*`, `test_auth_untested_flag`, `test_personas_auth_hunt` |
| 8 | `_phase_strix_exploit(rs)` | med | any `strix` tests + `test_orchestrator.py` |
| 9 | `_phase_validate_drain(rs)` | med | `test_orchestrator_dedup`, `test_orchestrator_verdict`, validate_drain tests |
| 10 | `_phase_report(rs)` (+distill/rollup stay in run()) | low-med | `test_report_skips_llm_when_no_confirmed_findings`, source-hypotheses tests |
| 11 | `_phase_hunt(rs)` + `_LeadProcessor` (incl. steering drain + setup + loop + both `_on_lap`) | HIGH | FULL suite: `test_orchestrator.py`, `test_orchestrator_phases.py`, `test_orchestrator_always_on/early_cut/param_discovery/resume_carry/feeder_wiring/memory_ingest_gate`, `test_strategist_*` |

Stages 0–6 validate the `RunState` shape on cheap phases before the hunt. Stages 7–10 are
independent tail phases. Stage 11 is isolated last so a regression there can't be confused with
a carrier-shape bug.

## 6. Gotchas — new feature work layered in since the old 3702-line version

**G1 — `hunts`/`unhunted` reassignment.** In the old monolith these were plain locals. Once the
hunt loop lives in `_phase_hunt(rs)`, `hunts += 1` (3024) and `unhunted += ...` (2494) MUST be
`rs.hunts`/`rs.unhunted`, because finalize (`reason = "budget_exhausted" if rs.hunts >=
rs.max_hunts and rs.unhunted else "done"`, 3419) runs back in `run()`. Same for `rs.max_hunts`
(set at 2190). This is the #1 silent-bug risk — a missed one makes `reason` always `"done"`.

**G2 — `policy_gate` lifetime.** Bound to a fail-open default at 1687–1688 BEFORE triage because
the hunt-loop param-discovery (2324) and scanner-drive (2768) gates read it even when `triage`
is NOT in `phases`. Set `rs.policy_gate = _PolicyGate()` in the `run()` prologue; `_phase_triage`
reassigns `rs.policy_gate`. Do not let the default move after triage.

**G3 — explore_bot merge-not-clobber + offline mock.** The merge/clobber logic is INSIDE
`explore_bot_mod.explore_host` (returns `surface_added`/`suspected_added`), not in `run()`; the
phase block (2056–2078) only iterates fingerprinted hosts, swallows per-host exceptions, emits
`subsystem`. Move the `_explore_mock = isinstance(provider, FakeProvider)` branch and the
`_explore_backend_factory` that `raise`s under mock (2033–2054) VERBATIM — it is the
deterministic-offline guarantee `test_explore_bot_uses_dedicated_hybrid_provider_with_alternate_fallback`
and the offline tests depend on. **Ordering invariant:** `_phase_battery` → `_phase_explore_bot`
→ `_phase_cve_analyst` call order in the `run()` driver must hold
(`test_explore_bot_runs_after_battery_before_cve_analyst`).

**G4 — auth_hunt credential-seeding fallback chain.** Keep the whole transport select
(`browser` + ctx_names vs replay, 3122–3127), the `build_authed_surface(...,
fallback_surface=auth_hunt_mod.authed_fallback_items(...))` call (3175–3182), the fail-open
`except Exception: authed = []` (3183–3185), `merge_authed_surface` (3186), and the no-live-ctx
branch that sets `apex.state["auth_untested"]=True` (3128–3139) VERBATIM. The nested
`_capture_fn`/`_burst_fn`/`_sweep_fn` (3141–3164) and the `try/finally capture_factory.close_all()`
(3121/3218–3220) move with the phase unchanged — the `finally` is load-bearing (driver cleanup).

**G5 — validate: two distinct sites + dedup.** (a) INLINE validate inside the hunt
(`rs.set_phase("validate")` + `_validate_candidate`, 2669–2673 and 2778–2785, plus the
`verify_fn` Lever-2 step 2663–2668) stays inside `_LeadProcessor.process`. (b) The residual
DRAIN (`_phase_validate_drain`, 3324–3366) uses `is_dupe_fn=is_duplicate_finding` and the S4
`DRAIN_GATE` nonimpact-cap split (3348–3351) and a per-host `try/except` — move verbatim. Both
validate sites must survive; do not collapse them.

**G6 — source-grounded hypotheses never auto-confirmed.** Two blocks: the per-host analog /
`strategy_brief` block in hunt setup (2345–2436, guarded by `_strategy_calls < 1` which is a
run-scoped counter → keep as a `_phase_hunt` local, NOT a wave/host local, or it re-fires every
host) produces hypotheses via `apply_strategy_brief`→`_merge_hypotheses`; and the report-phase
`_source_hypotheses`/`_render_hypotheses_block` append (3402–3416) which writes AFTER the report
body and persists per host. Keep ordering: body written first (3380–3401), hypotheses appended
after. Strix findings are likewise hypotheses-only (`strix_promote` → `promote_strix_leads`),
never confirmed; the FakeProvider `_rehunt=None` seed-only path (3313) must move verbatim.

**G7 — `battery` name collision.** `run()` param `battery: bool` vs `sd.state["battery"]` dict
key (2549) vs `_battery_phase`/`_battery_bridge`. On RunState call the flag `battery_enabled`.
The `if "battery" in rs.phases and rs.battery_enabled:` guard in the driver preserves 2008's
compound condition. The `_battery_bridge` call and `_battery_capped` set stay inside `_phase_hunt`.

**G8 — early returns / `continue` accounting in the hunt loop.** Preserve verbatim: the
`variant_of` skips (2304, 3327), the budget-exhausted `rs.unhunted += ...; continue` (2493–2495),
the host-unreachable `_alloc = _reclaim_budget(...); continue` (2849–2850), the provider-error
requeue-vs-`mark_tested` branch (3042–3046), and the killed-verdict EARLY RETURN inside
`process` (2614). These are the control-flow seams most likely to be mis-transcribed.

**G9 — per-host closure rebind.** `_reflect`, `_process_hunt_result`, and both `_on_lap` variants
are redefined per host today (they capture `sd`/`sub`/`worklist`/`key`/`cands_before`). The
`_LeadProcessor` must be constructed once per host iteration (after `worklist` is built, ~2529),
and the width-1 vs width>1 `_on_lap` (2953–2966) stays a per-lead closure in `_phase_hunt` (it
captures `key`/`cands_before`), NOT a processor method.

## 7. Out of scope (do NOT do in this refactor)
- No change to any already-module-level helper's signature.
- No merging of the `mock`/`_explore_mock`/`_FakeProv` isinstance checks (3 separate sites) —
  behavior-identical today; consolidating risks call-order changes in FakeProvider tests. Note
  only as a future cleanup.
- No change to event names, `detail` payloads, phase strings, or budgets. This is a pure
  **seam** extraction: same **implementation**, better **interface** and **locality**.
