"""Grade every pipeline subsystem in a finished run as FIRED / DEAD / SKIPPED /
ERROR from events.jsonl alone.

Why this exists: 50 commits and 6 new subsystems landed between two evals, and
several of them emitted no telemetry at all. A subsystem that silently became a
no-op does not fail a test, does not raise, and does not move the scorecard in
any way an operator can attribute — the run just quietly gets worse. This module
is the regression net: DEAD means "its input existed and it produced nothing",
which is the signature of a break introduced by a merge.

Pure aggregation over already-parsed events. No LLM judgment, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

FIRED, DEAD, SKIPPED, ERROR, NOT_WIRED = "FIRED", "DEAD", "SKIPPED", "ERROR", "NOT_WIRED"


def _named(name: str) -> Callable[[dict], bool]:
    """Match the uniform `subsystem` grammar (type=subsystem, detail.name=X)."""
    def _m(ev: dict) -> bool:
        return (ev.get("type") == "subsystem"
                and (ev.get("detail") or {}).get("name") == name)
    return _m


def _seed_surface_reached(ev: dict) -> bool:
    """js_api_miner/endpoint_matrix do their SPA work via the pre-run catalog
    seed, whose output surfaces as crawl/source=seed_surface (their functional
    result logged under the crawl name). Credit that event to the producers so
    an SPA run reads FIRED, not the misleading "never reached"."""
    d = ev.get("detail") or {}
    return _named("crawl")(ev) and d.get("source") == "seed_surface" and d.get("leads", 0) > 0


def _types(*types: str) -> Callable[[dict], bool]:
    """Match subsystems that predate the `subsystem` grammar and emit their own
    event types. Reading those directly avoids a pointless rewrite of working
    telemetry."""
    def _m(ev: dict) -> bool:
        return ev.get("type") in types
    return _m


def _any(*matchers: Callable[[dict], bool]) -> Callable[[dict], bool]:
    return lambda ev: any(m(ev) for m in matchers)


@dataclass
class Spec:
    name: str
    match: Callable[[dict], bool]
    note: str
    #: name of a subsystem that must have FIRED for this one to have had input.
    #: When the upstream did not fire, silence here is SKIPPED (expected), not DEAD.
    requires: str | None = None
    #: an event proving this subsystem was actually reached (a hunt started, a
    #: candidate arrived at validate). Some subsystems sit behind a runtime
    #: condition no phase list captures; without this they read DEAD on every run
    #: that simply never got that far, and an alarm that always fires is ignored.
    requires_event: Callable[[dict], bool] | None = None
    #: run-config predicate over the session_start detail. False -> the operator
    #: turned this off, so silence is expected.
    enabled: Callable[[dict], bool] = field(default=lambda cfg: True)
    #: True for subsystems intentionally unreachable from the autonomous loop.
    not_wired: bool = False
    #: optional extra fact derived from this subsystem's own events, appended to
    #: the note. FIRED alone can still hide a degraded subsystem (a hybrid run
    #: that fell back to DeepSeek on every single call "fired" perfectly).
    summarize: Callable[[list[dict]], str] | None = None


def _entered_phase(p: str) -> Callable[[dict], bool]:
    """A phase_change into *p* — proof the run actually reached that phase, which
    a configured phase list alone does not give (a run can abort earlier)."""
    def _m(ev: dict) -> bool:
        return (ev.get("type") == "phase_change"
                and (ev.get("detail") or {}).get("new") == p)
    return _m


def _cve_candidates_found(ev: dict) -> bool:
    """cve_analyst only has work when cve_match produced at least one CVE
    candidate. cve_match fires on every run (it emits cves=0 when the fingerprint
    matched no known-CVE tech), so requiring the upstream phase alone cries wolf
    on every target with no matching tech. The real input is a candidate."""
    return _named("cve_match")(ev) and (ev.get("detail") or {}).get("cves", 0) > 0


def _scanner_eligible_verdict(ev: dict) -> bool:
    """A hunt_verdict that scanner_drive SHOULD have driven: a scanner-backed XSS
    class that reached surface. Its presence is the input that makes a silent
    scanner_drive a genuine DEAD (not the zero-CVE-style false alarm)."""
    if ev.get("type") != "hunt_verdict":
        return False
    d = ev.get("detail") or {}
    cls = str(d.get("vuln_class") or "").strip().lower()
    # outcome=confirmed means the hunter found the XSS itself, so scanner_drive
    # correctly never fires — not a dead subsystem (no cry-wolf, cf cve_analyst).
    return (cls in ("xss", "dom-xss") and bool(d.get("surface_reached"))
            and str(d.get("outcome") or "") != "confirmed")


def _validated_candidate(ev: dict) -> bool:
    """A candidate reached the 7-Q gate — the only condition under which the
    finding gate has anything to canonicalize or dedupe."""
    return (ev.get("type") == "decision"
            and (ev.get("detail") or {}).get("action") == "validate")


def _hybrid_summary(own: list[dict]) -> str:
    """served-locally vs fell-back split. 0% local on a hybrid run means the local
    model is effectively absent and the run is a plain DeepSeek run wearing a
    hybrid label — a cost/latency conclusion drawn from it would be wrong."""
    served = [(e.get("detail") or {}).get("served") for e in own]
    local = sum(1 for s in served if s == "ollama")
    reasons = sorted({str((e.get("detail") or {}).get("reason")) for e in own
                      if (e.get("detail") or {}).get("served") == "deepseek"})
    pct = (100 * local // len(served)) if served else 0
    return (f"local-served {local}/{len(served)} ({pct}%), "
            f"fallback reasons: {', '.join(reasons) or 'none'}")


def _corpus_summary(own: list[dict]) -> str:
    """harvested/deduped/live/ranked (+reason when present) so a corpus event
    that reads FIRED or ERROR still tells the operator whether the stage
    actually produced anything, not just that it ran once -- `ranked=0` must
    never look identical in the table to a corpus that shipped 1200 ranked
    items (fix-round findings 3/9). The orchestrator (`_build_corpus_items_
    by_host`) is the one that stamps `error` onto a zero-ranked-but-should-
    have-run event; this function only renders whatever counters it finds,
    it never reclassifies FIRED/ERROR itself.

    Task 10 folded minor: this used to read only `own[-1]` -- the LAST
    corpus event in the run -- and defaulted an absent counter to `0`. A
    second battery pass (harvested 500 then 2) rendered only the second
    pass's numbers, hiding the first pass's drops entirely, and an absent
    counter read identically to a measured zero -- the exact two defects
    `cost_report.analyze_run` was fixed for (Rulings 7/8); this is the OTHER
    reader of the same `events.jsonl` corpus-event stream (the one `grade()`/
    `run_eval.py` print from), so without this fix one reader is honest and
    the other still lies. Every scalar counter now SUMS across every corpus
    event the run emitted and renders `?` (never `0`) when NO event in the
    run carried it at all -- the counter was genuinely never reported, not
    measured as zero. `reason`/`degraded` stay last-event-wins INCLUDING
    ABSENCE (mirroring `cost_report`'s Ruling 7 fix): a later, clean pass
    that omits them must clear the earlier pass's dead state, not leave it
    sitting there forever."""
    agg: dict[str, int | str] = {}
    reason = None
    degraded = None
    for ev in own or []:
        d = ev.get("detail") or {}
        for key in ("harvested", "ranked", "live", "gate_denied", "rank_failed_hosts"):
            if key not in d:
                continue
            val = d[key]
            prev = agg.get(key)
            if prev is None:
                agg[key] = val if isinstance(val, (int, float)) and not isinstance(val, bool) \
                    else "unknown"
            elif (isinstance(prev, (int, float)) and not isinstance(prev, bool)
                  and isinstance(val, (int, float)) and not isinstance(val, bool)):
                agg[key] = prev + val
            else:
                agg[key] = "unknown"
        reason = d["reason"] if "reason" in d else None
        degraded = d["degraded"] if "degraded" in d else None

    def _c(key):
        return "?" if key not in agg else agg[key]

    bits = [f"harvested={_c('harvested')}", f"ranked={_c('ranked')}", f"live={_c('live')}"]
    if reason:
        bits.append(f"reason={reason}")
    # Task 9 fix-round-2 finding 4: a scope gate that denied every harvested
    # URL (mis-anchored/carve-out scope file) must be visible in the table
    # itself, not only in `detail.error`'s free-text -- `gate_denied` is the
    # one counter that distinguishes that case from a target with no archive
    # history at all. `rank_failed_hosts` (findings 1/2/3) is the companion
    # counter for a per-host `rank_corpus` crash that still left the corpus
    # non-empty (so no `error`, only `degraded`).
    if agg.get("gate_denied"):
        bits.append(f"gate_denied={agg['gate_denied']}")
    if agg.get("rank_failed_hosts"):
        bits.append(f"rank_failed_hosts={agg['rank_failed_hosts']}")
    if degraded:
        bits.append(f"degraded={degraded}")
    return ", ".join(bits)


def _phase(p: str) -> Callable[[dict], bool]:
    """Phase-gated subsystem. A run with no session_start record is itself broken,
    so an unknown config counts as ENABLED — masking every subsystem as SKIPPED
    would turn the one case that most needs an alarm into a clean report."""
    def _e(cfg: dict) -> bool:
        phases = cfg.get("phases")
        return True if phases is None else p in phases
    return _e


# Order matters: `requires` may only name a spec listed earlier.
SPECS: tuple[Spec, ...] = (
    Spec("fingerprint", _named("fingerprint"),
         "per-host tech/js/product extraction — the input of everything below",
         enabled=_phase("fingerprint")),
    Spec("cve_match", _named("cve_match"),
         "deterministic fingerprint->CVE candidate matching",
         requires="fingerprint"),
    Spec("msf_match", _named("msf_match"),
         "Group C: CVE -> metasploit module safe/unsafe classification",
         requires="fingerprint"),
    Spec("cve_analyst", _named("cve_analyst"),
         "Group B: tool-enabled CVE confirmation (cve MCP + RAG fallback)",
         requires="cve_match", requires_event=_cve_candidates_found,
         enabled=_phase("cve_analyst")),
    Spec("policy_gate", _any(_named("policy_gate"), _types("policy_deny")),
         "ROE-derived tool/category deny gate",
         enabled=_phase("triage"), requires_event=_entered_phase("triage")),
    Spec("recon_dispatch", _types("recon_dispatch"),
         "Group A: screenshots, service scans, dorking",
         enabled=_phase("triage"), requires_event=_entered_phase("triage")),
    Spec("recon_strategist", _types("recon_theory"),
         "LLM recon theory (opt-in via --recon-strategist)",
         enabled=lambda cfg: bool(cfg.get("recon_strategist"))),
    Spec("param_discovery", _named("param_discovery"),
         "Fix B: arjun on param-less endpoints -> re-matrixed injection leads",
         enabled=lambda cfg: cfg.get("param_discovery", True) is not False,
         requires_event=_entered_phase("hunt")),
    Spec("scanner_drive", _named("scanner_drive"),
         "Fix A: deterministic dalfox/xsstrike drive on a reflective reached-surface lead",
         enabled=lambda cfg: cfg.get("scanner_drive", True) is not False,
         requires_event=_scanner_eligible_verdict),
    Spec("xss_surface", _named("xss_surface"),
         "XSS surface lane: reflective injection-point completeness + DOM-sink "
         "scan of JS bundles -> hunt surface/dom_candidates. Emits one subsystem "
         "event per host (ran/fired/outcome) once the hunt phase is reached.",
         requires_event=_entered_phase("hunt")),
    Spec("wellknown_seed", _named("wellknown_seed"),
         "generic well-known-file / redirect-param recon seeder -> seed surface "
         "(info-disclosure + open-redirect leads). ALWAYS emits one subsystem "
         "event when it runs, so FIRED-or-SKIPPED by construction; a run that "
         "turned it off / is --mock / has no egress reads SKIPPED, never DEAD.",
         enabled=lambda cfg: (cfg.get("wellknown_probe", True) is not False
                              and not cfg.get("mock", False)
                              and cfg.get("egress") != "off")),
    Spec("triage", _types("triage_batch"),
         "batched analyst -> suspected vuln classes",
         requires="fingerprint", enabled=_phase("triage")),
    Spec("js_api_miner",
         lambda ev: _named("js_api_miner")(ev) or _seed_surface_reached(ev),
         "sourcemap/JS-bundle API mining -> hunt surface",
         requires="fingerprint",
         requires_event=lambda ev: (_named("fingerprint")(ev)
                                    and (ev.get("detail") or {}).get("sourcemaps", 0) > 0)),
    Spec("endpoint_matrix",
         lambda ev: _named("endpoint_matrix")(ev) or _seed_surface_reached(ev),
         "shared endpoint -> vuln-class classifier feeding every surface producer",
         requires="fingerprint",
         requires_event=lambda ev: (_named("fingerprint")(ev)
                                    and (ev.get("detail") or {}).get("endpoints", 0) > 0)),
    Spec("crawl", _named("crawl"),
         "deep/anon browser crawl + JS-mined seed surface",
         enabled=lambda cfg: bool(cfg.get("crawl", False))),
    Spec("corpus", _named("corpus"),
         "Task 8: harvest->probe->rank request-corpus pipeline feeding the battery "
         "(emits on every exit, incl. no_hosts/no_records/error, never only the "
         "all-succeeded path; the orchestrator itself stamps `error` when hosts "
         "existed but zero items got ranked, so a dead-but-silent corpus reads "
         "ERROR here rather than a false-healthy FIRED -- fix-round findings 3/9)",
         enabled=_phase("battery"), requires_event=_entered_phase("battery"),
         summarize=_corpus_summary),
    Spec("memory_recall", _named("memory_recall"),
         "two-tier memory stores backing strategist/hunter recall",
         enabled=_phase("hunt"), requires_event=_entered_phase("hunt")),
    Spec("strategist", _types("hypothesis", "pivot", "reflection"),
         "theory-of-target reasoning loop briefing the hunter",
         enabled=_phase("hunt"), requires_event=_entered_phase("hunt")),
    Spec("provider_hybrid", _named("provider_hybrid"),
         "local(Ollama) vs DeepSeek routing — silence hides a total local outage",
         enabled=lambda cfg: cfg.get("provider") == "HybridProvider",
         summarize=_hybrid_summary),
    Spec("hunt", _types("hunt_verdict"),
         "hunt laps producing a verdict per lead",
         enabled=_phase("hunt"), requires_event=_entered_phase("hunt")),
    Spec("auth_hunt", _types("auth_hunt_done", "auth_hunt_skipped"),
         "authenticated replay/authz sweep",
         enabled=_phase("auth_hunt"), requires_event=_entered_phase("auth_hunt")),
    Spec("impact_validation", _any(_named("impact_validation"), _types("impact_check")),
         "deterministic own/cross/unauth authz replay injected into the 7-Q gate",
         enabled=_phase("validate"), requires_event=_validated_candidate),
    Spec("payload_forge", _types("payload_forge", "payload_rejected"),
         "forged test scenarios injected into the hunt body",
         enabled=lambda cfg: cfg.get("payload_forge", True) is not False,
         requires_event=_entered_phase("hunt")),
    Spec("off_lead", _named("off_lead"),
         "hunter answered a different class than its lead asked for — a counter, "
         "so silence is the GOOD outcome and never an alarm",
         enabled=lambda cfg: False),
    Spec("finding_gate", _types("finding", "finding_deduped"),
         "canonicalization + duplicate suppression of confirmed findings",
         enabled=_phase("validate"), requires_event=_validated_candidate),
    Spec("capabilities", lambda ev: False,
         "capability registry MCP — deliberately absent from provider "
         "DEFAULT_ALLOWED; unreachable from the hunt loop by design",
         not_wired=True),
)


def run_config(events: list[dict]) -> dict:
    """The run's own record of how it was configured, from session_start."""
    for ev in events:
        if ev.get("type") == "session_start":
            return dict(ev.get("detail") or {})
    return {}


def grade(events: list[dict]) -> dict:
    """Map subsystem name -> {status, count, note}. Never raises on odd input."""
    events = [e for e in (events or []) if isinstance(e, dict)]
    cfg = run_config(events)
    out: dict[str, dict] = {}
    for spec in SPECS:
        if spec.not_wired:
            out[spec.name] = {"status": NOT_WIRED, "count": 0, "note": spec.note}
            continue
        own = [e for e in events if spec.match(e)]
        errs = [e for e in own if (e.get("detail") or {}).get("error")]
        if errs:
            reasons = ", ".join(str((e.get("detail") or {}).get("error"))[:120]
                                for e in errs[:3])
            status, note = ERROR, f"{spec.note} — errors: {reasons}"
        elif own:
            status, note = FIRED, spec.note
        elif not spec.enabled(cfg):
            status, note = SKIPPED, f"{spec.note} — disabled for this run"
        elif spec.requires and out.get(spec.requires, {}).get("status") != FIRED:
            status = SKIPPED
            note = f"{spec.note} — upstream {spec.requires} never fired"
        elif spec.requires_event and not any(spec.requires_event(e) for e in events):
            status = SKIPPED
            note = f"{spec.note} — the run never reached it"
        else:
            status = DEAD
            note = f"{spec.note} — INPUT EXISTED, NO OUTPUT"
        if own and spec.summarize:
            try:
                note = f"{note} — {spec.summarize(own)}"
            except Exception as exc:   # a report must never fail a measured run
                note = f"{note} — summary failed ({exc})"
        out[spec.name] = {"status": status, "count": len(own), "note": note}
    return out


# The orchestrator's own sentinel for "the hunt got NO completion at all"
# (`agent/orchestrator.py:PROVIDER_ERROR`) -- a rate limit, a dropped
# connection, an exhausted balance. Such a lead was never actually hunted.
PROVIDER_ERROR_REASON = "provider_error"


def hunt_outcomes(events: list[dict]) -> dict:
    """Roll every `hunt_verdict` up by `outcome` and by `cut_reason`.

    `capped` is not one thing: it covers `no_candidate` (hunted and found
    nothing -- an honest miss the orchestrator explicitly annotates "NOT a
    budget event"), `no_progress` (stalled), `surface_unreached_early_cut` (the
    deterministic first-checkpoint cut) and `provider_error` (no LLM completion
    at all). Reporting only the `capped` total makes a run's biggest
    non-confirmed bucket unattributable -- and the raw events it could be
    recovered from are deleted by the next run's `_reset_agent_workdir`.
    """
    by_outcome: dict[str, int] = {}
    by_cut_reason: dict[str, int] = {}
    total = 0
    for ev in (events or []):
        if not isinstance(ev, dict) or ev.get("type") != "hunt_verdict":
            continue
        d = ev.get("detail") or {}
        total += 1
        o = str(d.get("outcome") or "unknown")
        r = str(d.get("cut_reason") or d.get("reason") or "unknown")
        by_outcome[o] = by_outcome.get(o, 0) + 1
        by_cut_reason[r] = by_cut_reason.get(r, 0) + 1
    return {"total": total, "by_outcome": by_outcome,
            "by_cut_reason": by_cut_reason,
            "provider_errors": by_cut_reason.get(PROVIDER_ERROR_REASON, 0)}


def render_hunt_outcomes_md(roll: dict) -> str:
    """The outcome/cut-reason table, for the body of the health report."""
    if not roll or not roll.get("total"):
        return ""
    lines = ["## hunt outcomes", "",
             f"{roll['total']} hunt verdict(s).", "",
             "| outcome | hunts |", "|---|---|"]
    for k, v in sorted(roll["by_outcome"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| {k} | {v} |")
    lines += ["", "| cut reason | hunts |", "|---|---|"]
    for k, v in sorted(roll["by_cut_reason"].items(), key=lambda kv: -kv[1]):
        lines.append(f"| {k} | {v} |")
    return "\n".join(lines) + "\n"


def render_health_md(graded: dict, events: list[dict] | None = None) -> str:
    """Alarms first (an operator scanning the top must see breakage), then the
    full table so a clean run is still auditable.

    `events`, when given, also yields the hunt-outcome rollup -- and promotes
    any `provider_error` hunt to an alarm: a lead whose hunt got no completion
    at all was never hunted, so scoring it as a result makes the whole run
    partially invalid (the 2026-10-19 juice-shop run reported 6% with all 23 of
    its LLM calls failing on a 402).
    """
    graded = graded or {}
    roll = hunt_outcomes(events) if events else {}
    alarms = [n for n, g in graded.items() if g["status"] in (DEAD, ERROR)]
    lines = ["# subsystem health", ""]
    if roll.get("provider_errors"):
        lines += [f"**ALARM — {roll['provider_errors']} hunt(s) ended in "
                  f"`{PROVIDER_ERROR_REASON}`: no LLM completion at all, so those "
                  f"leads were never actually hunted and this run's impact-rate "
                  f"is a floor, not a measurement.**", ""]
    if alarms:
        lines += [f"**ALARM — {len(alarms)} subsystem(s) produced no output "
                  f"despite having input:**", ""]
        lines += [f"- `{n}` ({graded[n]['status']}) — {graded[n]['note']}"
                  for n in alarms]
        lines.append("")
    else:
        lines += ["no dead subsystems — every enabled subsystem with input "
                  "produced output.", ""]
    lines += ["| subsystem | status | events | note |", "|---|---|---|---|"]
    for name, g in graded.items():
        lines.append(f"| {name} | {g['status']} | {g['count']} | {g['note']} |")
    out = "\n".join(lines) + "\n"
    table = render_hunt_outcomes_md(roll)
    return out + "\n" + table if table else out
