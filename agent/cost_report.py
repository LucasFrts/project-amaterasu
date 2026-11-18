"""Turn a run's events.jsonl into a cost/flow optimization picture — which phases
and hosts cost the most, which tools the agent actually used, where it looped, and
how phases fanned out. Pure aggregation; feeds the (deferred) refinement effort."""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path


def _is_number(val) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _merge_corpus_scalar(prev, val):
    """Merge one corpus-event scalar counter across multiple events in a run.

    Task 9 fix-round-2 (findings 6/9/11): `orchestrator.py` emits the string
    `"unknown"` for `dropped_over_budget` when a host's `rank_corpus` call
    faulted. The old merge did `(cur.get(key) or 0) + val`, which only
    guards a FALSY previous value -- "unknown" is truthy, so a numeric
    event merged after an "unknown" one raised
    `TypeError: can only concatenate str (not "int") to str` and took down
    `analyze_run` (and with it `eval/scorecard.build_scorecard`, which
    `eval/run_eval.py` calls with no try/except) for the whole run. The
    moment either side is non-numeric, the merged value becomes the sticky
    sentinel "unknown" rather than attempting arithmetic across types or
    silently keeping only one side's number as if it were the real total.
    """
    if prev is None:
        return val
    if _is_number(prev) and _is_number(val):
        return prev + val
    return "unknown"


def _merge_corpus_dict(prev, val):
    """Merge one corpus-event sub-dict counter (`by_source`/`by_bucket`)
    across multiple events, with the same type-guard discipline
    `_merge_corpus_scalar` already applies to the scalar counters (Task 10
    Ruling 8).

    `_merge_corpus_scalar` was written specifically to stop a `TypeError`
    from a sticky "unknown" sentinel; the dict-merge branch one line below
    it had no equivalent guard, so the same crash class re-appeared one
    layer over: a non-numeric member (`by_source={'gau': '<string>'}`) blew
    up the `(... or 0) + (... or 0)` arithmetic, and a PREVIOUS value that
    was not itself a mapping (corrupted by an earlier malformed event) blew
    up `dict(cur.get(key) or {})` with a `ValueError`. Since `analyze_run`
    is called with no `try/except` by `eval/scorecard.build_scorecard` and
    `agent/tui/app.py`, either one took down the whole run's scorecard/cost
    view over one bad event. A malformed value or member is skipped, never
    coerced -- the previous value for that member is kept exactly as it
    stood."""
    if not isinstance(val, dict):
        return prev if isinstance(prev, dict) else {}
    merged = dict(prev) if isinstance(prev, dict) else {}
    for sub_k, sub_v in val.items():
        prev_v = merged.get(sub_k)
        if _is_number(sub_v) and (prev_v is None or _is_number(prev_v)):
            merged[sub_k] = (prev_v or 0) + sub_v
        # else: malformed member -- skip it, keep whatever prev_v already was.
    return merged


def analyze_run(events: list[dict]) -> dict:
    cost_by_phase: dict[str, dict] = defaultdict(lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0, "cache_hit_tokens": 0})
    cost_by_host: dict[str, dict] = defaultdict(lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0, "cache_hit_tokens": 0})
    # The senior consult's own llm_call cost, broken out of the ambient phase.
    # orchestrator b46fb54 retired set_phase("senior") (which is how this cost used
    # to land in cost_by_phase["senior"]); the consult now runs with phase="hunt" and
    # an agent_id prefixed "senior:" + detail.role=="senior", so we key on THOSE
    # markers instead of the dead phase — else the line reads $0 while its cost hides
    # inside the "hunt" bucket.
    senior_consult: dict = {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0, "cache_hit_tokens": 0}
    tool_freq: dict[str, dict] = defaultdict(lambda: {"count": 0, "duration_ms": 0})
    loop_incidents: list[dict] = []
    phase_fanout: Counter = Counter()
    llm_calls: list[dict] = []
    budget_alloc: dict[str, int] = {}
    budget_reclaimed = 0
    abandoned: list[dict] = []
    flows_recorded = 0
    flows_cost = 0.0
    flows_stalled = 0
    battery = {"sent": 0, "strong": 0, "weak": 0, "confirmed_via_gate": 0, "escalations": 0,
              # T8 / Acceptance 5: the per-host battery subsystem counters
              # (orchestrator.py's `elog.subsystem("battery", ...)`) were
              # written to events.jsonl with no reader anywhere — summed
              # here across every host that ran, so a reader can tell
              # "the corpus cleared" from "the send cap bit mid-list"
              # without grepping raw events.
              "scenarios_assembled": 0, "scenarios_dropped_over_budget": 0,
              "scenarios_executed": 0, "scenarios_never_sent": 0,
              "not_judgeable": 0, "budget": 0,
              "corpus": None}
    # T8: battery_skipped was loud in the stream (reason-tagged) but had no
    # run-summary reader — a run where every host was skipped (the stage
    # never really ran) was indistinguishable from "no bugs". reason -> the
    # list of hosts skipped for that reason, so the summary names every one.
    battery_skipped: dict[str, list[str]] = defaultdict(list)

    for ev in events:
        t = ev.get("type")
        d = ev.get("detail") or {}
        if t == "battery_oracle":
            battery["sent"] += 1
            if d.get("tier") == "strong":
                battery["strong"] += 1
            elif d.get("tier") == "weak":
                battery["weak"] += 1
        elif t == "subsystem" and d.get("name") == "battery_bridge":
            battery["confirmed_via_gate"] += d.get("confirmed") or 0
        elif t == "subsystem" and d.get("name") == "battery":
            battery["scenarios_assembled"] += d.get("scenarios_assembled") or 0
            battery["scenarios_dropped_over_budget"] += d.get("scenarios_dropped_over_budget") or 0
            battery["scenarios_executed"] += d.get("scenarios_executed") or 0
            battery["scenarios_never_sent"] += d.get("scenarios_never_sent") or 0
            battery["not_judgeable"] += d.get("not_judgeable") or 0
            # the budget is a config constant, not a per-host accumulator —
            # take the last value seen rather than summing it across hosts.
            battery["budget"] = d.get("budget") or battery["budget"]
        elif t == "battery_skipped":
            battery_skipped[d.get("reason") or "unknown"].append(ev.get("host") or "—")
        elif t == "subsystem" and d.get("name") == "corpus":
            # Task 8 (request-corpus-pipeline plan): one per-run corpus
            # telemetry event -- surfaced additively, never replacing the
            # existing battery line. Task 9 (controller ruling, folded
            # minor): a second battery pass emits a SECOND "corpus" event,
            # and this used to overwrite `battery["corpus"]` rather than
            # aggregate -- hiding the first pass's drops entirely (events
            # with harvested 500 then 2 printed only the 2). Scalars are
            # summed across every corpus event in the run; `by_source`/
            # `by_bucket` are unioned (summing shared keys); `reason`/
            # `error`/`degraded` are last-event-wins INCLUDING ABSENCE (Task
            # 10 Ruling 7): a later, clean pass that omits one of these keys
            # must CLEAR it, not inherit the previous pass's dead state --
            # the pre-fix loop only ever touched a key the later event's own
            # `detail` actually carried, so a clean second pass that simply
            # had nothing to say about `error` left the first pass's error
            # sitting there forever, which is the exact ambiguity this
            # effort removes, now moved one layer downstream.
            cur = battery["corpus"]
            detail_no_name = {k: v for k, v in d.items() if k != "name"}
            if cur is None:
                battery["corpus"] = dict(detail_no_name)
            else:
                for k in ("reason", "error", "degraded"):
                    if k in detail_no_name:
                        cur[k] = detail_no_name[k]
                    else:
                        cur.pop(k, None)
                for key, val in detail_no_name.items():
                    if key in ("reason", "error", "degraded"):
                        continue
                    elif isinstance(val, dict):
                        cur[key] = _merge_corpus_dict(cur.get(key), val)
                    else:
                        cur[key] = _merge_corpus_scalar(cur.get(key), val)
        # count_battery_escalations' own predicate (orchestrator.py), inlined
        # here rather than imported so this module stays a pure one-pass
        # aggregator over `events` — this was previously a number that only
        # existed in a test, never surfaced in the report a human reads.
        if t == "lead_escalated" and d.get("reason") == "battery_escalation":
            battery["escalations"] += 1
        if t == "llm_call":
            llm_calls.append(ev)
            _aid = ev.get("agent_id")
            if (isinstance(_aid, str) and _aid.startswith("senior:")) \
                    or d.get("role") == "senior":
                senior_consult["cost_usd"] += d.get("cost_usd") or 0.0
                senior_consult["input_tokens"] += d.get("input_tokens") or 0
                senior_consult["output_tokens"] += d.get("output_tokens") or 0
                senior_consult["calls"] += 1
                senior_consult["cache_hit_tokens"] += d.get("cache_hit_tokens") or 0
            for bucket, key in ((cost_by_phase, ev.get("phase")), (cost_by_host, ev.get("host"))):
                b = bucket[key or "—"]
                b["cost_usd"] += d.get("cost_usd") or 0.0
                b["input_tokens"] += d.get("input_tokens") or 0
                b["output_tokens"] += d.get("output_tokens") or 0
                b["calls"] += 1
                b["cache_hit_tokens"] += d.get("cache_hit_tokens") or 0
        elif t in ("tool_call", "tool_run"):
            f = tool_freq[d.get("tool", "?")]
            f["count"] += 1
            f["duration_ms"] += d.get("duration_ms") or 0
        elif t == "loop_detected":
            loop_incidents.append(d)
        elif t == "phase_change":
            phase_fanout[d.get("new")] += 1
        elif t == "budget_alloc":
            budget_alloc[d.get("host", "—")] = d.get("share") or 0
        elif t == "budget_reclaim":
            budget_reclaimed += d.get("amount") or 0
        elif t == "host_abandoned":
            abandoned.append({"host": d.get("host", "—"),
                              "reason": d.get("reason", "—")})
        elif t == "flow_record_stop":
            flows_recorded += 1
            flows_cost += d.get("cost_usd") or 0.0
            if d.get("status") in ("stalled", "unavailable"):
                flows_stalled += 1
    battery["skipped"] = dict(battery_skipped)

    top_calls = sorted(llm_calls,
                       key=lambda e: ((e.get("detail") or {}).get("cost_usd") or 0.0,
                                      (e.get("detail") or {}).get("num_turns") or 0),
                       reverse=True)[:10]
    closed = {e["detail"]["lead_key"] for e in events
              if e.get("type") == "pivot" and e.get("detail", {}).get("lead_key")}
    verdicted = {e["detail"]["lead_key"] for e in events
                 if e.get("type") == "hunt_verdict" and e.get("detail", {}).get("lead_key")}
    capped_mid = [e["detail"]["lead_key"] for e in events
                  if e.get("type") == "hunt_verdict"
                  and e["detail"].get("outcome") == "capped"
                  and e["detail"].get("cut_reason") != "no_progress"]
    out = {
        "cost_by_phase": {k: v for k, v in cost_by_phase.items()},
        "cost_by_host": {k: v for k, v in cost_by_host.items()},
        "tool_frequency": {k: v for k, v in tool_freq.items()},
        "loop_incidents": loop_incidents,
        "phase_fanout": dict(phase_fanout),
        "top_calls": top_calls,
        "leads_without_verdict": len(closed - verdicted),
        "capped_mid_investigation": capped_mid,
        "budget": {"alloc": dict(budget_alloc), "reclaimed": budget_reclaimed,
                   "abandoned": abandoned},
        "flows": {"recorded": flows_recorded, "cost_usd": flows_cost,
                  "stalled": flows_stalled},
        "battery": battery,
        "senior_consult": senior_consult,
    }
    return out


def health_section(records: list[dict]) -> list[str]:
    """Which tools went blind, why, and what the disable saved.

    A run whose discovery tools produce nothing still bills full price — the
    trip-focus run spent $5.59 over 7.4h with six of eight dead. This section
    makes that visible in the post-mortem instead of only in the raw events."""
    degraded, skipped, gate = {}, 0, None
    for rec in records or []:
        rtype = rec.get("type")
        detail = rec.get("detail") or {}
        if rtype == "tool_degraded":
            degraded.setdefault(detail.get("tool"), detail)
        elif rtype == "subsystem" and detail.get("name") == "arsenal_health":
            gate = detail
        elif rtype == "tool_run" and detail.get("exit") == 123 \
                and not detail.get("ran", True):
            skipped += 1

    if not degraded and not gate:
        return ["tool health: no degraded tools"]

    lines = []
    if gate:
        lines.append(f"preflight health gate: probed={gate.get('probed')} "
                     f"degraded={gate.get('degraded')} "
                     f"blocked={gate.get('blocked') or 'none'} "
                     f"gate_ok={gate.get('gate_ok')}")
    if degraded:
        lines.append(f"tool health: {len(degraded)} tool(s) degraded mid-run")
        for tool, detail in degraded.items():
            lines.append(f"  {tool}: {detail.get('reason')} — {detail.get('detail')}")
        lines.append(f"  {skipped} execution(s) skipped after the tools were disabled")
    elif not degraded:
        lines.append("tool health: no degraded tools")
    return lines


def _format(report: dict, records: list[dict] | None = None) -> str:
    lines = ["== cost by phase =="]
    for ph, v in sorted(report["cost_by_phase"].items(), key=lambda kv: kv[1]["cost_usd"], reverse=True):
        cache_pct = (v.get("cache_hit_tokens") or 0) / max(v["input_tokens"], 1) * 100
        lines.append(f"  {ph:14} ${v['cost_usd']:.4f}  in={v['input_tokens']} out={v['output_tokens']} calls={v['calls']} cache_hit={cache_pct:.1f}%")
    # Senior-consult cost broken out of the ambient "hunt" phase (set_phase("senior")
    # was retired in b46fb54). Rendered only when a consult actually ran — an empty
    # $0 line would read as "a consult ran and cost nothing", the opposite of "none".
    sc = report.get("senior_consult") or {}
    if sc.get("calls"):
        sc_cache = (sc.get("cache_hit_tokens") or 0) / max(sc.get("input_tokens") or 0, 1) * 100
        lines.append(f"== senior consult: ${sc['cost_usd']:.4f}  in={sc['input_tokens']} "
                     f"out={sc['output_tokens']} calls={sc['calls']} "
                     f"cache_hit={sc_cache:.1f}% ==")
    lines.append("== tool frequency ==")
    for tool, v in sorted(report["tool_frequency"].items(), key=lambda kv: kv[1]["count"], reverse=True):
        lines.append(f"  {tool:18} {v['count']}x  {v['duration_ms']}ms")
    lines.append(f"== loop incidents: {len(report['loop_incidents'])} ==")
    lines.append("== phase fanout ==")
    for ph, c in sorted(report["phase_fanout"].items(), key=lambda kv: kv[1], reverse=True):
        lines.append(f"  {str(ph):14} {c}")
    b = report.get("battery") or {}
    skipped = b.get("skipped") or {}
    # T8 / Acceptance 5: print whenever battery did ANYTHING — sent oracle
    # probes OR skipped a host — not just on `sent`. Before this, a run where
    # every host was skipped (the stage never really ran) rendered the
    # section byte-identical to a run that never touched battery at all,
    # which is exactly the "no bugs" vs "stage never ran" ambiguity
    # Acceptance 5 asks to resolve.
    if b.get("sent") or b.get("scenarios_assembled") or skipped:
        lines.append(f"== battery: {b.get('sent', 0)} sent | strong {b.get('strong', 0)} "
                     f"| weak {b.get('weak', 0)} | confirmed-via-gate "
                     f"{b.get('confirmed_via_gate', 0)} | escalations "
                     f"{b.get('escalations', 0)} ==")
        lines.append(f"  scenarios: assembled={b.get('scenarios_assembled', 0)} "
                     f"dropped_over_budget={b.get('scenarios_dropped_over_budget', 0)} "
                     f"executed={b.get('scenarios_executed', 0)} "
                     f"never_sent={b.get('scenarios_never_sent', 0)} "
                     f"not_judgeable={b.get('not_judgeable', 0)} "
                     f"budget={b.get('budget', 0)}")
        for reason, hosts in sorted(skipped.items()):
            lines.append(f"  skipped ({reason}): {len(hosts)} host(s) — {', '.join(hosts)}")
    c = b.get("corpus")
    if c:
        # Task 9 (controller ruling, folded minors): a counter ABSENT from
        # the detail dict renders as "?" -- never "0", which reads as a
        # measured zero (the exact ambiguity this task removes) -- and
        # `paced_waits_s` is coerced to a float before `:.2f` formats it, so
        # a non-numeric value from an injected pacer can never crash the
        # whole run's cost report.
        def _c(key):
            val = c.get(key)
            return "?" if val is None else val

        try:
            paced_waits_s = float(c.get("paced_waits_s", 0.0))
        except (TypeError, ValueError):
            paced_waits_s = 0.0

        lines.append(f"== corpus: harvested {_c('harvested')} "
                     f"(dispatch_failed {_c('dispatch_failed')}, ffuf_calls "
                     f"{_c('ffuf_calls')}) | deduped {_c('deduped')} "
                     f"(merge_skipped {_c('merge_skipped')}, merge_collapsed "
                     f"{_c('merge_collapsed')}) | probed {_c('probed')} rows "
                     f"/ requests_sent {_c('requests_sent')} wire "
                     f"(not_sent {_c('not_sent')}, probe_cap_dropped "
                     f"{_c('probe_cap_dropped')}) | live {_c('live')} | "
                     f"dead {_c('dead')} | ranked {_c('ranked')} | "
                     f"bound {_c('bound')} | sent {_c('sent')} | "
                     f"generic_tail {_c('generic_tail')} | "
                     f"dropped_over_budget {_c('dropped_over_budget')} | "
                     f"probe_refused {_c('probe_refused')} | paced_waits_s "
                     f"{paced_waits_s:.2f} | by_source {c.get('by_source') or {}} | "
                     f"by_bucket {c.get('by_bucket') or {}} ==")
        if c.get("reason"):
            lines.append(f"   (reason: {c['reason']})")
        if c.get("error"):
            lines.append(f"   (error: {c['error']})")
        if c.get("degraded"):
            lines.append(f"   (degraded: {c['degraded']})")
    lines.append(f"== leads without verdict: {report['leads_without_verdict']} ==")
    lines.append(f"== capped mid-investigation: {len(report['capped_mid_investigation'])} ==")
    for lk in report["capped_mid_investigation"]:
        lines.append(f"  {lk}")
    if records:
        lines.extend(health_section(records))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    from amaterasu.agent.config import TARGETS_DIR
    from amaterasu.agent.telemetry import parse_events
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print("usage: python3 -m amaterasu.agent.cost_report <apex>")
        return 2
    events = parse_events(Path(TARGETS_DIR) / argv[0] / "events.jsonl")
    print(_format(analyze_run(events), events))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
