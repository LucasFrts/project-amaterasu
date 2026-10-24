"""Turn a run's events.jsonl into a cost/flow optimization picture — which phases
and hosts cost the most, which tools the agent actually used, where it looped, and
how phases fanned out. Pure aggregation; feeds the (deferred) refinement effort."""
from __future__ import annotations

import sys
from collections import Counter, defaultdict
from pathlib import Path


def analyze_run(events: list[dict]) -> dict:
    cost_by_phase: dict[str, dict] = defaultdict(lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0, "cache_hit_tokens": 0})
    cost_by_host: dict[str, dict] = defaultdict(lambda: {"cost_usd": 0.0, "input_tokens": 0, "output_tokens": 0, "calls": 0, "cache_hit_tokens": 0})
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
    battery = {"sent": 0, "strong": 0, "weak": 0, "confirmed_via_gate": 0, "escalations": 0}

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
        # count_battery_escalations' own predicate (orchestrator.py), inlined
        # here rather than imported so this module stays a pure one-pass
        # aggregator over `events` — this was previously a number that only
        # existed in a test, never surfaced in the report a human reads.
        if t == "lead_escalated" and d.get("reason") == "battery_escalation":
            battery["escalations"] += 1
        if t == "llm_call":
            llm_calls.append(ev)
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
    lines.append("== tool frequency ==")
    for tool, v in sorted(report["tool_frequency"].items(), key=lambda kv: kv[1]["count"], reverse=True):
        lines.append(f"  {tool:18} {v['count']}x  {v['duration_ms']}ms")
    lines.append(f"== loop incidents: {len(report['loop_incidents'])} ==")
    lines.append("== phase fanout ==")
    for ph, c in sorted(report["phase_fanout"].items(), key=lambda kv: kv[1], reverse=True):
        lines.append(f"  {str(ph):14} {c}")
    b = report.get("battery") or {}
    if b.get("sent"):
        lines.append(f"== battery: {b['sent']} sent | strong {b.get('strong', 0)} "
                     f"| weak {b.get('weak', 0)} | confirmed-via-gate "
                     f"{b.get('confirmed_via_gate', 0)} | escalations "
                     f"{b.get('escalations', 0)} ==")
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
