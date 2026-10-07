"""The preflight arsenal gate: refuse to start a run whose discovery tools
cannot actually produce anything.

Why this exists: `arsenal doctor` has always been able to spot a missing tool,
but nothing called it, and its check was `which` — which passes for a nuclei
whose templates are absent. The trip-focus run therefore spent 7.4 hours and
$5.59 with six of eight discovery tools emitting zero bytes, and the hunter
guessing paths because it had no surface. One probe pass costs 1-2 minutes.

This module owns exactly one decision: abort or continue. It does no
networking of its own — `probe_fn` is injected, so the gate is unit-testable
with fakes and `--mock` stays honest."""
from __future__ import annotations

from dataclasses import dataclass, field

from amaterasu.arsenal.health import HealthReport, Verdict, fix_hint, required_tools


@dataclass(frozen=True)
class GateResult:
    ok: bool
    report: HealthReport
    blocked: tuple = ()
    lines: list = field(default_factory=list)


def _probe(tools, egress):
    from amaterasu.arsenal.runner import probe_all
    return probe_all(tools, egress=egress)


def preflight_arsenal(phases, egress: str, *, probe_fn=None, registry=None,
                      allow_degraded: bool = False) -> GateResult:
    """Probe every tool that declares a canary; close the gate when a tool the
    requested phases REQUIRE is degraded."""
    if registry is None:
        from amaterasu.arsenal.registry import load_registry
        registry = load_registry()
    probe_fn = probe_fn or _probe

    try:
        report = probe_fn(registry, egress)
    except Exception as exc:                      # noqa: BLE001 - never crash a run here
        verdict = Verdict("arsenal", False, "probe_error", str(exc))
        report = HealthReport((verdict,))
        return GateResult(False, report, (verdict,),
                          [f"arsenal health gate: probe failed — {exc}",
                           f"  -> {fix_hint(verdict)}"])

    required = required_tools(registry, phases)
    blocked = report.blocking(required)
    lines = list(report.lines())

    if not blocked:
        return GateResult(True, report, (), lines)

    lines.append("arsenal health gate: these tools are REQUIRED by phases "
                 f"{sorted(set(phases))} and cannot produce output:")
    for v in blocked:
        lines.append(f"  {v.tool}: {v.reason} — {v.detail}")
        lines.append(f"    -> {fix_hint(v)}")
    if allow_degraded:
        lines.append("--allow-degraded given: continuing anyway, with those "
                     "tools disabled for the whole run.")
        return GateResult(True, report, blocked, lines)
    lines.append("Run aborted. Fix the tools above, or pass --allow-degraded to "
                 "hunt without them (the surface will be thinner).")
    return GateResult(False, report, blocked, lines)


def disabled_tools(gate: GateResult) -> set[str]:
    """Every degraded tool, blocking or not. A dead tool is never worth
    retrying: in trip-focus, 322 executions of four dead tools burned about an
    hour of wall time and produced nothing."""
    return {v.tool for v in gate.report.degraded}
