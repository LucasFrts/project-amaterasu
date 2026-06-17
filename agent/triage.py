"""Triage stage: deterministic tech signals + a fast analyst agent -> suspected classes."""
from __future__ import annotations

from amaterasu.agent.config import DEFAULT_MODEL, TRIAGE_MAX_TURNS
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.personas import tech_signals


def deterministic_signals(fp: dict) -> list[dict]:
    """Stage 2a — rule-based class hypotheses from the fingerprint."""
    return tech_signals(fp)


def merge_suspected(det: list[dict], agent: list[dict]) -> list[dict]:
    """Union by vuln_class; keep the higher-confidence entry; sort desc."""
    by_class: dict[str, dict] = {}
    for s in list(det) + list(agent):
        if not isinstance(s, dict) or "vuln_class" not in s:
            continue
        vc = s["vuln_class"]
        cur = by_class.get(vc)
        if cur is None or s.get("confidence", 0) > cur.get("confidence", 0):
            by_class[vc] = {"vuln_class": vc, "signal": s.get("signal", ""),
                            "confidence": round(float(s.get("confidence", 0)), 2),
                            "evidence": s.get("evidence", "")}
    return sorted(by_class.values(), key=lambda s: s["confidence"], reverse=True)


def _body(host: str, fp: dict, det: list[dict]) -> str:
    return (f"Triage host https://{host}/.\n"
            f"FINGERPRINT: {fp}\n"
            f"DETERMINISTIC SIGNALS (confirm/drop/extend these): {det}\n"
            "Probe lightly (read-only, via Burp), then return the suspected classes "
            "as the JSON array described in your persona.")


def run_triage(host: str, fp: dict, *, in_scope: list[str], provider,
               model: str = DEFAULT_MODEL) -> list[dict]:
    det = deterministic_signals(fp)
    res = run_agent("triage", _body(host, fp, det), in_scope, provider=provider,
                    model=model, max_turns=TRIAGE_MAX_TURNS)
    agent = res["data"] if isinstance(res["data"], list) else []
    return merge_suspected(det, agent)
