"""Phase 3 (REDUCED, SAFE) — source-grounded strategy & business-logic brief.

One bounded LLM pass that reasons over the fingerprint, the detected sector, and
a summary of source already in hand this run (Phase-2 precise analog or
`--source-dir` own-source) — NO GitHub search, no network, no credentials. It
emits business-logic bypass HYPOTHESES (report, never confirmed) and class
SIGNALS merged into `suspected` (the one live lever that drives a hunt →
`logic_hunt` persona). `--sandbox` and a one-call/run budget gate it; every
failure path degrades to no brief.
"""
from __future__ import annotations

import json

from amaterasu.agent.vuln_catalog import (normalize_vuln_class, coerce_vuln_class,
                                          _canonical_set)


def _parse_json(raw: str) -> dict | None:
    """Parse a possibly fenced JSON object; None on any failure (fail-open)."""
    t = (raw or "").strip()
    if "```" in t:
        import re
        m = re.search(r"```(?:json)?\s*(.+?)```", t, re.DOTALL)
        if m:
            t = m.group(1).strip()
    try:
        obj = json.loads(t)
    except (json.JSONDecodeError, TypeError):
        return None
    return obj if isinstance(obj, dict) else None


def strategy_brief(fp, sector, source_summary, host, *, run_fn,
                   sandbox: bool, budget_ok: bool, elog=None) -> dict | None:
    """Reason over what we already know -> {internal_model, scenarios,
    business_logic_hypotheses}, or None (sandbox / no budget / malformed)."""
    if sandbox or not budget_ok:
        return None
    top_sector = (sector or [{}])[0].get("sector", "") if sector else ""
    server = (fp or {}).get("server", {}) or {}
    body = (
        "Infer the target's likely internal model and produce attack scenarios + "
        "business-logic bypass hypotheses. Advice only — never claim a finding "
        "confirmed.\n"
        f"FINGERPRINT: tech={server.get('tech')} versions={server.get('versions')}\n"
        f"SECTOR: {top_sector or '(unknown)'}\n"
        f"SOURCE SUMMARY: {source_summary or '(no source read; reason from product + sector)'}\n"
        'Output STRICT JSON {"internal_model": str, "scenarios": '
        '[{"title":str,"why":str,"vuln_class":str}], "business_logic_hypotheses": '
        '[{"title":str,"why":str,"evidence":str}]}')
    try:
        raw = run_fn(body)
    except Exception:
        return None
    brief = _parse_json(raw)
    if not brief:
        return None
    if elog is not None:
        try:
            elog.subsystem("analog_strategist", host=host,
                           scenarios=len(brief.get("scenarios") or []),
                           hypotheses=len(brief.get("business_logic_hypotheses") or []))
        except Exception:
            pass
    return {"internal_model": brief.get("internal_model", ""),
            "scenarios": brief.get("scenarios") or [],
            "business_logic_hypotheses": brief.get("business_logic_hypotheses") or []}


def _admit_class(c: str) -> str | None:
    """A scenario's vuln_class if it is a real class we can hunt (incl.
    business-logic); else None (drop junk the LLM invented). Uses
    `coerce_vuln_class` (for routing/selection) so an editorialized string like
    'SQL Injection' or 'idor (cross-tenant)' is admitted as its canonical token,
    while a genuinely unknown token still passes through unrecognized and is
    dropped."""
    canon = coerce_vuln_class(c or "")
    if not canon:
        return None
    if canon == "business-logic" or canon in _canonical_set():
        return canon
    return None


def apply_strategy_brief(brief: dict, sd_state: dict, host: str, *,
                         merge_suspected_fn, merge_hypotheses_fn) -> None:
    """Route a brief into live levers: business-logic hypotheses -> report
    hypotheses (unconfirmed); scenario classes -> suspected (dispatch -> persona).
    Pure w.r.t. promotion — nothing lands in `confirmed`."""
    if not brief:
        return
    hyps = []
    for i, h in enumerate(brief.get("business_logic_hypotheses") or []):
        # Distinct evidence discriminator per hypothesis: _merge_hypotheses dedups
        # on (vuln_class, evidence.file, evidence.line, host); without a per-item
        # file/line every BL hypothesis shares one key and all but one collapse.
        title = (h.get("title") or f"hypothesis-{i}").strip()
        hyps.append({"vuln_class": "business-logic", "host": host,
                     "source": "analog-strategist", "confirmed": False,
                     "evidence": {"file": f"strategy:{title}", "line": i,
                                  "snippet": f"{title}: {h.get('why','')} "
                                             f"[{h.get('evidence','')}]"}})
    if hyps:
        sd_state["hypotheses"] = merge_hypotheses_fn(sd_state.get("hypotheses", []), hyps)

    agent_suspected = []
    for s in brief.get("scenarios") or []:
        canon = _admit_class(s.get("vuln_class"))
        if canon:
            agent_suspected.append({"vuln_class": canon, "signal": s.get("title", ""),
                                    "confidence": 0.5, "evidence": s.get("why", "")})
    if agent_suspected:
        sd_state["suspected"] = merge_suspected_fn(sd_state.get("suspected", []),
                                                   agent_suspected)
    sd_state["strategy_brief"] = {"internal_model": brief.get("internal_model", "")}
