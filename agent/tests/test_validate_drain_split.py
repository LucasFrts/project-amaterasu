# amaterasu/agent/tests/test_validate_drain_split.py
"""S4: optional, lower cap on NON-impact-class residuals drained in the
validate phase. Impact-class candidates (IMPACT_CLASSES) always keep the
full `cap`; the drain exists to catch missed impact, so impact-class
candidates must never be blocked by non-impact exhaustion and vice-versa —
the two budgets are independent. Flag OFF (default) = single flat cap,
byte-identical to pre-S4 behavior (covered by test_validate_drain.py)."""
from amaterasu.agent import validate_drain


def _cand(name, vuln_class="idor", tier=3, boost=0):
    return {"name": name, "impact_tier": tier, "rank_boost": boost,
            "vuln_class": vuln_class, "url": f"https://h/{name}"}


def _is_impact(cand):
    return cand.get("vuln_class") in {"rce", "ssrf"}


def test_impact_class_fully_drained():
    # 25 impact-class candidates, cap=20, a much lower nonimpact_cap -> still
    # 20 validated: the impact budget is untouched by the nonimpact cap.
    cands = [_cand(str(i), vuln_class="rce") for i in range(25)]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=20,
        nonimpact_cap=5, is_impact_fn=_is_impact)
    assert res["validated"] == 20
    assert res["capped"] == 5


def test_nonimpact_capped_lower():
    # 25 non-impact candidates, nonimpact_cap=5 -> only 5 validated.
    cands = [_cand(str(i), vuln_class="idor") for i in range(25)]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=20,
        nonimpact_cap=5, is_impact_fn=_is_impact)
    assert res["validated"] == 5
    assert res["capped"] == 20


def test_flag_off_single_cap():
    # Omitting nonimpact_cap/is_impact_fn (today's call shape) is identical
    # to the pre-S4 flat-cap behavior, mixed classes included.
    cands = [_cand(str(i), vuln_class="idor" if i % 2 else "rce")
             for i in range(25)]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=20)
    assert res["validated"] == 20
    assert res["capped"] == 5


def test_independent_budgets_mixed():
    # Impact-class residuals are never blocked by non-impact exhaustion and
    # vice-versa: 10 rce + 10 idor, cap=20 (impact), nonimpact_cap=3.
    cands = ([_cand(f"rce-{i}", vuln_class="rce") for i in range(10)]
             + [_cand(f"idor-{i}", vuln_class="idor") for i in range(10)])
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=20,
        nonimpact_cap=3, is_impact_fn=_is_impact)
    # all 10 rce validated (well under impact cap 20) + 3 idor (nonimpact cap)
    assert res["validated"] == 13
    assert res["capped"] == 7


def test_is_impact_fn_raise_is_fail_safe():
    # a raising is_impact_fn must not sink the drain -- same fail-safe
    # contract as validate_fn/rank_fn.
    seen = []

    def _vf(c):
        seen.append(c["name"])
        return False

    def _boom_impact(c):
        if c["name"] == "boom":
            raise RuntimeError("impact classification blew up")
        return False

    cands = [_cand("a"), _cand("boom"), _cand("b")]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=_vf,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=10,
        nonimpact_cap=10, is_impact_fn=_boom_impact)
    assert seen == ["a", "b"]          # "boom" never reaches validate_fn
    assert res["validated"] == 2
    assert res["promoted"] == 0


def test_nonimpact_cap_defaults_to_cap_when_omitted():
    # is_impact_fn given but nonimpact_cap omitted -> falls back to `cap`
    # (no accidental over-restriction from a half-configured call).
    cands = [_cand(str(i), vuln_class="idor") for i in range(25)]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=20,
        is_impact_fn=_is_impact)
    assert res["validated"] == 20


# --- orchestrator wiring: the DRAIN_GATE caller -----------------------------

import pathlib

import pytest

from amaterasu.agent import orchestrator as O
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.provider import FakeProvider


def _seeded_apex(tmp_path, vuln_class):
    host = "h.test"
    apex = Apex(tmp_path / host)
    apex.add_subdomain(host, live=True, tech=[], tier="core")
    sd = apex.subdomain(host)
    sd.state["candidates"] = [{"url": f"https://{host}/x", "vuln_class": vuln_class,
                               "impact_tier": 1, "rank_boost": 0}]
    sd.save()
    apex.save()
    return apex, host


def _run_validate(tmp_path, monkeypatch, vuln_class, *, drain_gate):
    from amaterasu.agent import validate_drain
    monkeypatch.setattr(validate_drain, "DRAIN_GATE", drain_gate)
    apex, host = _seeded_apex(tmp_path, vuln_class)

    captured = {}
    real_drain = validate_drain.drain

    def _spy_drain(*a, **kw):
        captured.update(kw)
        return real_drain(*a, **kw)

    monkeypatch.setattr(O.validate_drain, "drain", _spy_drain)
    O.run(host, in_scope=[host], base=tmp_path, provider=FakeProvider([]),
          runner_fn=lambda *a, **k: {"exit_code": 0, "raw": ""},
          query_fn=lambda *a, **k: [], phases=["validate"])
    return captured


def test_wiring_flag_off_omits_split_kwargs(tmp_path, monkeypatch):
    """DRAIN_GATE off (default): the validate-drain caller passes the SAME
    kwargs as before S4 — no nonimpact_cap/is_impact_fn override."""
    captured = _run_validate(tmp_path, monkeypatch, "idor", drain_gate=False)
    assert captured, "validate_drain.drain was never reached"
    assert "nonimpact_cap" not in captured
    assert "is_impact_fn" not in captured


def test_wiring_flag_on_threads_split_kwargs(tmp_path, monkeypatch):
    """DRAIN_GATE on: the caller threads nonimpact_cap=DRAIN_CAP_NONIMPACT and an
    is_impact_fn that classifies by IMPACT_CLASSES."""
    from amaterasu.agent.config import IMPACT_CLASSES
    from amaterasu.agent import validate_drain
    captured = _run_validate(tmp_path, monkeypatch, "idor", drain_gate=True)
    assert captured.get("nonimpact_cap") == validate_drain.DRAIN_CAP_NONIMPACT
    is_impact_fn = captured.get("is_impact_fn")
    assert is_impact_fn is not None
    impact_cls = next(iter(IMPACT_CLASSES))
    assert is_impact_fn({"vuln_class": impact_cls}) is True
    assert is_impact_fn({"vuln_class": "idor"}) is False
