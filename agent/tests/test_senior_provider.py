"""Lever 1: the senior-consult gate routes to a distinct backend/model when one
is injected, while the continued hunt stays on the default provider."""
from amaterasu.agent import consult as consult_mod
from amaterasu.agent.blackboard import Apex
from amaterasu.agent.orchestrator import _run_consult
from amaterasu.agent.provider import FakeProvider


class _Elog:
    def emit(self, *a, **k):
        pass


def _req():
    return {"reason": "blocked", "signal": "WAF 406 on POST", "tried": ["GET", "POST"],
            "host": "h.t.com", "vuln_class": "ssrf"}


def test_senior_gate_uses_injected_provider_and_model(tmp_path):
    apex = Apex(tmp_path)
    apex.add_subdomain("h.t.com", live=True, tech=[])
    sd = apex.subdomain("h.t.com")
    sub = {"host": "h.t.com"}
    ledger = consult_mod.ConsultLedger(5, cache_path=tmp_path / "consult-cache.json")
    item = {"vuln_class": "ssrf", "url": "https://h.t.com/x", "case": "suspected"}

    main_provider = FakeProvider(["```json\n[]\n```"])          # continued hunt
    senior_provider = FakeProvider(['```json\n{"assessment":"pivot"}\n```'])  # senior

    _run_consult(item, _req(), "h.t.com||ssrf", apex, sub, sd, ledger,
                 "ds-pro", ["h.t.com"], main_provider, lambda *a, **k: "m",
                 [], lambda p: None, _Elog(),
                 senior_provider=senior_provider, senior_model="opus-5-5")

    # senior backend got exactly the senior call, tagged with the opus model
    assert len(senior_provider.calls) == 1
    assert senior_provider.models == ["opus-5-5"]
    # the senior call is bounded by its own wall (SENIOR_TIMEOUT), not the default
    from amaterasu.agent.config import SENIOR_TIMEOUT
    assert senior_provider.last_kwargs["timeout"] == SENIOR_TIMEOUT
    # the continued hunt ran on the default provider, never the senior backend
    assert len(main_provider.calls) == 1
    assert "opus-5-5" not in main_provider.models


def test_senior_gate_falls_back_to_default_when_no_senior_provider(tmp_path):
    apex = Apex(tmp_path)
    apex.add_subdomain("h.t.com", live=True, tech=[])
    sd = apex.subdomain("h.t.com")
    sub = {"host": "h.t.com"}
    ledger = consult_mod.ConsultLedger(5, cache_path=tmp_path / "c.json")
    item = {"vuln_class": "ssrf", "url": "https://h.t.com/x", "case": "suspected"}

    main_provider = FakeProvider(['```json\n{"assessment":"x"}\n```', "```json\n[]\n```"])
    _run_consult(item, _req(), "h.t.com||ssrf", apex, sub, sd, ledger,
                 "ds-pro", ["h.t.com"], main_provider, lambda *a, **k: "m",
                 [], lambda p: None, _Elog())

    # senior call used the default provider with the heavy tier id
    assert "ds-pro" in main_provider.models
