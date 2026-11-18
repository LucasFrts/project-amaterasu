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


class _IdElog:
    """Minimal EventLog double that implements the agent-identity surface the
    consult path stamps: next_agent_id + note_position + the live _current_agent_id
    that the provider reads at llm_call-emit time."""
    def __init__(self):
        self._current_agent_id = None
        self._current_parent_id = None
    def emit(self, *a, **k):
        return "e0"
    def next_agent_id(self, role, host=None):
        return f"{role}:{host or ''}:1"
    def note_position(self, *, phase=None, host=None, agent_id=None, parent=None):
        self._current_agent_id = agent_id
        self._current_parent_id = parent


class _CapProvider:
    """Records the live _current_agent_id at the moment each call is made, so the
    test can see which agent identity the llm_call would be stamped with."""
    def __init__(self, elog, replies):
        self.elog = elog
        self._replies = list(replies)
        self.seen_agent_ids = []
    def complete_ex(self, prompt, **k):
        self.seen_agent_ids.append(getattr(self.elog, "_current_agent_id", None))
        return self._replies.pop(0), 1


def test_consult_stamps_senior_agent_id_on_the_senior_call_only(tmp_path):
    """b46fb54 dropped set_phase("senior"), which is how cost_report used to break
    the senior consult's own llm_call cost out of the ambient hunt phase. Restore the
    attribution at the source: the senior dispatch stamps the thread's agent identity
    to "senior:..." so its llm_call carries that prefix, and RESTORES the calling
    lead's identity right after so the continued hunt is NOT mis-attributed to the
    senior."""
    apex = Apex(tmp_path)
    apex.add_subdomain("h.t.com", live=True, tech=[])
    sd = apex.subdomain("h.t.com")
    sub = {"host": "h.t.com"}
    ledger = consult_mod.ConsultLedger(5, cache_path=tmp_path / "c.json")
    item = {"vuln_class": "ssrf", "url": "https://h.t.com/x", "case": "suspected"}

    elog = _IdElog()
    # pretend the calling hunt lead already owns the thread identity
    elog.note_position(agent_id="hunt:h.t.com:1", parent="d1")

    senior = _CapProvider(elog, ['```json\n{"assessment":"x"}\n```'])
    main = _CapProvider(elog, ["```json\n[]\n```"])

    _run_consult(item, _req(), "h.t.com||ssrf", apex, sub, sd, ledger,
                 "ds-pro", ["h.t.com"], main, lambda *a, **k: "m",
                 [], lambda p: None, elog,
                 senior_provider=senior, senior_model="opus-5-5")

    # the senior backend's call ran under the "senior:" identity
    assert senior.seen_agent_ids == ["senior:h.t.com:1"]
    # the continued hunt ran back under the calling lead's identity (restored)
    assert main.seen_agent_ids == ["hunt:h.t.com:1"]
    # and the thread identity is left exactly as the consult found it
    assert elog._current_agent_id == "hunt:h.t.com:1"
    assert elog._current_parent_id == "d1"
