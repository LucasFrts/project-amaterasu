# agent/tests/test_orchestrator_resume_carry.py
from amaterasu.agent.orchestrator import _resume_carry, _persist_inflight


class _SD:
    def __init__(self, state): self.state = state; self.saved = 0
    def save(self): self.saved += 1


def test_persist_and_resume_carry_roundtrip():
    sd = _SD({})
    _persist_inflight(sd, lead_key="k", carry="did X, next Y", lap=2)
    assert sd.state["inflight_hunt"] == {"lead_key": "k", "carry": "did X, next Y", "lap": 2}
    assert sd.saved == 1
    # a matching lead resumes its carry; a different lead does not
    assert _resume_carry(sd, "k") == "did X, next Y"
    assert _resume_carry(sd, "other") is None


def test_resume_clears_after_read():
    sd = _SD({"inflight_hunt": {"lead_key": "k", "carry": "c", "lap": 1}})
    assert _resume_carry(sd, "k") == "c"
    _clear = sd.state.get("inflight_hunt")
    # resume does not delete; the loop clears on close via _persist_inflight(None)
    _persist_inflight(sd, lead_key=None, carry=None, lap=None)
    assert sd.state.get("inflight_hunt") is None
