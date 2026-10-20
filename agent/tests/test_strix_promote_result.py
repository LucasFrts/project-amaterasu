"""promote_hunt_result: the sd-parametric core that turns a native re-hunt result
into a gated candidate (+ optional validate), reusing the REAL evidence gate +
validator by injection — never the hunt loop's closure. A hypothesis-verdict stays
a hypothesis; only a gated candidate is added; strix's own report is never a cand."""
from amaterasu.agent.strix_promote import promote_hunt_result


class _FakeSD:
    def __init__(self):
        self.candidates = []
        self.hypotheses = []

    def add_candidate(self, c):
        self.candidates.append(c)

    def add_hypothesis(self, c, g):
        self.hypotheses.append((c, g))


def test_promote_gates_candidate_and_validates():
    sd = _FakeSD()
    hres = {"data": [{"vuln_class": "sqli", "response": "err", "url": "u"}]}
    out = promote_hunt_result(
        hres, {"url": "u", "vuln_class": "sqli"}, sd=sd,
        gate_fn=lambda c: {"verdict": "candidate", "evidence_source": "replay", "reason": "ok"},
        validate_fn=lambda c: True)
    assert out == {"candidates": 1, "confirmed": 1}
    assert len(sd.candidates) == 1 and sd.candidates[0]["evidence_source"] == "replay"


def test_promote_hypothesis_verdict_not_a_candidate():
    sd = _FakeSD()
    hres = {"data": [{"vuln_class": "xss", "url": "u"}]}
    out = promote_hunt_result(
        hres, {"url": "u", "vuln_class": "xss"}, sd=sd,
        gate_fn=lambda c: {"verdict": "hypothesis", "evidence_source": "weak", "reason": "no proof"},
        validate_fn=lambda c: True)
    assert out == {"candidates": 0, "confirmed": 0}
    assert sd.candidates == [] and len(sd.hypotheses) == 1


def test_promote_candidate_but_validate_rejects():
    sd = _FakeSD()
    hres = {"data": {"vuln_class": "sqli", "url": "u"}}   # single dict, not list
    out = promote_hunt_result(
        hres, {"url": "u", "vuln_class": "sqli"}, sd=sd,
        gate_fn=lambda c: {"verdict": "candidate", "evidence_source": "replay", "reason": "ok"},
        validate_fn=lambda c: False)
    assert out == {"candidates": 1, "confirmed": 0}


def test_promote_empty_data_noop():
    sd = _FakeSD()
    out = promote_hunt_result({"data": None}, {"url": "u"}, sd=sd,
                              gate_fn=lambda c: {"verdict": "candidate"}, validate_fn=None)
    assert out == {"candidates": 0, "confirmed": 0}
