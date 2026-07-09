from amaterasu.agent.strategist import Strategist, StrategistLedger


def _mk_strategist():
    return Strategist(provider=object(), in_scope=[], run_store=None,
                      target_store=None, memory_writer=None, model="m",
                      ledger=StrategistLedger(3, floor_seconds=0))


def test_consult_wrap_returns_delegate_result_unchanged():
    s = _mk_strategist()
    sentinel = [{"vuln_class": "rce", "poc": "x"}]
    calls = {}
    def fake_consult(a, b, *, kw=None):
        calls["args"] = (a, b, kw)
        return sentinel
    out = s.consult(fake_consult, 1, 2, kw="z")
    assert out is sentinel                       # value passes through untouched
    assert calls["args"] == (1, 2, "z")          # args forwarded verbatim


def test_consult_wrap_swallows_bookkeeping_error():
    s = _mk_strategist()
    # Even if internal note-taking blows up, the delegate result still returns.
    out = s.consult(lambda: ["ok"])
    assert out == ["ok"]
