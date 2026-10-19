from amaterasu.agent.battery import assemble as asm


def _eps(params):
    return [{"method": "GET", "path": "/s", "params": params, "url": "http://h/s"}]


class _Ledger:
    def __init__(self, ok):
        self._ok = ok
        self.calls = 0

    def admit(self):
        return self._ok


def test_seed_only_no_provider():
    out = asm.assemble(host="h", fingerprint={}, endpoints=_eps(["q"]),
                       suspected=[], in_scope=["h"], forge_ctx=None, cap=20)
    assert out  # the bundled _example xss template matches a "q" param
    assert all(s.source == "library" for s in out)


def test_forge_fills_uncovered_class():
    forge_calls = []

    def fake_forge(item, fingerprint, **kw):
        forge_calls.append(item["vuln_class"])
        return [{"id": "forge-sqli", "vuln_class": "sqli", "payload": "' OR 1=1--",
                 "inject_at": {"location": "param", "name": "id"},
                 "oracle": {"type": "error", "expect": None}, "url": "http://h/x?id=1"}]

    ctx = asm.ForgeCtx(provider=object(), ledger=_Ledger(True), model="m",
                       run_agent=lambda *a, **k: "", forge_fn=fake_forge)
    out = asm.assemble(host="h", fingerprint={}, endpoints=_eps(["q"]),
                       suspected=["sqli"], in_scope=["h"], forge_ctx=ctx, cap=20)
    assert "sqli" in forge_calls
    assert any(s.source == "forge" and s.vuln_class == "sqli" for s in out)


def test_forge_skipped_when_budget_exhausted():
    forge_calls = []

    def fake_forge(item, fingerprint, **kw):
        forge_calls.append(item["vuln_class"])
        return []

    ctx = asm.ForgeCtx(provider=object(), ledger=_Ledger(False), model="m",
                       run_agent=lambda *a, **k: "", forge_fn=fake_forge)
    asm.assemble(host="h", fingerprint={}, endpoints=_eps(["q"]),
                 suspected=["sqli"], in_scope=["h"], forge_ctx=ctx, cap=20)
    assert forge_calls == []  # admit() False -> forge never called


def test_empty_when_no_match_and_no_budget():
    out = asm.assemble(host="h", fingerprint={}, endpoints=_eps(["nomatchparam"]),
                       suspected=[], in_scope=["h"], forge_ctx=None, cap=20)
    assert out == []
