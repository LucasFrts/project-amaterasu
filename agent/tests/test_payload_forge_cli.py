import inspect

from amaterasu.agent import orchestrator as orch


def test_run_accepts_payload_forge_defaulting_to_on():
    sig = inspect.signature(orch.run)
    assert sig.parameters["payload_forge"].default is True


def test_cli_exposes_payload_forge_choices():
    parser = orch._build_parser() if hasattr(orch, "_build_parser") else None
    if parser is None:                      # parser built inline in main()
        import argparse
        src = inspect.getsource(orch)
        assert '"--payload-forge"' in src or "'--payload-forge'" in src
        assert '"off"' in src
        return
    args = parser.parse_args(["t.example", "--scope", "s", "--payload-forge", "off"])
    assert args.payload_forge == "off"


def test_forge_disabled_means_no_ledger_and_no_scenarios(monkeypatch):
    calls = []
    monkeypatch.setattr(orch.pf, "forge", lambda *a, **kw: calls.append(1) or [])

    class _SD:
        state = {"fingerprint": {}}

        def set_scenarios(self, *a):
            pass

    out = orch._forge_scenarios({"vuln_class": "ssti"}, _SD(), ledger=None,
                                in_scope=[], provider=None, model="m", elog=None,
                                host="t.example")
    assert out == [] and calls == []
