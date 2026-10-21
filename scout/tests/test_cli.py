import json

from amaterasu.scout.cli import main


class FakeProvider:
    def __init__(self, reply): self.reply = reply
    def complete(self, prompt, model=None, **kw): return self.reply


VALID_REPLY = '```json\n[{"vuln_class": "ssrf", "target_hint": "api.privy.io", "rationale": "r", "confidence": 0.6}]\n```'


def test_hypothesize_writes_sidecar_file(tmp_path, monkeypatch):
    targets_dir = tmp_path / "targets"
    monkeypatch.setattr("amaterasu.scout.cli._build_provider",
                         lambda: FakeProvider(VALID_REPLY))
    main(["hypothesize", "privy", "privy.io", "--targets-dir", str(targets_dir)])
    out = json.loads((targets_dir / "privy.io" / "hypothesis.json").read_text())
    assert out["program"] == "privy"
    assert out["apex"] == "privy.io"
    assert len(out["hypotheses"]) == 2  # broad + specific, 1 each from the fake reply


def test_apexes_prints_scope_list(capsys, monkeypatch):
    class FakeClient:
        def get_program_stats(self, h): return {}
        def get_program_policy(self, h):
            return {"scopes": [{"identifier": "privy.io", "type": "URL",
                                 "bounty_eligible": True}]}
    monkeypatch.setattr("amaterasu.scout.cli._build_client", lambda: FakeClient())
    main(["apexes", "privy"])
    assert "privy.io" in capsys.readouterr().out
