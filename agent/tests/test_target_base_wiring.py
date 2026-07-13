import amaterasu.agent.fingerprint as fp


class _Rec:
    def __init__(self): self.targets = []
    def __call__(self, tool, target):
        self.targets.append((tool, target))
        class R: stdout = "{}"; ran = True; stderr = ""
        return R()


def test_fingerprint_uses_env_base(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    rec = _Rec()
    fp.collect("localhost", runner_fn=rec, in_scope_fn=lambda u: True)
    # httpx-fp is the first call; its target must be the override, not https://
    assert rec.targets[0] == ("httpx-fp", "http://localhost:3000")


def test_fingerprint_default_https(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    rec = _Rec()
    fp.collect("example.com", runner_fn=rec, in_scope_fn=lambda u: True)
    assert rec.targets[0] == ("httpx-fp", "https://example.com")
