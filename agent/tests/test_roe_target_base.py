from amaterasu.agent.dispatch import build_roe


def test_roe_includes_origin_when_env_set(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    roe = build_roe(["localhost"])
    assert "http://localhost:3000" in roe
    assert "TARGET ORIGIN" in roe


def test_roe_no_origin_line_when_unset(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    roe = build_roe(["example.com"])
    assert "TARGET ORIGIN" not in roe
