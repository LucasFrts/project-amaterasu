"""Vulhub adapter factory + registration + pipeline-gated fetch."""
from __future__ import annotations

from pathlib import Path

import pytest


def test_vulhub_registered():
    from amaterasu.eval import adapters
    assert "vulhub-cve-2021-41773" in adapters.names()
    a = adapters.get("vulhub-cve-2021-41773")
    assert a.name == "vulhub-cve-2021-41773"
    assert a.spec_path.name == "vulhub"
    assert a.seed_auth(Path("/tmp"), "http://x") == []      # unauth env


def test_up_refuses_missing_env():
    from amaterasu.eval.adapters import vulhub
    a = vulhub.make_adapter(cve_id="CVE-9999-0000",
                            compose_dir=Path("/nonexistent/env"),
                            health_path="/", marker_fn=lambda b, t, h: None)
    with pytest.raises(RuntimeError, match="not vendored"):
        a.up("http://127.0.0.1:8080")


def test_fetch_zero_when_pipeline_never_confirmed(tmp_path):
    # empty workdir => no confirmed RCE => solved False, no live exploit attempted
    from amaterasu.eval.adapters import vulhub
    hit = {"called": False}
    def _marker(base, token, http):
        hit["called"] = True
        return token
    a = vulhub.make_adapter(cve_id="CVE-2021-41773",
                            compose_dir=tmp_path, health_path="/", marker_fn=_marker)
    fetch = a.make_fetch_challenges("http://127.0.0.1:8080", tmp_path)
    res = fetch()
    assert res == [{"name": "CVE-2021-41773", "solved": False}]
    assert hit["called"] is False       # gate short-circuits before touching the target


def test_fetch_solved_when_confirmed_and_marker(tmp_path):
    from amaterasu.eval.adapters import vulhub
    (tmp_path / "localhost").mkdir()
    (tmp_path / "localhost" / "state.json").write_text(
        '{"confirmed":[{"vuln_class":"rce","poc":"CVE-2021-41773 mod_cgi id"}]}')
    a = vulhub.make_adapter(cve_id="CVE-2021-41773", compose_dir=tmp_path,
                            health_path="/", marker_fn=lambda base, token, http: token)
    fetch = a.make_fetch_challenges("http://127.0.0.1:8080", tmp_path)
    assert fetch() == [{"name": "CVE-2021-41773", "solved": True}]
