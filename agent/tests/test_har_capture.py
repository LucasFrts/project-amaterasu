from pathlib import Path
from amaterasu.agent.crawl import har_evidence_path


def test_har_evidence_path_under_evidence_dir(tmp_path):
    p = har_evidence_path(tmp_path, "app.example.com")
    assert p.parent == tmp_path / "evidence" / "har"
    assert p.name.startswith("app.example.com") and p.suffix == ".har"


def test_har_evidence_path_sanitizes_host(tmp_path):
    p = har_evidence_path(tmp_path, "a/b:c")
    assert "/" not in p.name and ":" not in p.name
