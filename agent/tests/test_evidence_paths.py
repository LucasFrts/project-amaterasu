from pathlib import Path
from amaterasu.agent.evidence_paths import evidence_dir, container_path


def test_evidence_dir_creates_and_returns_apex_evidence_subdir(tmp_path):
    apex_dir = tmp_path / "targets" / "example.com"
    apex_dir.mkdir(parents=True)
    out = evidence_dir(apex_dir)
    assert out == apex_dir / "evidence"
    assert out.is_dir()


def test_container_path_maps_repo_relative_file_under_workspace():
    from amaterasu.agent import evidence_paths as ep
    host_path = ep._REPO_PARENT / "amaterasu" / "targets" / "x" / "evidence" / "h.jsonl"
    assert container_path(host_path) == "/workspace/amaterasu/targets/x/evidence/h.jsonl"
