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
    # Construct path through the amaterasu symlink, then resolve it (following symlinks)
    # to get the actual directory name it resolves to
    symlink_path = ep._REPO_PARENT / "amaterasu" / "targets" / "x" / "evidence" / "h.jsonl"
    resolved_path = symlink_path.resolve()
    expected_rel = resolved_path.relative_to(ep._REPO_PARENT)
    assert container_path(symlink_path) == "/workspace/" + str(expected_rel)
