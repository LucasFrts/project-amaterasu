from pathlib import Path
from amaterasu.agent.config import SKILLS_DIR

REFRESHED = {
    "recon-playbook": ["Optimal Threading Limits", "UA Rotation", "Rate Limiting Evasion"],
    "pentest-playbook": ["Pivot Triggers", "3-Attempt Rule", "Lateral Discovery Checklist"],
    "attack-patterns-reference": ["Severity"],
    "cross-wave-delta-analysis": ["Delta"],
    "sector-intel-reference": ["Sector"],
}

def test_reference_playbooks_have_frontmatter_and_merged_sections():
    for name, markers in REFRESHED.items():
        body = (Path(SKILLS_DIR) / name / "SKILL.md").read_text(encoding="utf-8")
        assert body.startswith("---"), f"{name} lost its frontmatter"
        assert "capability_id:" in body.split("---", 2)[1], f"{name} missing capability_id"
        for m in markers:
            assert m.lower() in body.lower(), f"{name} missing merged section: {m}"


from amaterasu.agent import personas

def test_new_reference_skills_exist_and_are_reference_only():
    for name in ("docker-privesc", "sector-recon-methodology"):
        p = Path(SKILLS_DIR) / name / "SKILL.md"
        assert p.exists(), f"{name} skill missing"
        assert name in personas._REFERENCE_ONLY, f"{name} must be reference-only"
    # reference-only skills are exempt from auto-inject, so they never break reachability
    assert "docker-privesc" not in personas.auto_inject_skills()

def test_rce_and_cloud_link_docker_privesc():
    for host in ("rce-injection", "cloud-attack"):
        body = (Path(SKILLS_DIR) / host / "SKILL.md").read_text(encoding="utf-8")
        assert "docker-privesc" in body, f"{host} should reference docker-privesc"


import subprocess, sys

def test_new_skills_are_rag_retrievable():
    # docker-privesc must be reachable via rag_search. This reads the shared on-disk
    # Chroma index (rag/chroma); a CONCURRENT `rag.build ingest` (another dev session,
    # or the drift-test's own re-ingest) rewrites that index, and a query landing in
    # that write window returns empty — a transient false negative, not a real gap.
    # Retry so a genuinely-missing skill still fails (it stays absent across attempts)
    # while a mid-write blip resolves on the next read. See the eval/test-isolation
    # note: these tests share one on-disk index across concurrent pytest processes.
    import time
    last = ""
    for attempt in range(5):
        out = subprocess.run(
            [sys.executable, "-m", "amaterasu.rag.build", "query",
             "docker container escape privilege escalation", "--source", "arsenal", "--k", "8"],
            cwd="/home/lucas/projects/bug-bounty", capture_output=True, text=True)
        last = out.stdout.lower()
        if "docker-privesc" in last:
            return
        time.sleep(1.5)   # let a concurrent index write finish, then re-read
    raise AssertionError(
        "docker-privesc not retrievable from the arsenal index after 5 attempts "
        f"(persistent, not a concurrent-write blip). Last stdout: {last[:300]!r}")
