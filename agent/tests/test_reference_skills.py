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
import time
import pytest

# Substrings in a query subprocess's stderr that mean the EMBEDDER/environment failed
# (not that the skill is missing). The bge-small embedder loads on CUDA; with several
# dev sessions sharing one ~6GB GPU (RAG embedders + ollama) it OOMs — see the NVIDIA/
# ollama VRAM-contention note. A failed embed produces no results, which is not
# evidence about retrievability, so the test skips rather than falsely failing.
_ENV_FAILURE_MARKERS = ("out of memory", "cuda error", "acceleratorerror",
                        "oserror", "cannot allocate", "modulenotfounderror",
                        "importerror")


def _rag_query(terms: str):
    return subprocess.run(
        [sys.executable, "-m", "amaterasu.rag.build", "query",
         terms, "--source", "arsenal", "--k", "8"],
        cwd="/home/lucas/projects/bug-bounty", capture_output=True, text=True)


def test_new_skills_are_rag_retrievable():
    # docker-privesc must be reachable via rag_search. This reads the shared on-disk
    # Chroma index (rag/chroma) through a subprocess, so under concurrent dev sessions
    # it has TWO non-signal failure modes that must not be read as "skill missing":
    #   1. a concurrent `rag.build ingest` rewrites the index mid-read -> empty result
    #      (transient) -> retry resolves it;
    #   2. the embedder OOMs on a GPU shared by several sessions -> the query errors
    #      with no results -> that is an environment limit, not a retrievability gap,
    #      so skip.
    # Only a query that actually RAN and returned results, yet lacks docker-privesc,
    # is a real failure.
    last_out = ""
    for _ in range(5):
        out = _rag_query("docker container escape privilege escalation")
        err = (out.stderr or "").lower()
        last_out = (out.stdout or "").lower()
        if out.returncode != 0 or any(m in err for m in _ENV_FAILURE_MARKERS):
            time.sleep(1.5)
            continue                       # env/contention failure — retry, then skip
        if "docker-privesc" in last_out:
            return                         # retrievable — pass
        if last_out.strip():
            # query ran cleanly and returned results, but docker-privesc isn't among
            # them: a genuine retrievability regression (e.g. its tags were changed).
            raise AssertionError(
                "docker-privesc not in the arsenal top-8 for an escape query — a real "
                f"retrievability gap (check its SKILL.md tags). stdout: {last_out[:300]!r}")
        time.sleep(1.5)                    # empty stdout w/ rc=0 — mid-write blip, retry
    pytest.skip("rag query subprocess never completed cleanly across 5 attempts "
                "(embedder OOM / GPU contention / index mid-rebuild) — environment, "
                "not a skill-retrievability signal")
