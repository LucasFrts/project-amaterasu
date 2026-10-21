from amaterasu.agent.orchestrator import _hunt_body


def _item():
    return {"vuln_class": "ssrf", "url": "https://app.x.com/img", "param": "url",
            "seed": {"vuln_class": "ssrf", "signal": "image proxy", "evidence": "?url="}}


def test_no_probe_memory_dump():
    body = _hunt_body(_item(),
                      probe_memory=[{"param": "url", "vuln_class": "ssrf",
                                     "observed": "ZZPROBEMEMTOKEN", "verdict": "weak"}])
    assert "ALREADY PROBED ON THIS HOST" not in body
    assert "ZZPROBEMEMTOKEN" not in body     # the probe_memory content is gone


def test_pull_directive_and_carry_present():
    body = _hunt_body(_item(), carry="tried ?url=http://169.254.169.254, 403")
    assert "mcp__memory__recall" in body      # recall tool named
    assert "mcp__rag__rag_search" in body     # rag tool named (real name)
    assert "PRIOR PROGRESS" in body           # carry slot retained (crash-resume)
    assert "tried ?url=" in body


def test_seed_still_present():
    body = _hunt_body(_item())
    assert "TRIAGE LEAD" in body              # the deterministic seed still guides
