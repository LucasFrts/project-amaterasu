from amaterasu.agent.recon_strategist import ReconTheory, recon_strategist_body


def test_recon_theory_from_reply_parses_stages():
    data = {"stages": [{"tool": "naabu", "host": "a.x", "reason": "no WAF/CDN detected"}]}
    theory = ReconTheory.from_reply(data)
    assert theory is not None
    assert theory.stages == [{"tool": "naabu", "host": "a.x", "reason": "no WAF/CDN detected"}]


def test_recon_theory_from_reply_rejects_non_dict():
    assert ReconTheory.from_reply(None) is None
    assert ReconTheory.from_reply("not a dict") is None
    assert ReconTheory.from_reply([1, 2, 3]) is None


def test_recon_theory_from_reply_rejects_dict_without_stages_key():
    assert ReconTheory.from_reply({"unrelated": "data"}) is None


def test_recon_theory_from_reply_defaults_missing_stages_to_empty_list():
    theory = ReconTheory.from_reply({"stages": None})
    assert theory is not None
    assert theory.stages == []


def test_recon_strategist_body_mentions_host_and_digest():
    body = recon_strategist_body("a.x", "SURFACE_SO_FAR=3 hosts, 12 endpoints", [])
    assert "a.x" in body
    assert "SURFACE_SO_FAR=3 hosts, 12 endpoints" in body
    assert "```json```".strip("`") in body or "json" in body.lower()


def test_recon_strategist_body_renders_recall_hits():
    hits = [{"tier": "target", "claim": "shuffledns found nothing new on prior run"}]
    body = recon_strategist_body("a.x", "digest", hits)
    assert "shuffledns found nothing new on prior run" in body


def test_recon_strategist_body_handles_empty_recall():
    body = recon_strategist_body("a.x", "digest", [])
    assert "(memory empty this run)" in body or "no prior" in body.lower()
