from amaterasu.agent.sector import detect_sector, SECTOR_MIN_CONFIDENCE, SECTOR_TRIGGERS
from amaterasu.agent.provider import FakeProvider


def _fp(tech):
    return {"server": {"tech": tech}, "client": {}, "js": {"endpoints": []}}


def test_tech_token_hit_scores_high():
    hits = detect_sector(_fp(["Cerner"]), "")
    assert hits and hits[0]["sector"] == "healthcare"
    assert hits[0]["confidence"] == 0.7
    assert "cerner" in hits[0]["evidence"]


def test_context_keyword_hit_scores_low():
    hits = detect_sector(_fp([]), "Acme Regional Bank — online banking portal")
    assert hits and hits[0]["sector"] == "finance"
    assert hits[0]["confidence"] == 0.4


def test_both_hit_takes_bonus_and_ranks_first():
    # finance via tech (temenos) + context (bank); healthcare via context only (clinic)
    hits = detect_sector(_fp(["Temenos"]), "bank and clinic services")
    assert hits[0]["sector"] == "finance"
    assert hits[0]["confidence"] == 0.9          # 0.7 + 0.2 bonus
    assert hits[0]["confidence"] > hits[1]["confidence"]


def test_no_match_returns_empty():
    assert detect_sector(_fp(["nginx", "react"]), "generic marketing site") == []


def test_gate_threshold_value():
    assert SECTOR_MIN_CONFIDENCE == 0.4


def test_every_sector_has_both_trigger_lists():
    for sector, trig in SECTOR_TRIGGERS.items():
        assert trig["tech_tokens"] and trig["context_keywords"], sector


def test_automotive_context_does_not_falsely_match_ics():
    # "automotive" contains the substring "ot" — must NOT trigger ics-scada
    hits = detect_sector(_fp([]), "automotive parts supplier")
    assert not any(h["sector"] == "ics-scada" for h in hits)


def test_metrics_host_does_not_falsely_match_ics():
    fp = {"server": {"tech": []}, "client": {}, "js": {"endpoints": []}}
    for blob in ("metrics.acme.com", "analytics dashboard", "Acme Logistics Ltd",
                 "robotics startup"):
        hits = detect_sector(fp, blob)
        assert not any(h["sector"] == "ics-scada" for h in hits), blob


def test_standalone_ics_word_still_matches():
    fp = {"server": {"tech": []}, "client": {}, "js": {"endpoints": []}}
    hits = detect_sector(fp, "industrial ics deployment")
    assert any(h["sector"] == "ics-scada" for h in hits)


# --- E2E chain test ---

def test_end_to_end_context_to_triage_pointer(tmp_path):
    """Program context -> _read_context -> detect_sector -> triage pointer."""
    from amaterasu.agent.orchestrator import _read_context
    from amaterasu.agent.triage import run_triage

    # Write a minimal CONTEXT.md that contains banking keywords
    (tmp_path / "CONTEXT.md").write_text("Acme Bank — retail online banking platform.")
    ctx = _read_context(tmp_path)

    # Temenos is a finance tech token; "bank" in ctx triggers finance context keyword too.
    fp = {"server": {"tech": ["Temenos"], "cve": []}, "client": {}, "js": {"endpoints": []}}

    provider = FakeProvider(['[]'])
    out = run_triage("bank.t.com", fp, in_scope=["*.t.com"], provider=provider,
                     context_text=ctx)

    # The RAG pointer must appear in the triage prompt (tech+ctx -> finance at conf=0.9)
    assert 'rag_search "finance sector baseline"' in provider.calls[0]
    # The sector-intel advisory must be appended to the merged-signal list
    assert any(
        s.get("vuln_class") == "sector-intel" and s["signal"] == "finance"
        for s in out
    )
