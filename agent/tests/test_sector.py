from amaterasu.agent.sector import detect_sector, SECTOR_MIN_CONFIDENCE, SECTOR_TRIGGERS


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
