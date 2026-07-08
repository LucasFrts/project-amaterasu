import json

from amaterasu.dashboard.backend import reader


def test_parse_copilot_absent_is_empty(tmp_path):
    assert reader.parse_copilot(tmp_path, "h.test") == {"surface": [], "cards": []}


def test_parse_copilot_reads_snapshot(tmp_path):
    apex_dir = tmp_path / "h.test"
    apex_dir.mkdir()
    (apex_dir / "copilot.json").write_text(json.dumps(
        {"surface": [{"url": "https://h.test/x", "in_scope": True}],
         "cards": [{"vuln_class": "idor", "url": "https://h.test/x"}], "ts": "T"}))
    out = reader.parse_copilot(tmp_path, "h.test")
    assert out["cards"][0]["vuln_class"] == "idor"
    assert out["surface"][0]["in_scope"] is True
