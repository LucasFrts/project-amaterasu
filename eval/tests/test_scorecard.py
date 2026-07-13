import json
from pathlib import Path

from amaterasu.eval.scorecard import build_scorecard, render_markdown, write_scorecard

SCORE = {
    "entries": [{"id": "a", "stage": "report", "points": 6, "impact": True},
                {"id": "b", "stage": "detect", "points": 1, "impact": False}],
    "points": 7, "max_points": 12, "impact_rate": 0.5, "false_positives": 1,
}
EVENTS = [
    {"type": "llm_call", "phase": "hunt", "detail": {"cost_usd": 0.12, "input_tokens": 1000, "output_tokens": 200}},
    {"type": "llm_call", "phase": "triage", "detail": {"cost_usd": 0.01, "input_tokens": 100, "output_tokens": 20}},
]


def test_build_scorecard_sums_tokens_and_cost():
    sc = build_scorecard(score=SCORE, events=EVENTS, target="juice-shop",
                         pipeline_sha="abc123", wall_seconds=42.0)
    assert sc["impact_rate"] == 0.5
    assert sc["input_tokens"] == 1100
    assert sc["output_tokens"] == 220
    assert round(sc["cost_usd"], 2) == 0.13
    assert sc["false_positives"] == 1


def test_render_markdown_has_headline():
    md = render_markdown(build_scorecard(score=SCORE, events=EVENTS, target="juice-shop",
                                         pipeline_sha="abc123", wall_seconds=42.0))
    assert "impact-rate" in md.lower()
    assert "50" in md  # 50%


def test_write_scorecard_emits_both_files(tmp_path):
    sc = build_scorecard(score=SCORE, events=EVENTS, target="juice-shop",
                         pipeline_sha="abc123", wall_seconds=42.0)
    j, m = write_scorecard(sc, tmp_path, "2026-07-13")
    assert j.exists() and m.exists()
    assert json.loads(j.read_text())["impact_rate"] == 0.5
