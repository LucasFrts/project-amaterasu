import json
from unittest.mock import patch, MagicMock

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import google_dork


def test_run_dork_skips_when_keys_absent(monkeypatch, capsys):
    monkeypatch.delenv("GOOGLE_CSE_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CSE_ID", raising=False)
    google_dork.main(["example.com"])
    out = capsys.readouterr().out
    assert out == ""   # skip, never crash


def test_run_dork_caps_query_budget(monkeypatch):
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cx")
    monkeypatch.setenv("GOOGLE_DORK_QUERY_BUDGET", "2")
    queries_run = []

    def fake_search(query, api_key, cx):
        queries_run.append(query)
        return []

    with patch.object(google_dork, "_cse_search", side_effect=fake_search):
        google_dork.main(["example.com"])
    assert len(queries_run) == 2


def test_run_dork_prints_result_urls(monkeypatch, capsys):
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cx")
    monkeypatch.setenv("GOOGLE_DORK_QUERY_BUDGET", "1")

    def fake_search(query, api_key, cx):
        return ["https://example.com/backup.sql"]

    with patch.object(google_dork, "_cse_search", side_effect=fake_search):
        google_dork.main(["example.com"])
    out = capsys.readouterr().out
    assert "https://example.com/backup.sql" in out


def test_run_dork_dedupes_urls_across_queries(monkeypatch, capsys):
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cx")
    monkeypatch.setenv("GOOGLE_DORK_QUERY_BUDGET", "2")

    def fake_search(query, api_key, cx):
        return ["https://example.com/dup"]

    with patch.object(google_dork, "_cse_search", side_effect=fake_search):
        google_dork.main(["example.com"])
    out = capsys.readouterr().out.splitlines()
    assert out == ["https://example.com/dup"]   # printed once, not twice
