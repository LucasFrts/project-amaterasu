"""load_env auto-derives strix's STRIX_LLM/LLM_API_KEY from DEEPSEEK_API_KEY so
strix's AI runs with no extra operator setup; explicit values are never
overridden, and the derive runs even when the .env file is absent."""
import os

from amaterasu.agent.config import load_env


def test_derives_strix_from_deepseek(monkeypatch, tmp_path):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-abc")
    monkeypatch.delenv("STRIX_LLM", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    load_env(tmp_path / "nope.env")   # missing file; derive must still run
    assert os.environ["STRIX_LLM"] == "deepseek/deepseek-v4-pro"
    assert os.environ["LLM_API_KEY"] == "sk-abc"


def test_explicit_strix_not_overridden(monkeypatch, tmp_path):
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-abc")
    monkeypatch.setenv("STRIX_LLM", "anthropic/claude-x")
    monkeypatch.setenv("LLM_API_KEY", "sk-custom")
    load_env(tmp_path / "nope.env")
    assert os.environ["STRIX_LLM"] == "anthropic/claude-x"
    assert os.environ["LLM_API_KEY"] == "sk-custom"


def test_no_deepseek_no_derive(monkeypatch, tmp_path):
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("STRIX_LLM", raising=False)
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    load_env(tmp_path / "nope.env")
    assert "STRIX_LLM" not in os.environ
    assert "LLM_API_KEY" not in os.environ
