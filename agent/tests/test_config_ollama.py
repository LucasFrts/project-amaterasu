import importlib
import os


def test_ollama_defaults_when_env_unset(monkeypatch):
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    from amaterasu.agent import config
    importlib.reload(config)
    assert config.OLLAMA_BASE_URL == "http://localhost:11434/v1"
    assert config.OLLAMA_MODEL == "qwen3.5:2b"
    assert config.OLLAMA_API_TIMEOUT == 60


def test_ollama_env_overrides(monkeypatch):
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://gpu-box:11434/v1")
    monkeypatch.setenv("OLLAMA_MODEL", "qwen3.5:14b")
    from amaterasu.agent import config
    importlib.reload(config)
    assert config.OLLAMA_BASE_URL == "http://gpu-box:11434/v1"
    assert config.OLLAMA_MODEL == "qwen3.5:14b"
    # restore defaults for any test that imports config afterward in this process
    monkeypatch.delenv("OLLAMA_BASE_URL", raising=False)
    monkeypatch.delenv("OLLAMA_MODEL", raising=False)
    importlib.reload(config)
