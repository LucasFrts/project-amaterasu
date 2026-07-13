import os
import pytest
from amaterasu.agent.targeturl import target_url


def test_default_is_https_host(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    assert target_url("example.com") == "https://example.com"


def test_env_override(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert target_url("localhost") == "http://localhost:3000"


def test_explicit_base_wins_over_env(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert target_url("x", base="http://127.0.0.1:8080") == "http://127.0.0.1:8080"
