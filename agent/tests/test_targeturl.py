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


def test_target_url_normalizes_schemeless_base(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "localhost:3000")
    url = target_url("localhost")
    assert url.startswith("http://localhost:3000"), url   # scheme prepended
    # and it must pass the worklist guard
    from amaterasu.agent.pivots import _looks_like_url
    assert _looks_like_url(url.rstrip("/") + "/")


def test_target_url_leaves_schemed_base_unchanged(monkeypatch):
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://localhost:3000")
    assert target_url("localhost") == "http://localhost:3000"


def test_target_url_normalizes_schemeless_explicit_base(monkeypatch):
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    url = target_url("x", base="127.0.0.1:8080")
    assert url.startswith("http://127.0.0.1:8080"), url
