"""I2: --mock must force egress='off' so no real network probe is made."""
from __future__ import annotations

import sys
from pathlib import Path


def test_main_mock_passes_egress_off(tmp_path, monkeypatch):
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.acme.com\n")

    captured = {}

    def fake_run(apex, *, egress, **kw):
        captured["egress"] = egress
        # Return a minimal Apex-like object so main() can proceed past run()
        class _FakeApex:
            dir = tmp_path
            state = {"phase": "done", "confirmed": [], "subdomains": []}
            def subdomain(self, h):
                return type("S", (), {"state": {}})()
        return _FakeApex()

    import amaterasu.agent.orchestrator as orch
    monkeypatch.setattr(orch, "run", fake_run)

    ret = orch.main([
        "acme.com",
        "--scope", str(scope_file),
        "--mock",
        "--out-dir", str(tmp_path),
    ])

    assert captured.get("egress") == "off", (
        f"--mock should force egress='off', got {captured.get('egress')!r}"
    )


def test_main_mock_ignores_hybrid_default(tmp_path, monkeypatch):
    """With --provider now defaulting to 'hybrid', a --mock run must still take the
    FakeProvider branch and NEVER construct a real provider (which would reach for
    ollama/DeepSeek). Pins the mock+hybrid-default Review Focus item."""
    scope_file = tmp_path / "scope.txt"
    scope_file.write_text("*.acme.com\n")

    def boom(*a, **k):
        raise AssertionError("_make_provider must not be called under --mock")

    def fake_run(apex, *, egress, **kw):
        class _FakeApex:
            dir = tmp_path
            state = {"phase": "done", "confirmed": [], "subdomains": []}
            def subdomain(self, h):
                return type("S", (), {"state": {}})()
        return _FakeApex()

    import amaterasu.agent.orchestrator as orch
    monkeypatch.setattr(orch, "_make_provider", boom)
    monkeypatch.setattr(orch, "run", fake_run)

    ret = orch.main([
        "acme.com",
        "--scope", str(scope_file),
        "--mock",            # no --provider -> default 'hybrid'
        "--out-dir", str(tmp_path),
    ])
    assert ret == 0
