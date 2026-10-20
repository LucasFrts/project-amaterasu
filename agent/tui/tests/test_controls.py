"""Tests for agent.tui.controls — thin operator-control wrappers."""
from __future__ import annotations

import pytest

from amaterasu.agent.tui.controls import pause, resume, is_paused, send_direction
from amaterasu.agent import directives


def test_pause_then_is_paused(tmp_path):
    pause(tmp_path)
    assert is_paused(tmp_path) is True
    resume(tmp_path)
    assert is_paused(tmp_path) is False


def test_send_direction_appends_wellformed(tmp_path):
    rec = send_direction(tmp_path, seed_host="example.com", vuln_class="ssrf", hint="try redirect")
    assert rec["seed_host"] == "example.com"
    assert rec["status"] == "pending"
    assert rec["source_node"] == "tui"

    pend = directives.pending(tmp_path)
    assert len(pend) == 1


def test_send_direction_requires_host(tmp_path):
    with pytest.raises(ValueError):
        send_direction(tmp_path, seed_host="")
