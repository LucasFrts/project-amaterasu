"""Tests for amaterasu.agent.tui.datasource — tailing event datasource."""
from __future__ import annotations

import json
from pathlib import Path

from amaterasu.agent.tui.datasource import (
    EventSource,
    find_last_session_start_offset,
    read_new_lines,
)


def _line(obj: dict) -> str:
    return json.dumps(obj) + "\n"


def test_read_new_lines_missing_file(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    assert read_new_lines(path, 0) == ([], 0)


def test_read_new_lines_only_new_bytes(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text(
        _line({"id": "e1", "type": "recon"}) + _line({"id": "e2", "type": "triage"})
    )

    lines, new_size = read_new_lines(path, 0)
    assert lines == [
        _line({"id": "e1", "type": "recon"}),
        _line({"id": "e2", "type": "triage"}),
    ]
    assert new_size == path.stat().st_size

    with path.open("a") as f:
        f.write(_line({"id": "e3", "type": "hunt"}))

    lines2, new_size2 = read_new_lines(path, new_size)
    assert lines2 == [_line({"id": "e3", "type": "hunt"})]
    assert new_size2 == path.stat().st_size


def test_read_new_lines_leaves_partial(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    complete = _line({"id": "e1", "type": "recon"})
    partial = json.dumps({"id": "e2", "type": "triage"})  # no trailing newline
    path.write_text(complete + partial)

    lines, new_size = read_new_lines(path, 0)
    assert lines == [complete]
    assert new_size == len(complete.encode("utf-8"))

    with path.open("a") as f:
        f.write("\n")

    lines2, new_size2 = read_new_lines(path, new_size)
    assert lines2 == [partial + "\n"]
    assert new_size2 == path.stat().st_size


def test_eventsource_poll_skips_malformed(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text(
        _line({"id": "e1", "type": "recon"})
        + "not json\n"
        + _line({"id": "e2", "type": "triage"})
    )

    source = EventSource(path, from_session_start=False)
    events = source.poll()
    assert [e["id"] for e in events] == ["e1", "e2"]


def test_eventsource_from_session_start(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    path.write_text(
        _line({"id": "e1", "type": "recon"})
        + _line({"id": "e2", "type": "triage"})
        + _line({"id": "e3", "type": "session_start", "detail": {}})
        + _line({"id": "e4", "type": "hunt"})
        + _line({"id": "e5", "type": "validate"})
    )

    source = EventSource(path, from_session_start=True)
    events = source.poll()
    assert [e["id"] for e in events] == ["e3", "e4", "e5"]

    source.reset_full()
    events_full = source.poll()
    assert [e["id"] for e in events_full] == ["e1", "e2", "e3", "e4", "e5"]


def test_load_state_absent(tmp_path: Path) -> None:
    path = tmp_path / "events.jsonl"
    source = EventSource(path, from_session_start=False)
    assert source.load_state(tmp_path / "nonexistent-apex") == {}
    assert source.load_host_states(tmp_path / "nonexistent-apex") == []


def test_load_host_states_realistic_dict_subdomains(tmp_path: Path) -> None:
    # Real schema (agent/orchestrator.py, agent/blackboard.py): subdomains
    # is a list of dicts with a "host" key, not bare strings.
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(
        json.dumps({"subdomains": [{"host": "api.t.com", "live": True}]})
    )
    host_dir = apex_dir / "api.t.com"
    host_dir.mkdir()
    (host_dir / "state.json").write_text(json.dumps({"phase": "hunt"}))

    path = tmp_path / "events.jsonl"
    source = EventSource(path, from_session_start=False)
    assert source.load_host_states(apex_dir) == [{"phase": "hunt"}]
