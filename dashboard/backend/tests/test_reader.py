import json
import re
from datetime import datetime
from pathlib import Path

from amaterasu.dashboard.backend.reader import list_targets


def _make_apex(targets_dir: Path, name: str, *, phase="hunt", confirmed=None,
               core_hosts=("a.t.com", "b.t.com"), fingerprinted=("a.t.com",)):
    apex_dir = targets_dir / name
    apex_dir.mkdir(parents=True)
    subdomains = [{"host": h, "tier": "core", "tech": []} for h in core_hosts]
    state = {"name": name, "phase": phase, "created": "2026-06-18T10:00:00Z",
             "scope": {"in": [], "out": []}, "subdomains": subdomains,
             "intel": [], "confirmed": confirmed or []}
    (apex_dir / "state.json").write_text(json.dumps(state))
    for h in core_hosts:
        host_dir = apex_dir / h
        host_dir.mkdir()
        host_state = {"host": h, "phase": "hunt", "surface": [],
                      "fingerprint": {"server": {}} if h in fingerprinted else {},
                      "suspected": [], "tested": [], "candidates": [], "confirmed": []}
        (host_dir / "state.json").write_text(json.dumps(host_state))
    return apex_dir


def test_list_targets_returns_one_row_per_apex(tmp_path):
    _make_apex(tmp_path, "snapchat.com", confirmed=[{"vuln_class": "ssrf"}])
    _make_apex(tmp_path, "other.com", core_hosts=("x.other.com",), fingerprinted=())

    rows = list_targets(tmp_path)

    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"snapchat.com", "other.com"}
    assert by_name["snapchat.com"]["confirmed_count"] == 1
    assert by_name["snapchat.com"]["core_hosts_total"] == 2
    assert by_name["snapchat.com"]["core_hosts_fingerprinted"] == 1
    assert by_name["other.com"]["core_hosts_fingerprinted"] == 0
    assert by_name["snapchat.com"]["status"] == "idle"  # no events.jsonl written
    # Verify last_run is ISO 8601 UTC string, not a float
    assert isinstance(by_name["snapchat.com"]["last_run"], str)
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", by_name["snapchat.com"]["last_run"])
    # Verify it's parseable as a datetime
    datetime.strptime(by_name["snapchat.com"]["last_run"], "%Y-%m-%dT%H:%M:%SZ")


def test_get_target_and_events(tmp_path):
    from amaterasu.dashboard.backend.reader import get_target, get_events
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "recon", "type": "session_start", "detail": {}}\n'
        '{"ts": "2026-06-18T10:01:00Z", "host": "a.t.com", "phase": "hunt", "type": "decision", "detail": {}}\n'
    )

    target = get_target(tmp_path, "snapchat.com")
    assert target["name"] == "snapchat.com"
    assert target["status"] in {"running", "crashed", "idle", "done", "token-exhausted"}

    events = get_events(tmp_path, "snapchat.com")
    assert events[0]["type"] == "decision"  # newest first
    assert len(events) == 2

    filtered = get_events(tmp_path, "snapchat.com", type="decision")
    assert len(filtered) == 1

    assert get_target(tmp_path, "no-such-apex") is None


def test_get_target_merges_per_host_state_into_subdomains(tmp_path):
    """get_target should merge per-host phase/candidates/confirmed into each
    subdomains[] entry, since those fields never exist on the apex state.json.
    Phase now derives from events.jsonl (not host state.json)."""
    from amaterasu.dashboard.backend.reader import get_target
    apex_dir = _make_apex(tmp_path, "snapchat.com", core_hosts=("a.t.com", "b.t.com"))

    # candidates/confirmed still come from per-host state.json
    host_state = json.loads((apex_dir / "a.t.com" / "state.json").read_text())
    host_state["candidates"] = [{"vuln_class": "idor"}]
    host_state["confirmed"] = [{"vuln_class": "idor", "severity": "high"}]
    (apex_dir / "a.t.com" / "state.json").write_text(json.dumps(host_state))

    # phase now comes from events; write an event for a.t.com with phase=validate
    (apex_dir / "events.jsonl").write_text(
        json.dumps({"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "a.t.com",
                    "phase": "validate", "type": "phase_change", "detail": {}}) + "\n"
    )

    # b.t.com per-host state.json is missing entirely
    (apex_dir / "b.t.com" / "state.json").unlink()

    target = get_target(tmp_path, "snapchat.com")

    by_host = {s["host"]: s for s in target["subdomains"]}
    a = by_host["a.t.com"]
    assert a["phase"] == "validate"        # derived from events
    assert a["candidates"] == [{"vuln_class": "idor"}]
    assert a["confirmed"] == [{"vuln_class": "idor", "severity": "high"}]
    # apex-level fields untouched
    assert a["tier"] == "core"

    b = by_host["b.t.com"]
    assert b["phase"] == "init"            # no events for this host → default
    assert b["candidates"] == []
    assert b["confirmed"] == []

    # top-level target.confirmed rollup remains untouched
    assert target["confirmed"] == []


def test_get_target_host_phase_comes_from_events_not_init(tmp_path):
    """Regression: per-host phase must derive from events, not the never-written
    host state.json 'phase' key (which was always missing → always 'init')."""
    from amaterasu.dashboard.backend import reader
    apex = tmp_path / "acme.com"
    apex.mkdir()
    (apex / "state.json").write_text(json.dumps({
        "name": "acme.com", "phase": "hunt",
        "subdomains": [{"host": "api.acme.com", "tier": "core", "tech": []}],
        "intel": [], "confirmed": [],
    }))
    # host has a state.json WITHOUT a phase key (reproduces the real bug)
    hdir = apex / "api.acme.com"
    hdir.mkdir()
    (hdir / "state.json").write_text(json.dumps({"host": "api.acme.com", "candidates": [], "confirmed": []}))
    (apex / "events.jsonl").write_text("\n".join([
        json.dumps({"id": "e0", "ts": "2026-06-29T00:00:00Z", "host": "api.acme.com",
                    "phase": "fingerprint", "type": "phase_change", "detail": {}}),
        json.dumps({"id": "e1", "ts": "2026-06-29T00:00:01Z", "host": "api.acme.com",
                    "phase": "hunt", "type": "decision", "detail": {}}),
    ]) + "\n")
    target = reader.get_target(tmp_path, "acme.com")
    entry = target["subdomains"][0]
    assert entry["phase"] == "hunt"         # was always "init" before the fix
    assert entry["status"] in {"running", "crashed", "idle"}   # derived, not absent


def test_list_targets_skips_malformed_state_json(tmp_path):
    """Malformed state.json should be skipped, not crash list_targets."""
    from amaterasu.dashboard.backend.reader import list_targets
    _make_apex(tmp_path, "good.com")
    # Create a malformed state.json for a different apex
    bad_apex = tmp_path / "bad.com"
    bad_apex.mkdir()
    (bad_apex / "state.json").write_text("{invalid json")
    _make_apex(tmp_path, "also-good.com")

    rows = list_targets(tmp_path)

    names = {r["name"] for r in rows}
    assert "good.com" in names
    assert "also-good.com" in names
    assert "bad.com" not in names  # malformed apex skipped


def test_get_target_returns_none_for_malformed_state_json(tmp_path):
    """get_target should return None for malformed state.json."""
    from amaterasu.dashboard.backend.reader import get_target
    bad_apex = tmp_path / "bad.com"
    bad_apex.mkdir()
    (bad_apex / "state.json").write_text("{invalid json")

    result = get_target(tmp_path, "bad.com")
    assert result is None


def test_get_target_includes_compute_status_fields(tmp_path):
    from amaterasu.dashboard.backend.reader import get_target
    _make_apex(tmp_path, "snapchat.com")
    target = get_target(tmp_path, "snapchat.com")
    assert "cap_gaps" in target
    assert "internal_pending" in target
    assert "unvalidated_candidates" in target
    assert "core_done" in target


def test_get_events_skips_malformed_lines(tmp_path):
    """get_events should skip malformed lines gracefully."""
    from amaterasu.dashboard.backend.reader import get_events
    apex_dir = _make_apex(tmp_path, "snapchat.com")
    # Write some events, with one malformed line in the middle
    (apex_dir / "events.jsonl").write_text(
        '{"ts": "2026-06-18T10:00:00Z", "host": null, "phase": "recon", "type": "session_start", "detail": {}}\n'
        '{invalid json line\n'
        '{"ts": "2026-06-18T10:01:00Z", "host": "a.t.com", "phase": "hunt", "type": "decision", "detail": {}}\n'
    )

    events = get_events(tmp_path, "snapchat.com")
    # Should have 2 valid events, malformed line skipped
    assert len(events) == 2
    assert events[0]["type"] == "decision"  # newest first
    assert events[1]["type"] == "session_start"


# ---------------------------------------------------------------------------
# Task 7: reader.get_graph
# ---------------------------------------------------------------------------

def test_get_graph_builds_from_events(tmp_path):
    import json as _json
    from amaterasu.dashboard.backend import reader
    apex = tmp_path / "x"; apex.mkdir()
    (apex / "state.json").write_text(_json.dumps({"name": "x", "subdomains": []}))
    (apex / "events.jsonl").write_text(_json.dumps(
        {"id": "e0", "parent": None, "ts": "t", "host": "api.x", "phase": "hunt",
         "type": "finding", "detail": {"vuln_class": "xss"}}) + "\n")
    g = reader.get_graph(tmp_path, "x")
    assert {n["id"] for n in g["nodes"]} >= {"target:x", "host:api.x", "e0"}


def test_get_graph_missing_apex_returns_none(tmp_path):
    from amaterasu.dashboard.backend import reader
    assert reader.get_graph(tmp_path, "nope") is None


def test_parse_consults_merges_and_orders(tmp_path):
    from amaterasu.dashboard.backend import reader
    apex_dir = tmp_path / "t.com"
    apex_dir.mkdir()
    (apex_dir / "state.json").write_text(json.dumps({"name": "t.com", "subdomains": []}))
    lines = [
        {"consult_id": "t.com-0", "ts": "2026-07-07T00:00:00Z", "host": "t.com",
         "url": "https://t.com/x", "vuln_class": "ssrf",
         "deepseek": {"advice": {"assessment": "ds"}}, "fable": {"status": "pending"}},
        {"consult_id": "t.com-0", "kind": "fable_update",
         "fable": {"advice": {"assessment": "fb"}, "status": "ok"}},
    ]
    (apex_dir / "consults.jsonl").write_text("\n".join(json.dumps(l) for l in lines) + "\n")
    pairs = reader.parse_consults(tmp_path, "t.com")
    assert len(pairs) == 1
    assert pairs[0]["deepseek"]["advice"]["assessment"] == "ds"
    assert pairs[0]["fable"]["advice"]["assessment"] == "fb"
    assert pairs[0]["fable"]["status"] == "ok"


def test_parse_consults_missing_file_is_empty(tmp_path):
    from amaterasu.dashboard.backend import reader
    (tmp_path / "t.com").mkdir()
    assert reader.parse_consults(tmp_path, "t.com") == []
