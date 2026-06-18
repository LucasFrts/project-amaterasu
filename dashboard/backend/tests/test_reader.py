import json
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
