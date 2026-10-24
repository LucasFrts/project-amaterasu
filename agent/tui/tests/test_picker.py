import json
import os

import pytest

from amaterasu.agent.tui import picker as P


def _seed(tmp_path, apex, *, phase="hunt", subdomains=None, events=None):
    d = tmp_path / apex
    d.mkdir(parents=True)
    state = {"name": apex, "phase": phase, "subdomains": subdomains or []}
    (d / "state.json").write_text(json.dumps(state), encoding="utf-8")
    if events is not None:
        (d / "events.jsonl").write_text(
            "\n".join(json.dumps(e) for e in events) + ("\n" if events else ""),
            encoding="utf-8")
    return d


def test_scan_targets_empty_dir_returns_empty_list(tmp_path):
    assert P.scan_targets(tmp_path) == []


def test_scan_targets_missing_dir_returns_empty_list(tmp_path):
    assert P.scan_targets(tmp_path / "nope") == []


def test_scan_targets_lists_each_apex(tmp_path):
    _seed(tmp_path, "a.com", phase="recon",
          subdomains=[{"host": "a.com", "live": True}],
          events=[{"type": "finding", "detail": {}, "ts": "2026-10-21T01:00:00Z"}])
    _seed(tmp_path, "b.com", phase="hunt", subdomains=[])
    rows = P.scan_targets(tmp_path)
    assert {r["apex"] for r in rows} == {"a.com", "b.com"}
    a = next(r for r in rows if r["apex"] == "a.com")
    assert a["phase"] == "recon"
    assert a["subdomain_count"] == 1
    assert a["finding_count"] == 1
    assert a["last_activity"] == "2026-10-21T01:00:00Z"


def test_scan_targets_counts_live_and_tiers(tmp_path):
    _seed(tmp_path, "a.com", subdomains=[
        {"host": "x.a.com", "live": True, "tier": "core"},
        {"host": "y.a.com", "live": True, "tier": "core"},
        {"host": "z.a.com", "live": False, "tier": "wide"},
    ])
    a = P.scan_targets(tmp_path)[0]
    assert a["subdomain_count"] == 3
    assert a["live_count"] == 2
    assert a["tier_counts"] == {"core": 2, "wide": 1}


def test_scan_targets_skips_dir_without_state_json(tmp_path):
    (tmp_path / "not-a-target").mkdir()
    assert P.scan_targets(tmp_path) == []


def test_scan_targets_skips_corrupt_state_json(tmp_path):
    d = tmp_path / "broken.com"
    d.mkdir()
    (d / "state.json").write_text("{not json", encoding="utf-8")
    assert P.scan_targets(tmp_path) == []


def test_scan_targets_ignores_malformed_subdomain_entries(tmp_path):
    _seed(tmp_path, "a.com", subdomains=["junk", None, {"host": "ok", "live": True}])
    a = P.scan_targets(tmp_path)[0]
    assert a["subdomain_count"] == 1 and a["live_count"] == 1


def test_scan_targets_absent_subdomains_key_is_not_fabricated_as_zero(tmp_path):
    """Findings 2/3: an absent `subdomains` key (recon never ran) must not
    collapse to a measured `0` via the old `state.get("subdomains") or []`
    -- that fabricated the exact "0 hosts mapeados" vs "sem medição de
    hosts" conflation `brief.build_brief` exists to avoid, on the row this
    module itself hands it. `_seed`'s own default (`subdomains or []`)
    always writes a present `[]`, so this writes `state.json` directly to
    exercise the truly-absent-key case `_seed` cannot produce."""
    d = tmp_path / "unscanned.com"
    d.mkdir()
    (d / "state.json").write_text(
        json.dumps({"name": "unscanned.com", "phase": "recon"}), encoding="utf-8")
    row = P.scan_targets(tmp_path)[0]
    assert row["subdomain_count"] is None
    assert row["live_count"] is None


def test_scan_targets_present_empty_subdomains_is_a_real_measured_zero(tmp_path):
    """The flip side: a PRESENT but empty `subdomains` list (recon ran,
    found nothing) is a real measurement and must stay `0`, not `None`."""
    _seed(tmp_path, "scanned-empty.com", subdomains=[])
    row = P.scan_targets(tmp_path)[0]
    assert row["subdomain_count"] == 0
    assert row["live_count"] == 0


def test_scan_targets_row_carries_spawn_anchor(tmp_path):
    """Finding 1: every row `scan_targets` returns must carry a usable
    spawn-time anchor so a bulk Home-screen caller gets it for free from
    the same scan, without a separate per-row `spawn_anchor(apex_dir)`
    call to remember."""
    from amaterasu.agent import runlock

    d = _seed(tmp_path, "a.com", subdomains=[])
    pid_path = runlock.path(d)
    pid_path.write_text("12345", encoding="utf-8")
    now = 1_793_000_000.0
    os.utime(pid_path, (now - 5.0, now - 5.0))

    row = P.scan_targets(tmp_path)[0]
    assert row["spawn_anchor"] == pytest.approx(now - 5.0, abs=1.0)


def test_format_row_is_a_tuple_with_a_styled_mode_badge():
    row = {"apex": "a.com", "phase": "hunt", "subdomain_count": 3, "live_count": 2,
           "tier_counts": {"core": 3}, "finding_count": 1,
           "last_activity": "2026-10-21T00:00:00Z"}
    formatted = P.format_row(row)
    assert formatted[0] == "a.com"
    assert all(isinstance(c, str) for i, c in enumerate(formatted) if i != 1)
    assert formatted[1].plain == "live"


def test_format_row_subdomain_cell_shows_live_and_tier_breakdown():
    cell = P.format_row({"apex": "a", "subdomain_count": 3, "live_count": 2,
                         "tier_counts": {"core": 2, "wide": 1}})[3]
    assert cell.startswith("3 (2 live")
    assert "core:2" in cell and "wide:1" in cell


def test_format_row_zero_subdomains_is_plain_zero():
    assert P.format_row({"apex": "a", "subdomain_count": 0})[3] == "0"


def test_launch_argv_for():
    argv = P.launch_argv_for("a.com")
    assert argv[:2] == ["python3", "-m"]
    assert "amaterasu.agent.orchestrator" in argv
    assert "a.com" in argv
    assert "--egress" not in argv


def test_format_row_badges_sandbox_apex_in_mode_column():
    row = {"apex": "juiceshop", "phase": "hunt", "subdomain_count": 0}
    cell = P.format_row(row)[1]
    assert cell.plain.strip() == "SANDBOX"
    assert cell.style == "bold white on red3"


def test_format_row_leaves_real_apex_as_live():
    row = {"apex": "acme.com", "phase": "hunt", "subdomain_count": 0}
    assert P.format_row(row)[0] == "acme.com"
    assert P.format_row(row)[1].plain == "live"


def test_is_sandbox_apex_matches_known_markers():
    assert P.is_sandbox_apex("juiceshop")
    assert P.is_sandbox_apex("juice-shop.local")
    assert P.is_sandbox_apex("JuiceShop")
    assert not P.is_sandbox_apex("acme.com")


def test_launch_argv_for_sandbox_apex_forces_egress_off():
    argv = P.launch_argv_for("juiceshop")
    assert argv[argv.index("--egress") + 1] == "off"
    assert "--scope" in argv


# ---------------------------------------------------------------------------
# is_sandbox_apex must be anchored, not a bare substring match (Finding 8):
# a live apex that merely CONTAINS "localhost"/"127.0.0.1" as a sub-label of
# an unrelated domain must never be treated as the sandbox benchmark itself —
# that would silently hand it `--egress off` (BARE real IP) against a live
# third-party target. Fails on the old `marker in name` substring check.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("live_apex", [
    "api.localhost.acme.com",
    "LOCALHOST.corp.net",
    "my-localhost-tools.com",
    "127.0.0.1.nip.io",
])
def test_is_sandbox_apex_rejects_localhost_substring_on_live_domains(live_apex):
    assert not P.is_sandbox_apex(live_apex)


def test_is_sandbox_apex_matches_localhost_suffix_form():
    assert P.is_sandbox_apex("localhost")
    assert P.is_sandbox_apex("foo.localhost")
    assert P.is_sandbox_apex("127.0.0.1")


def test_launch_argv_for_targets_dir_override(tmp_path):
    """The injected `targets_dir` must be the one `--scope` is built from —
    not a second, silent read of `config.TARGETS_DIR`."""
    argv = P.launch_argv_for("a.com", targets_dir=tmp_path)
    i = argv.index("--scope")
    assert argv[i + 1] == str(tmp_path / "a.com")


def test_launch_argv_for_egress_override():
    argv = P.launch_argv_for("acme.com", egress="direct")
    assert argv[argv.index("--egress") + 1] == "direct"
