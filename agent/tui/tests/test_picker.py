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


def test_launch_argv_for():
    argv = P.launch_argv_for("a.com")
    assert argv[:2] == ["python3", "-m"]
    assert "amaterasu.agent.orchestrator" in argv
    assert "a.com" in argv
    assert "--egress" not in argv


def test_is_sandbox_apex_matches_known_markers():
    assert P.is_sandbox_apex("juiceshop")
    assert P.is_sandbox_apex("juice-shop")
    assert P.is_sandbox_apex("JuiceShop")
    assert not P.is_sandbox_apex("acme.com")


def test_launch_argv_for_sandbox_apex_forces_egress_off(tmp_path):
    """F16/F5 (Stage 5 correction round): `--egress off` must be decided
    from BOTH the apex name AND program.txt's own declared scope, never the
    name alone -- a folder named 'juiceshop' whose program.txt lists a real
    routable host must not get bare-IP egress. This test seeds a genuinely
    loopback-only program.txt so the sandbox-off path is still exercised."""
    d = tmp_path / "juiceshop"
    d.mkdir()
    (d / "program.txt").write_text("127.0.0.1\n", encoding="utf-8")
    argv = P.launch_argv_for("juiceshop", targets_dir=tmp_path)
    assert argv[argv.index("--egress") + 1] == "off"
    assert "--scope" in argv


def test_launch_argv_for_sandbox_name_without_scope_confirmation_does_not_force_off(tmp_path):
    """The gap this round closes: an apex NAMED like the sandbox allowlist
    but whose program.txt names a real routable host (or has no program.txt
    at all) must never get `--egress off` just because of its directory
    name. Fails toward the orchestrator CLI's own `--egress proxy` default
    (no flag emitted here), never toward bare IP."""
    d = tmp_path / "juiceshop"
    d.mkdir()
    (d / "program.txt").write_text("example.com\n", encoding="utf-8")
    argv = P.launch_argv_for("juiceshop", targets_dir=tmp_path)
    assert "--egress" not in argv


def test_launch_argv_for_sandbox_name_with_no_program_txt_does_not_force_off(tmp_path):
    """No program.txt at all is 'unknown scope' -- must fail closed (not
    sandbox), the same discipline `launch.py`'s own fail-closed preflight
    already applies to launchability."""
    d = tmp_path / "juiceshop"
    d.mkdir()
    argv = P.launch_argv_for("juiceshop", targets_dir=tmp_path)
    assert "--egress" not in argv


# ---------------------------------------------------------------------------
# is_sandbox_scope / is_sandbox_target -- F16/F5: egress-off sandbox-ness
# must be confirmed by program.txt's own declared hosts, not inferred from
# the directory name alone.
# ---------------------------------------------------------------------------

def test_is_sandbox_scope_true_when_every_host_is_loopback(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    (d / "program.txt").write_text("127.0.0.1\nlocalhost\n", encoding="utf-8")
    assert P.is_sandbox_scope(d)


def test_is_sandbox_scope_false_when_a_host_is_real(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    (d / "program.txt").write_text("example.com\n", encoding="utf-8")
    assert not P.is_sandbox_scope(d)


def test_is_sandbox_scope_false_when_program_txt_missing(tmp_path):
    """Fail-closed: unknown scope is never treated as sandbox-safe."""
    d = tmp_path / "x"
    d.mkdir()
    assert not P.is_sandbox_scope(d)


def test_is_sandbox_scope_false_when_program_txt_unreadable(tmp_path):
    d = tmp_path / "x"
    d.mkdir()
    assert not P.is_sandbox_scope(d, read_fn=lambda p: None)


def test_is_sandbox_target_requires_both_name_and_scope_to_agree(tmp_path):
    # Name on the allowlist, scope lists a real host -> must refuse (the
    # exact F16/F5 gap: a folder named 'juiceshop' is not proof of sandbox
    # when program.txt says otherwise).
    live_scope = tmp_path / "juiceshop"
    live_scope.mkdir()
    (live_scope / "program.txt").write_text("example.com\n", encoding="utf-8")
    assert P.is_sandbox_target("juiceshop", live_scope) is False

    # Scope is loopback-only, but the name is NOT on the allowlist -> the
    # name allowlist stays a real, narrowing second condition.
    unnamed = tmp_path / "acme-local"
    unnamed.mkdir()
    (unnamed / "program.txt").write_text("127.0.0.1\n", encoding="utf-8")
    assert P.is_sandbox_target("acme-local", unnamed) is False

    # Both agree -> sandbox.
    both_agree = tmp_path / "juiceshop4"
    both_agree.mkdir()
    (both_agree / "program.txt").write_text("127.0.0.1\n", encoding="utf-8")
    assert P.is_sandbox_target("juiceshop", both_agree) is True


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


# ---------------------------------------------------------------------------
# Task 8 survivor 4 (re-adjudicated, C6) -- the old dotted/dashed PREFIX
# rule ("juiceshop." / "juice-shop-") read `juiceshop.acme.com` AND
# `juice-shop-staging.acme.com` as sandbox, handing a LIVE third-party FQDN
# `--egress off` (bare real IP, no host VPN). The fix is an
# `ipaddress.*.is_loopback` allowlist plus the two benchmark names matched
# EXACTLY, never as a prefix.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("live_apex", [
    "juiceshop.acme.com",
    "juice-shop-staging.acme.com",
    "juice-shop.local",       # old prefix rule's own test case -- now live
])
def test_is_sandbox_apex_rejects_juiceshop_prefixed_live_fqdns(live_apex):
    assert not P.is_sandbox_apex(live_apex)


@pytest.mark.parametrize("sandbox_apex", [
    "juiceshop.localhost",
    "juiceshop",
    "juice-shop",
    "127.0.0.1",
    "::1",
])
def test_is_sandbox_apex_accepts_the_loopback_allowlist(sandbox_apex):
    assert P.is_sandbox_apex(sandbox_apex)


def test_is_sandbox_apex_rejects_a_non_loopback_ip_shaped_name():
    """`127.0.0.1.nip.io` is not a valid IPv4/IPv6 literal (5 dotted
    segments) -- `ipaddress.ip_address` must refuse it (ValueError), not
    partially parse a loopback prefix out of it."""
    assert not P.is_sandbox_apex("127.0.0.1.nip.io")


def test_launch_argv_for_targets_dir_override(tmp_path):
    """The injected `targets_dir` must be the one `--scope` is built from —
    not a second, silent read of `config.TARGETS_DIR`."""
    argv = P.launch_argv_for("a.com", targets_dir=tmp_path)
    i = argv.index("--scope")
    assert argv[i + 1] == str(tmp_path / "a.com")


def test_launch_argv_for_egress_override():
    argv = P.launch_argv_for("acme.com", egress="direct")
    assert argv[argv.index("--egress") + 1] == "direct"


# ---------------------------------------------------------------------------
# has_run_history / scan_never_run / tool_log_path -- Task 5 fix round 2
# (Findings 1/2/4/6/7/8)
# ---------------------------------------------------------------------------

def test_has_run_history_false_for_a_dir_with_neither_file(tmp_path):
    d = tmp_path / "fresh.com"
    d.mkdir()
    assert not P.has_run_history(d)


def test_has_run_history_true_for_state_json_alone(tmp_path):
    """Findings 1/4/6: `program.txt` lives in the operator's `--scope` dir,
    never in `targets/<apex>/`, so a real finished run routinely has
    `state.json` with no `program.txt` beside it. Gating attach on
    `program.txt` (the LAUNCH-safety file) made every such run unreachable."""
    d = tmp_path / "stripchat.com"
    d.mkdir()
    (d / "state.json").write_text("{}", encoding="utf-8")
    assert P.has_run_history(d)


def test_has_run_history_true_for_events_jsonl_alone(tmp_path):
    d = tmp_path / "a.com"
    d.mkdir()
    (d / "events.jsonl").write_text("", encoding="utf-8")
    assert P.has_run_history(d)


def test_scan_never_run_lists_program_txt_scaffold_with_no_state_json(tmp_path):
    d = tmp_path / "fresh.com"
    d.mkdir()
    (d / "program.txt").write_text("fresh.com\n", encoding="utf-8")
    rows = P.scan_never_run(tmp_path)
    assert [r["apex"] for r in rows] == ["fresh.com"]


def test_scan_never_run_lists_00_scope_md_scaffold(tmp_path):
    d = tmp_path / "fresh.com"
    d.mkdir()
    (d / "00-scope.md").write_text("# scope\n", encoding="utf-8")
    rows = P.scan_never_run(tmp_path)
    assert [r["apex"] for r in rows] == ["fresh.com"]


def test_scan_never_run_excludes_a_dir_that_already_has_state_json(tmp_path):
    """Finding 7's fix must never double-list an apex `scan_targets` already
    covers -- the whole point of the union is to add what `scan_targets`
    cannot see, not to duplicate what it already lists."""
    d = tmp_path / "a.com"
    d.mkdir()
    (d / "program.txt").write_text("a.com\n", encoding="utf-8")
    (d / "state.json").write_text("{}", encoding="utf-8")
    assert P.scan_never_run(tmp_path) == []


def test_scan_never_run_excludes_a_bare_dir_with_neither_marker(tmp_path):
    (tmp_path / "junk").mkdir()
    assert P.scan_never_run(tmp_path) == []


def test_scan_never_run_includes_a_torn_state_json_not_just_absent_one(tmp_path):
    """Task 8 survivor 2, re-adjudicated (C6): `scan_targets` gates on
    READABILITY (`_read_state(...) is None` -> skip) while the old
    `scan_never_run` gated on PRESENCE (`.exists()` -> skip) -- a dir whose
    `state.json` exists but is torn/corrupt satisfies neither predicate, so
    it was invisible to BOTH lists even though the directory plainly has a
    real (if now unreadable) run in it."""
    d = tmp_path / "torn.com"
    d.mkdir()
    (d / "state.json").write_text("{not json", encoding="utf-8")
    assert P.scan_targets(tmp_path) == []  # unreadable -- not in the readable list
    rows = P.scan_never_run(tmp_path)
    assert [r["apex"] for r in rows] == ["torn.com"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
def test_scan_never_run_does_not_crash_on_a_permission_denied_target_dir(tmp_path):
    good = tmp_path / "good.com"
    good.mkdir()
    (good / "program.txt").write_text("good.com\n", encoding="utf-8")
    locked = tmp_path / "locked.com"
    locked.mkdir()
    os.chmod(locked, 0o000)
    try:
        rows = P.scan_never_run(tmp_path)  # must not raise
        assert [r["apex"] for r in rows] == ["good.com"]
    finally:
        os.chmod(locked, 0o700)


@pytest.mark.skipif(os.geteuid() == 0, reason="root ignores permission bits")
def test_has_run_history_does_not_crash_on_a_permission_denied_dir(tmp_path):
    locked = tmp_path / "locked.com"
    locked.mkdir()
    os.chmod(locked, 0o000)
    try:
        assert P.has_run_history(locked) is False  # must not raise
    finally:
        os.chmod(locked, 0o700)


def test_tool_log_path_for_an_arsenal_runner_argv(tmp_path):
    argv = ["python3", "-m", "amaterasu.arsenal.runner", "run", "httpx",
            "--target", "a.com", "--scope", str(tmp_path / "a.com"), "--egress", "proxy"]
    path = P.tool_log_path(argv, ts="20260101T000000Z")
    assert path == tmp_path / "a.com" / "evidence" / "tool-httpx-20260101T000000Z.log"


def test_tool_log_path_none_for_a_hunt_argv():
    """A `hunt`/`phases` orchestrator launch writes its own `events.jsonl`
    and must not get a log path -- only an `arsenal.runner run ...` argv
    does (Finding 8 is scoped to the tool spawn, not every spawn)."""
    argv = ["python3", "-m", "amaterasu.agent.orchestrator", "a.com",
            "--scope", "/x/a.com"]
    assert P.tool_log_path(argv) is None


def test_tool_log_path_none_without_a_scope_flag():
    argv = ["python3", "-m", "amaterasu.arsenal.runner", "run", "httpx",
            "--target", "a.com"]
    assert P.tool_log_path(argv) is None
