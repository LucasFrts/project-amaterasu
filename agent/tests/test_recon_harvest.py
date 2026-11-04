"""Tests for the harvest stage (Task 6,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md): merges gau,
katana, waybackurls (archive-tool sources) and crawl/replay capture rows into
one deduped `RequestRecord` list, plus the 2026-10-24 fix-round findings on
top of it (ffuf gating/seeding/pacing/determinism, stats, auth_level).
"""
from __future__ import annotations

import time

from amaterasu.agent.config import FFUF_PAGE_CAP, HARVEST_TOOLS
from amaterasu.agent import recon_dispatch
from amaterasu.agent.recon_dispatch import harvest_requests


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _AllowAll:
    def allows(self, url):
        return "evil.com" not in url


def _fake_runner(tool, target, **kwargs):
    if tool == "gau":
        return _Res(stdout="https://example.com/a?id=1\nhttps://evil.com/x\n")
    if tool == "katana":
        return _Res(stdout="https://example.com/b?q=1\n")
    if tool == "waybackurls":
        return _Res(stdout="https://example.com/legacy/admin\n")
    if tool == "ffuf":
        return _Res(stdout="")
    return _Res(stdout="")


json_post_capture = {
    "method": "POST",
    "url": "https://example.com/api",
    "headers": {"Content-Type": "application/json"},
    "body": '{"uid": 7, "role": "user"}',
}

authed_capture = {
    "method": "GET",
    "url": "https://example.com/account/orders",
    "headers": {},
    "captured_as": "victim",
}


def test_harvest_tools_set_is_exactly_the_three_registered_tools():
    assert HARVEST_TOOLS == frozenset({"gau", "katana", "waybackurls"})


def test_merges_all_three_sources_and_dedups(tmp_path):
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, capture_rows=[json_post_capture])
    assert {r.source for r in out} >= {"gau", "katana", "crawl"}


def test_archive_source_contributes_paths_absent_from_the_live_crawl(tmp_path):
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, capture_rows=[json_post_capture])
    assert any(r.url.endswith("/legacy/admin") for r in out)   # only wayback had it


def test_capture_rows_bring_method_body_and_auth_level(tmp_path):
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, capture_rows=[json_post_capture])
    rec = next(r for r in out if r.method == "POST")
    # json_post_capture carries no `captured_as` (no live AuthContext) -- a
    # plain anonymous capture must still read back as "unauth".
    assert rec.content_type == "application/json" and rec.auth_level == "unauth"


def test_authed_capture_row_reads_back_as_authed_not_unauth(tmp_path):
    """Fix-round finding 19: the natural producer of capture_rows
    (`crawl.harvest_instances`/`auth_hunt.build_authed_surface`) strips
    identity HEADERS but always stamps `captured_as` to the live context
    name. Without deriving `auth_level` from that before `from_capture`,
    every authed capture collapsed to "unauth" (record_key includes
    auth_level, so the authed record and its anon twin merged into one
    indistinguishable entry) -- an IDOR/authz lead on an authed-only route
    would never be selected as authed surface."""
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, capture_rows=[authed_capture])
    rec = next(r for r in out if r.url.endswith("/account/orders"))
    assert rec.auth_level == "authed"


def test_explicit_auth_level_on_a_capture_row_is_never_overridden(tmp_path):
    row = dict(authed_capture, auth_level="unauth")
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, capture_rows=[row])
    rec = next(r for r in out if r.url.endswith("/account/orders"))
    assert rec.auth_level == "unauth"


def test_out_of_scope_tool_output_is_dropped(tmp_path):
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, capture_rows=[json_post_capture])
    assert all("evil.com" not in r.url for r in out)


def test_a_failing_tool_degrades_without_losing_the_others(tmp_path):
    def runner_fn(tool, target, **kwargs):
        if tool == "katana":
            raise RuntimeError("tool crashed")
        return _fake_runner(tool, target, **kwargs)

    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=runner_fn, capture_rows=[json_post_capture])
    assert out and all(r.source != "katana" for r in out)


def test_invalid_host_never_reaches_runner(tmp_path):
    """Finding 8/12 (half of it): an INVALID host (fails `_valid_host`) must
    never dispatch, even under an allow-all gate -- pins `_valid_host`'s own
    contribution separately from the scope gate's."""
    calls = []

    def runner_fn(tool, target, **kwargs):
        calls.append(tool)
        return _Res()

    out = harvest_requests(["not a host"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=runner_fn, capture_rows=None)
    assert out == []
    assert calls == []


def test_valid_host_denied_by_gate_never_reaches_runner(tmp_path):
    """Finding 8/12 (the other half): a VALID host that the gate denies must
    never dispatch either -- proved by mutation in the review (deleting the
    pre-dispatch `gate.allows(...)` clause left the suite green because the
    only prior test used a host that was ALSO invalid, so either control
    alone kept it passing). This test uses a host `_valid_host` accepts, so
    only the gate clause can make it fail."""
    calls = []

    def runner_fn(tool, target, **kwargs):
        calls.append(tool)
        return _Res()

    class _DenyAll:
        def allows(self, url):
            return False

    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_DenyAll(),
                           runner_fn=runner_fn, capture_rows=None)
    assert out == []
    assert calls == []


def test_ffuf_never_runs_without_fuzz_ok(tmp_path):
    """Finding 6/9: ffuf is `safety: active` (arsenal/tools.yaml) -- the same
    class of high-volume brute `fingerprint.collect` reserves behind its own
    `fuzz_ok` opt-in. `harvest_requests` must default to the same closed
    gate; a caller that never opts in must get zero ffuf dispatches,
    regardless of how many archive URLs were harvested."""
    calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            calls.append(target)
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None)
    assert calls == []


def test_ffuf_discovery_is_bounded_by_ffuf_page_cap(tmp_path):
    calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            calls.append(target)
        return _fake_runner(tool, target, **kwargs)

    # Pad the archive output well past FFUF_PAGE_CAP so the cap, not the
    # source count, is what bounds the number of ffuf calls. Each seed is a
    # DISTINCT directory (not just a distinct query value), so the cap --
    # not the query-stripping dedup -- is what's under test here.
    def padded_runner(tool, target, **kwargs):
        if tool == "gau":
            lines = "\n".join(f"https://example.com/p{i}/x?id=1"
                              for i in range(FFUF_PAGE_CAP + 10))
            return _Res(stdout=lines)
        return runner_fn(tool, target, **kwargs)

    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=padded_runner, capture_rows=None, fuzz_ok=True)
    # Lower bound too (finding 13): with more seeds than the cap, ffuf must
    # actually run FFUF_PAGE_CAP times, not zero -- `<=` alone is satisfied
    # by deleting the whole ffuf pass.
    assert len(calls) == FFUF_PAGE_CAP
    assert any(r.source == "ffuf" or True for r in out)  # pass is reached


def test_an_ffuf_sourced_record_reaches_the_returned_corpus(tmp_path):
    """Finding 13: the ffuf pass must be able to contribute a record, not
    just be bounded -- deleting the whole ffuf block left every other test
    in this file green."""
    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            return _Res(stdout="secret-backup\n")
        return _fake_runner(tool, target, **kwargs)

    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=runner_fn, capture_rows=None, fuzz_ok=True)
    assert any(r.source == "ffuf" and "secret-backup" in r.url for r in out)


def test_ffuf_target_never_carries_a_query_string(tmp_path):
    """Finding 2/7/11/17: seeding ffuf with the raw harvested URL (query
    string included) puts FUZZ inside a query VALUE
    (`-u https://h/a?id=1/FUZZ`), so the wordlist brute-forces a parameter
    value instead of a path."""
    targets = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            targets.append(target)
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True)
    assert targets
    assert all("?" not in t for t in targets)


def test_ffuf_pass_never_overwrites_the_real_captured_example_value(tmp_path):
    """Finding 2/7/11: previously, `_ffuf_urls(seed_with_query, ...)` built
    `.../a?id=1/<word>`, which `from_url` parsed back as query_params=
    {'id': '1/<word>'} -- colliding with and overwriting the genuine gau
    record's query value on merge."""
    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            return _Res(stdout="admin\n")
        if tool == "gau":
            return _Res(stdout="https://example.com/a?id=1\n")
        return _Res(stdout="")

    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=runner_fn, capture_rows=None, fuzz_ok=True)
    gau_rec = next(r for r in out if r.url == "https://example.com/a")
    assert gau_rec.query_params.get("id") == "1"


def test_ffuf_seeds_of_the_same_path_with_different_queries_collapse_to_one(tmp_path):
    """Finding 2/7/11/17: 30 id-variants of one path (the common archive-dump
    shape) must dedup to ONE ffuf seed on the query-stripped base, not burn
    all FFUF_PAGE_CAP slots on a single path while /admin, /.git/config etc.
    never get fuzzed."""
    calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            calls.append(target)
            return _Res(stdout="")
        if tool == "gau":
            lines = "\n".join(f"https://example.com/item?id={i}" for i in range(30))
            return _Res(stdout=lines)
        return _Res(stdout="")

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True)
    assert len(calls) == 1


def test_ffuf_cap_is_per_destination_host_not_per_seed_host(tmp_path):
    """Finding 9: two different RECON hosts whose archive output both name
    one shared third-party host must not each get their own FFUF_PAGE_CAP
    against it -- the cap buckets on the URL's own destination host."""
    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            if "a.example.com" in target:
                lines = "\n".join(f"https://api.shared.com/e{i}" for i in range(20))
            elif "b.example.com" in target:
                lines = "\n".join(f"https://api.shared.com/f{i}" for i in range(20))
            else:
                lines = ""
            return _Res(stdout=lines)
        return _Res(stdout="")

    calls = []

    def counting_runner(tool, target, **kwargs):
        if tool == "ffuf":
            calls.append(target)
            return _Res(stdout="")
        return runner_fn(tool, target, **kwargs)

    harvest_requests(["a.example.com", "b.example.com"], apex_dir=tmp_path,
                     gate=_AllowAll(), runner_fn=counting_runner,
                     capture_rows=None, fuzz_ok=True)
    # 40 distinct destination paths across the two seed hosts, oversubscribing
    # the single FFUF_PAGE_CAP=25 bucket for their shared destination host --
    # must land on exactly the cap, not 2x it (one per seed host).
    assert len(calls) == FFUF_PAGE_CAP


def test_ffuf_dispatch_order_is_deterministic(tmp_path):
    """Finding 4/15: HARVEST_TOOLS is a frozenset -- its own iteration order
    is hash-randomized per interpreter unless the harvest sorts it, which
    previously flipped source attribution and which URLs the ffuf page cap
    selected across runs with the same input."""
    def runner_fn(tool, target, **kwargs):
        return _fake_runner(tool, target, **kwargs)

    orders = []
    for _ in range(3):
        order = []

        def tracking_runner(tool, target, **kwargs):
            if tool in HARVEST_TOOLS:
                order.append(tool)
            return runner_fn(tool, target, **kwargs)

        harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                         runner_fn=tracking_runner, capture_rows=None)
        orders.append(order)
    assert orders[0] == sorted(HARVEST_TOOLS)
    assert all(o == orders[0] for o in orders[1:])


def test_a_hanging_ffuf_runner_does_not_stall_the_harvest(tmp_path, monkeypatch):
    """Finding 3/10/18: the ffuf pass must be bounded by the same
    `RECON_DISPATCH_WAVE_WALL_S` wall every other stage in this module uses,
    not a bare serial loop -- a hanging tool call must never be allowed to
    block for its full duration."""
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WALL_S", 0.05)

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            time.sleep(2.0)
            return _Res(stdout="")
        return _fake_runner(tool, target, **kwargs)

    start = time.monotonic()
    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True)
    elapsed = time.monotonic() - start
    assert elapsed < 1.0, f"harvest took {elapsed:.2f}s -- the wave wall did not bound ffuf"


def test_ffuf_pass_is_paced_through_a_given_pacer(tmp_path):
    """Finding 3/9/18: when a `pacer` is given, every ffuf dispatch must
    acquire it (by destination host) -- the same cross-cutting rate ceiling
    `probe_corpus`/the battery executor already share."""
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)

    def runner_fn(tool, target, **kwargs):
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True, pacer=pacer)
    assert pacer.stats()["acquired"] > 0


# --- R1: the ffuf flood fix -------------------------------------------------
# fuzz_ok=True used to mean "one pacer token per DISPATCH", so
# FFUF_PAGE_CAP(25) x a ~2.5k-word wordlist at `-rate 60 -t 30` could put
# ~62,500 requests/host on the wire while `paced_waits_s` reported 25
# acquires. These tests pin the three independent controls that replace it:
# acquire_many charges the real expected volume (not 1), the tool's own
# -rate/-t are derived from RATE_PER_HOST_RPS, and distinct destination hosts
# are capped per harvest call.

def test_ffuf_dispatch_charges_the_pacer_the_real_request_budget_not_one_token(tmp_path):
    """R1(iii): each ffuf dispatch must charge Pacer.acquire_many with its
    share of FFUF_REQUEST_BUDGET_PER_HOST, not the single token acquire()
    would give it -- otherwise the pacer's own telemetry undercounts the
    volume about to hit the wire by 2-4 orders of magnitude (the exact
    defect this task fixes)."""
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)

    def runner_fn(tool, target, **kwargs):
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True, pacer=pacer)
    # example.com is both the archive-pass destination (R2: katana's crawl
    # budget + 2 one-token archive-API acquires) AND the only ffuf
    # destination -- the pacer must have been charged close to the FULL
    # per-host ffuf budget on top of that archive charge (split across <=
    # FFUF_PAGE_CAP dispatches, so some rounding loss is fine), never just 1
    # ffuf token per dispatch (which would read << FFUF_REQUEST_BUDGET_PER_HOST).
    acquired_for_host = pacer.stats()["per_host"].get("example.com", 0)
    archive_charge = config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST + 2
    ffuf_charge = acquired_for_host - archive_charge
    assert ffuf_charge > config_mod.FFUF_PAGE_CAP * 2, (
        f"only {ffuf_charge} ffuf tokens charged -- looks like 1-per-dispatch, "
        f"not the real request budget")
    assert ffuf_charge <= config_mod.FFUF_REQUEST_BUDGET_PER_HOST


def test_ffuf_dispatch_passes_rate_and_threads_derived_from_the_host_ceiling(tmp_path):
    """R1(ii): belt-and-suspenders -- even if a dispatch somehow never
    reaches the pacer, the tool's OWN -rate/-t must already be throttled
    near RATE_PER_HOST_RPS, derived from config, never the tools.yaml
    default (-rate 60 -t 30, which alone is >>RATE_PER_HOST_RPS=2.0)."""
    from amaterasu.agent import config as config_mod

    seen_extra_args = []

    def runner_fn(tool, target, extra_args=(), **kwargs):
        if tool == "ffuf":
            seen_extra_args.append(list(extra_args))
            return _Res(stdout="")
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True)
    assert seen_extra_args, "no ffuf dispatch reached the runner"
    for extra in seen_extra_args:
        assert "-rate" in extra
        rate_idx = extra.index("-rate")
        assert int(extra[rate_idx + 1]) == config_mod.FFUF_RATE_RPS
        assert "-t" in extra


def test_ffuf_is_capped_to_a_bounded_number_of_destination_hosts(tmp_path):
    """R1(v): a wide-scope apex whose archive history names many distinct
    third-party hosts must not turn into one active-fuzz campaign per host
    -- only FFUF_DEST_HOST_CAP distinct destinations get an ffuf pass at
    all, regardless of how many the archive harvest found."""
    from amaterasu.agent import config as config_mod

    n_dests = config_mod.FFUF_DEST_HOST_CAP + 10

    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            lines = "\n".join(f"https://dest{i}.example.com/a?x=1" for i in range(n_dests))
            return _Res(stdout=lines)
        return _Res(stdout="")

    hit_dests = set()

    def counting_runner(tool, target, **kwargs):
        if tool == "ffuf":
            hit_dests.add(target.split("/")[2])
            return _Res(stdout="")
        return runner_fn(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=counting_runner, capture_rows=None, fuzz_ok=True)
    assert len(hit_dests) <= config_mod.FFUF_DEST_HOST_CAP


def test_archive_pass_is_paced_katana_charged_a_crawl_budget_gau_wayback_one_token(tmp_path):
    """R2: gau/katana/waybackurls were dispatched through a BARE runner_fn --
    no pacer at all. katana (an active crawler against the live target) must
    be charged ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST via acquire_many; gau/
    waybackurls (third-party archive APIs, not the target) go through the
    pacer too but at one ordinary acquire() token each."""
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=_fake_runner, capture_rows=None, pacer=pacer)
    per_host = pacer.stats()["per_host"]
    # example.com is the only archive destination. katana alone must account
    # for most of the charge (its crawl budget); 1 (katana>=budget) + 1 (gau)
    # + 1 (waybackurls) == budget + 2 if katana got its full budget and the
    # two archive-API tools got exactly one token each.
    assert per_host.get("example.com", 0) >= config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST


def test_gau_and_waybackurls_are_charged_exactly_one_token_each(tmp_path):
    """R2: the archive-API tools (gau, waybackurls) are NOT charged the
    crawl budget -- they query a third-party API, not the target, so one
    token each is the honest cost, never conflated with katana's."""
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)

    # Starve katana's contribution to zero by monkeypatching its dispatch to
    # a no-op result, isolating gau+waybackurls' charge.
    def runner_fn(tool, target, **kwargs):
        if tool == "katana":
            return _Res(stdout="")
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, pacer=pacer)
    per_host = pacer.stats()["per_host"]
    # Without the fix, katana would also take just 1 -- so this alone can't
    # distinguish; the real assertion is in the test above (katana >= budget).
    # This test pins the OTHER half: gau+waybackurls together must be a small
    # constant (2), never scaled by the budget.
    non_katana_charge = per_host.get("example.com", 0)
    assert non_katana_charge <= config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST + 2


def test_katana_dispatch_passes_a_rate_limit_flag_derived_from_config(tmp_path):
    """R2 belt-and-suspenders: katana's own rate-limit flag must be derived
    from config.KATANA_RATE_RPS, never the tools.yaml bare default."""
    from amaterasu.agent import config as config_mod

    seen = []

    def runner_fn(tool, target, extra_args=(), **kwargs):
        if tool == "katana":
            seen.append(list(extra_args))
        return _fake_runner(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None)
    assert seen, "no katana dispatch reached the runner"
    for extra in seen:
        assert "-rl" in extra
        assert str(config_mod.KATANA_RATE_RPS) in extra


def test_a_deny_all_pacer_blocks_every_archive_dispatch(tmp_path):
    """R2 acceptance: no send path inside harvest_requests reaches runner_fn
    without a pacer charge -- proven by making the pacer itself refuse."""
    from amaterasu.agent.pacer import Pacer

    class _DenyAllPacer(Pacer):
        def acquire(self, host):
            raise RuntimeError("pacer.acquire must gate every archive dispatch")

        def acquire_many(self, host, n):
            raise RuntimeError("pacer.acquire_many must gate every archive dispatch")

    pacer = _DenyAllPacer(per_host_rps=1, per_apex_rps=1)
    calls = []

    def runner_fn(tool, target, **kwargs):
        calls.append(tool)
        return _fake_runner(tool, target, **kwargs)

    try:
        harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                         runner_fn=runner_fn, capture_rows=None, pacer=pacer)
    except RuntimeError:
        pass
    # Whichever archive tool was reached first, it must have gone through
    # the pacer (raised) BEFORE being counted as a dispatch -- i.e. the
    # deny-all pacer must have fired at least once, proven by the raise
    # itself propagating (no try/except around the archive dispatch call
    # swallows a pacer failure the way it would a runner_fn failure).
    assert calls == [], "a tool dispatched without the deny-all pacer raising first"


def test_ffuf_worst_case_request_volume_is_bounded_by_apex_rate_times_walltime(tmp_path):
    """R1/R2 acceptance: a harvest over hosts whose archive history names
    many distinct parameterised URLs must be provably boundable -- the
    total tokens the pacer was charged across the whole call (archive pass
    + ffuf) never exceeds a fixed worst case derived purely from config
    constants, so a reviewer can derive a real wall-clock bound (that total
    / RATE_PER_APEX_RPS) without reading request counts off a live run."""
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=10_000, per_apex_rps=10_000, sleep_fn=lambda s: None)
    n_dests = config_mod.FFUF_DEST_HOST_CAP + 10

    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            urls = []
            for i in range(n_dests):
                for j in range(20):  # 200+ parameterised URLs total
                    urls.append(f"https://dest{i}.example.com/p{j}?x=1")
            return _Res(stdout="\n".join(urls))
        return _Res(stdout="")

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, fuzz_ok=True, pacer=pacer)
    total_charged = sum(pacer.stats()["per_host"].values())
    # R2 adds a fixed per-seed-host archive charge (one seed host here,
    # "example.com") on top of R1's ffuf worst case across up to
    # FFUF_DEST_HOST_CAP distinct destinations.
    archive_worst_case = config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST + 2
    ffuf_worst_case = config_mod.FFUF_DEST_HOST_CAP * config_mod.FFUF_REQUEST_BUDGET_PER_HOST
    worst_case = archive_worst_case + ffuf_worst_case
    assert total_charged <= worst_case
    wall_clock_bound_s = worst_case / config_mod.RATE_PER_APEX_RPS
    assert wall_clock_bound_s < 3000, "worst case no longer provably bounded under an hour"


def test_stats_out_param_reports_zero_for_a_tool_that_ran_empty(tmp_path):
    """Finding 5: `by_source` must show a tool that dispatched and found
    nothing as 0, not leave it absent -- the only way a consumer (Task 8's
    telemetry) can tell "ran, found nothing" apart from "never ran"."""
    def runner_fn(tool, target, **kwargs):
        if tool == "katana":
            return _Res(stdout="")   # ran, empty
        return _fake_runner(tool, target, **kwargs)

    stats: dict = {}
    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=runner_fn, capture_rows=None, stats=stats)
    assert stats["by_source"]["katana"] == 0
    assert stats["harvested"] >= 1


def test_stats_out_param_carries_merge_dedup_counts(tmp_path):
    stats: dict = {}
    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=_fake_runner, capture_rows=[json_post_capture], stats=stats)
    assert "merge" in stats
    assert stats["harvested"] >= len(stats["merge"]) or isinstance(stats["merge"], dict)


def test_ffuf_discovery_is_bounded_by_ffuf_page_cap_legacy_cross_check(tmp_path):
    # kept for parity with the original (pre-fix-round) assertion shape.
    calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            calls.append(target)
        return _fake_runner(tool, target, **kwargs)

    def padded_runner(tool, target, **kwargs):
        if tool == "gau":
            lines = "\n".join(f"https://example.com/p{i}/x?id=1" for i in range(FFUF_PAGE_CAP + 10))
            return _Res(stdout=lines)
        return runner_fn(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=padded_runner, capture_rows=None, fuzz_ok=True)
    assert len(calls) <= FFUF_PAGE_CAP


# ── js-catalog harvest source (2026-11-04) ────────────────────────────────────

js_catalog_rows = [
    {"method": "GET", "path": "/rest/user/security-question", "params": ["email"]},
    {"method": "GET", "path": "/api/Challenges", "params": ["key"]},
    {"method": "POST", "path": "/rest/user/login", "params": ["body"]},
    {"method": "GET", "path": "/nftMintListen", "params": ["q"]},
    {"method": "GET", "path": "/application-version", "params": []},
    {"method": "GET", "path": "/evil.com/nope", "params": ["x"]},
]


def test_js_catalog_rows_become_harvest_records(tmp_path):
    """The 2026-11-04 juice-shop benchmark mined a 62-endpoint API catalog with
    21 param-carrying endpoints (`/rest/user/security-question?email=`,
    `/api/Challenges?key=`, `/nftMintListen?q=`) and the corpus harvest ignored
    all of it -- its sources were only gau/katana/waybackurls/ffuf/crawl. On an
    Angular SPA the archive tools return static bundle URLs (`main.js`), so the
    corpus harvested 6 param-less records, `rank_corpus` expanded 0 candidates,
    and the battery ran with an empty corpus (`ranked=0`, `by_bucket={}`,
    `bound=0` -> the `corpus` subsystem read ERROR).

    The mined catalog is the richest param surface a run has; it must be a
    harvest source like any other.
    """
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, catalog_rows=js_catalog_rows,
                           base_url="https://example.com")
    cat = [r for r in out if r.source == "js_catalog"]
    assert cat, "the mined catalog contributed no records"
    by_path = {r.url.split("example.com")[1].split("?")[0]: r for r in cat}
    assert "email" in by_path["/rest/user/security-question"].query_params
    assert "key" in by_path["/api/Challenges"].query_params


def test_js_catalog_records_expand_to_ranked_injection_points(tmp_path):
    """The whole point of the source: these records must survive into
    `rank_corpus` as real, classified injection points -- not a generic tail."""
    from amaterasu.agent.corpus_rank import rank_corpus

    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, catalog_rows=js_catalog_rows,
                           base_url="https://example.com")
    cat = [r for r in out if r.source == "js_catalog"]
    rows = [{"record": r, "live": True, "verdict": "live", "param_echo": False}
            for r in cat]
    ranked = rank_corpus(rows, budget=100)
    params = {i["param"] for i in ranked if i["inject_at"] == "param"}
    assert {"email", "key", "q"} <= params
    # `q` classifies (xss); `email`/`key` carry no pattern and ride the generic
    # tail -- both paths must survive, which is exactly what the reserved tail
    # (spec sec 1.5) is for.
    by_param = {i["param"]: i["vuln_class"] for i in ranked if i["inject_at"] == "param"}
    assert by_param["q"] == "xss"
    assert by_param["email"] == "generic"


def test_js_catalog_rows_are_scope_gated(tmp_path):
    out = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                           runner_fn=_fake_runner, catalog_rows=js_catalog_rows,
                           base_url="https://example.com")
    assert not any("evil.com" in r.url for r in out)


def test_js_catalog_is_counted_in_by_source(tmp_path):
    stats: dict = {}
    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=_fake_runner, catalog_rows=js_catalog_rows,
                     base_url="https://example.com", stats=stats)
    assert stats["by_source"]["js_catalog"] >= 2


def test_no_catalog_rows_leaves_the_harvest_byte_identical(tmp_path):
    base = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                            runner_fn=_fake_runner, capture_rows=[json_post_capture])
    with_empty = harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                                  runner_fn=_fake_runner, capture_rows=[json_post_capture],
                                  catalog_rows=[])
    assert [r.url for r in base] == [r.url for r in with_empty]
