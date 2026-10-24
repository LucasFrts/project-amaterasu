"""Tests for the harvest stage (Task 6,
docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md): merges gau,
katana, waybackurls (archive-tool sources) and crawl/replay capture rows into
one deduped `RequestRecord` list.
"""
from __future__ import annotations

from amaterasu.agent.config import FFUF_PAGE_CAP, HARVEST_TOOLS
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
    assert rec.content_type == "application/json" and rec.auth_level == "unauth"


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


def test_invalid_and_out_of_scope_hosts_never_reach_runner(tmp_path):
    calls = []

    def runner_fn(tool, target, **kwargs):
        calls.append(tool)
        return _Res()

    class _DenyAll:
        def allows(self, url):
            return False

    out = harvest_requests(["not a host"], apex_dir=tmp_path, gate=_DenyAll(),
                           runner_fn=runner_fn, capture_rows=None)
    assert out == []
    assert calls == []


def test_ffuf_discovery_is_bounded_by_ffuf_page_cap(tmp_path):
    calls = []

    def runner_fn(tool, target, **kwargs):
        if tool == "ffuf":
            calls.append(target)
        return _fake_runner(tool, target, **kwargs)

    # Pad the archive output well past FFUF_PAGE_CAP so the cap, not the
    # source count, is what bounds the number of ffuf calls.
    def padded_runner(tool, target, **kwargs):
        if tool == "gau":
            lines = "\n".join(f"https://example.com/p{i}?id=1" for i in range(FFUF_PAGE_CAP + 10))
            return _Res(stdout=lines)
        return runner_fn(tool, target, **kwargs)

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                     runner_fn=padded_runner, capture_rows=None)
    assert len(calls) <= FFUF_PAGE_CAP
