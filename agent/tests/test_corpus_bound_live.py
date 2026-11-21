"""Regression: the ranked request-corpus must reach the battery (and bind
templates) when a subdomain host differs from the host its URLs resolve to.

The 2026-11-20/21 juice-shop eval emitted
`ranked:132 by_bucket{xss:4,sqli:1} ... bound:0 sent:0` -- a healthy ranked
corpus that bound ZERO battery templates. Root cause: the eval's subdomain
host is `localhost`, but `--target-base` (`AMATERASU_TARGET_BASE`) resolves it
to `127.0.0.1:<port>`, so every harvested/catalog/probed URL carries host
`127.0.0.1`. `_build_corpus_items_by_host` keyed its ranked rows by the URL's
own bare host (`127.0.0.1`), while `_battery_phase` -- and the bound/sent
summation in `_emit_corpus_event_with_bound_sent` -- look the corpus up by the
subdomain's OWN host (`localhost`). The two never matched, so the whole corpus
landed under a host that was never battered and `corpus_bound` stayed 0. The
earlier `_bare_host` fix stripped the PORT but never reconciled this
name-vs-resolved-host difference.

These tests drive the REAL `_phase_battery(rs)` dispatcher end to end (the same
entry point an orchestrator run uses), not hand-built endpoint dicts.
"""
from __future__ import annotations

import json
import amaterasu.agent.orchestrator as orch
from amaterasu.agent.tests.test_battery_corpus_wiring import _apex, _FakeRunState, _Res


# A representative mined catalog: a reflecting query param (`q` -> xss bucket)
# and an id param (`id` -> sqli bucket). Both are GET query injection points,
# so neither is touched by the destructive-method refusal -- they bind iff the
# corpus actually reaches the battered subdomain.
_CATALOG = {"catalog": [
    {"method": "GET", "path": "/nftMintListen", "params": ["q"]},
    {"method": "GET", "path": "/{id}", "params": ["id"]},
]}


def _pacer():
    from amaterasu.agent import config as _cfg
    from amaterasu.agent.pacer import Pacer
    return Pacer(per_host_rps=_cfg.RATE_PER_HOST_RPS,
                 per_apex_rps=_cfg.RATE_PER_APEX_RPS, sleep_fn=lambda _s: None)


def _run_phase_battery(tmp_path, monkeypatch, *, host, target_base):
    apex, _sd = _apex(tmp_path, host=host)
    apex.state["name"] = host
    apex.save()
    if target_base is not None:
        monkeypatch.setenv("AMATERASU_TARGET_BASE", target_base)
    recon = apex.dir / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    (recon / "api_catalog.json").write_text(json.dumps(_CATALOG), encoding="utf-8")

    def runner_fn(tool, target, **kw):
        return _Res(stdout="")      # archive tools find nothing (the SPA case)

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "reflected"}

    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn)
    rs.in_scope = [host]
    orch._phase_battery(rs)
    return apex


def test_corpus_binds_when_target_base_resolves_to_a_different_host(tmp_path, monkeypatch):
    # subdomain host = localhost; --target-base resolves it to 127.0.0.1:<port>
    # (every loopback eval). The ranked corpus must still reach the localhost
    # battery and bind its xss/sqli templates.
    apex = _run_phase_battery(tmp_path, monkeypatch,
                              host="localhost", target_base="http://127.0.0.1:3005")
    stats = ((apex.subdomain("localhost").state.get("battery") or {})
             .get("scenario_stats") or {})
    assert stats.get("corpus_bound", 0) >= 1, (
        "ranked corpus never bound a template on the battered subdomain -- the "
        "per-host key carried the resolved IP, the lookup used the subdomain host")
    assert stats.get("corpus_sent", 0) >= 1


def test_build_corpus_items_keyed_by_subdomain_host(tmp_path, monkeypatch):
    # The returned mapping must be keyed by the subdomain's OWN host, so the
    # battery-phase lookup and the bound/sent summation both find it.
    apex = _apex(tmp_path, host="localhost")[0]
    apex.state["name"] = "localhost"
    apex.save()
    monkeypatch.setenv("AMATERASU_TARGET_BASE", "http://127.0.0.1:3005")
    recon = apex.dir / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    (recon / "api_catalog.json").write_text(json.dumps(_CATALOG), encoding="utf-8")

    def runner_fn(tool, target, **kw):
        return _Res(stdout="")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok"}

    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn)
    rs.in_scope = ["localhost"]
    by_host = orch._build_corpus_items_by_host(rs, pacer=_pacer(), send_fn=send_fn)
    assert by_host, "no corpus produced at all"
    assert "localhost" in by_host, f"corpus keyed by resolved IP, not subdomain host: {list(by_host)}"
    assert "127.0.0.1" not in by_host


def test_normal_internet_host_key_unchanged(tmp_path, monkeypatch):
    # No --target-base: a normal host resolves to itself, so the key is the host
    # and nothing about multi-host behavior changes.
    monkeypatch.delenv("AMATERASU_TARGET_BASE", raising=False)
    apex = _apex(tmp_path, host="example.com")[0]
    apex.state["name"] = "example.com"
    apex.save()
    recon = apex.dir / "recon"
    recon.mkdir(parents=True, exist_ok=True)
    (recon / "api_catalog.json").write_text(json.dumps(_CATALOG), encoding="utf-8")

    def runner_fn(tool, target, **kw):
        return _Res(stdout="")

    def send_fn(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": "ok"}

    rs = _FakeRunState(apex, runner_fn=runner_fn, send_fn=send_fn)
    rs.in_scope = ["example.com"]
    by_host = orch._build_corpus_items_by_host(rs, pacer=_pacer(), send_fn=send_fn)
    assert by_host, "no corpus produced at all"
    assert "example.com" in by_host
