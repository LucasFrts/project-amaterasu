"""The autonomous CLI must let the operator pick an egress tier and thread it
into every deterministic-phase tool call (recon/fingerprint). Without this, a
real run defaults to --egress off and run_tool refuses every in-scope target
(bare-IP guard) — no external tool ever fires."""
import pytest

from amaterasu.agent.orchestrator import _build_parser, _build_runner_fn


def test_egress_arg_defaults_proxy():
    # The autonomous hunt should rotate by default (fail-closed: proxy routes
    # only through haproxy and the firewall DROPs everything else, so a down pool
    # blocks rather than leaks). 'off' is an explicit debug opt-in.
    args = _build_parser().parse_args(["acme.com", "--scope", "s"])
    assert args.egress == "proxy"


def test_egress_arg_accepts_direct_and_off():
    assert _build_parser().parse_args(["x", "--scope", "s", "--egress", "direct"]).egress == "direct"
    assert _build_parser().parse_args(["x", "--scope", "s", "--egress", "off"]).egress == "off"


def test_egress_arg_rejects_unknown_tier():
    with pytest.raises(SystemExit):
        _build_parser().parse_args(["x", "--scope", "s", "--egress", "banana"])


def test_build_runner_fn_threads_egress_scope_and_exec():
    calls = []

    def fake_run_tool(tool, target, **kw):
        calls.append((tool, target, kw))
        return "RESULT"

    sc, ex = object(), object()
    rfn = _build_runner_fn(fake_run_tool, scope_check=sc, exec_fn=ex, egress="proxy")
    out = rfn("nuclei", "https://x")

    assert out == "RESULT"
    assert len(calls) == 1
    tool, target, kw = calls[0]
    assert (tool, target) == ("nuclei", "https://x")
    assert kw["egress"] == "proxy"        # the tier reaches run_tool
    assert kw["scope_check"] is sc
    assert kw["exec_fn"] is ex


def test_recon_skipped_when_egress_down():
    from amaterasu.agent.orchestrator import run
    from amaterasu.agent.provider import FakeProvider
    import tempfile, pathlib

    called = {"recon": False}
    def runner_fn(tool, target):
        called["recon"] = True
        class _R: stdout = ""
        return _R()

    with tempfile.TemporaryDirectory() as d:
        apex = run("acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
                   provider=FakeProvider([]), runner_fn=runner_fn,
                   query_fn=lambda t: [], phases=["recon"], egress="proxy",
                   vpn_check_fn=lambda: False)
    assert called["recon"] is False           # recon never dispatched a tool
    assert apex.state["subdomains"] == []     # no hosts added


def test_default_vpn_check_fn_built_from_egress_guard(monkeypatch):
    # When run() gets no vpn_check_fn, it must build one via egress_guard for the
    # chosen tier (this is the wiring C1 lacked). Spy on the factory.
    from amaterasu.agent import orchestrator, egress_guard
    from amaterasu.agent.provider import FakeProvider
    import tempfile, pathlib

    seen = {}
    def fake_build(tier, **kw):
        seen["tier"] = tier
        return lambda: False          # report down -> recon skipped, fast
    monkeypatch.setattr(egress_guard, "build_vpn_check_fn", fake_build)

    def runner_fn(tool, target):
        class _R: stdout = ""
        return _R()

    with tempfile.TemporaryDirectory() as d:
        orchestrator.run("acme.com", in_scope=["*.acme.com"], base=pathlib.Path(d),
                         provider=FakeProvider([]), runner_fn=runner_fn,
                         query_fn=lambda t: [], phases=["recon"], egress="proxy")
    assert seen["tier"] == "proxy"     # factory called with the run's tier
