"""Item 4: the recon-strategist was idle (stage_count:0) because it reasoned BLIND
— `state_digest` carries no surface signal, yet the role is told to key its choice
on surface thinness / WAF presence. Feed it a surface summary and auto-nudge deeper
stages when the surface is thin. It still only NAMES stages; dispatch stays
scope-gated."""
from amaterasu.agent.recon_strategist import (ReconStrategist, recon_surface_line,
                                              surface_is_thin, recon_strategist_body)
from amaterasu.agent.strategist import StrategistLedger


def test_recon_surface_line_reports_endpoint_and_port_counts():
    st = {"surface": [{"url": "https://a.x/1"}, {"url": "https://a.x/2"}],
          "open_ports": [{"host": "a.x", "port": 443}],
          "fingerprint": {"server": {"tech": ["nginx"]}}}
    line = recon_surface_line(st)
    assert "endpoints=2" in line
    assert "ports=1" in line
    assert "waf" in line.lower()


def test_recon_surface_line_flags_waf_cdn_presence():
    st = {"surface": [], "fingerprint": {"server": {"tech": ["cloudflare", "nginx"]}}}
    line = recon_surface_line(st)
    assert "waf_cdn=yes" in line.lower().replace(" ", "")


def test_surface_is_thin_true_for_few_endpoints():
    assert surface_is_thin({"surface": [{"url": "https://a.x/1"}]}) is True


def test_surface_is_thin_false_for_rich_surface():
    rich = {"surface": [{"url": f"https://a.x/{i}"} for i in range(40)]}
    assert surface_is_thin(rich) is False


def test_body_includes_surface_summary_and_thin_nudge():
    body = recon_strategist_body("a.x", "digest", [],
                                 surface_summary="RECON SURFACE: endpoints=1 ports=0",
                                 thin=True)
    assert "endpoints=1" in body
    low = body.lower()
    assert "thin" in low                                 # explicit nudge present
    # nudge steers to stages that dispatch without the content-discovery opt-in
    assert "param" in low or "passive" in low or "waybackurls" in low


def test_body_no_nudge_when_not_thin():
    body = recon_strategist_body("a.x", "digest", [],
                                 surface_summary="RECON SURFACE: endpoints=50 ports=2",
                                 thin=False)
    assert "endpoints=50" in body


# --- suggest() feeds the surface signal into the LLM call ---------------------

def _capture_run_agent(reply):
    seen = {}
    def _run_agent(role, body, in_scope, *, provider, model, thinking=None, tools_on=False):
        seen["body"] = body
        return {"role": role, "raw": "...", "data": reply}
    _run_agent.seen = seen
    return _run_agent


def test_suggest_feeds_surface_summary_into_body():
    run_agent = _capture_run_agent({"stages": [{"tool": "arjun", "host": "a.x", "reason": "thin"}]})
    rs = ReconStrategist(provider=object(), in_scope=["a.x"],
                         ledger=StrategistLedger(live_hosts=1, floor_seconds=0),
                         run_agent_fn=run_agent, recall_fn=lambda *a, **k: [])
    theory = rs.suggest("a.x", {"surface": [{"url": "https://a.x/1"}]},
                        trigger="post_triage", lead_key="a.x:recon")
    assert theory is not None and theory.stages
    body = run_agent.seen["body"]
    assert "endpoints=1" in body                         # surface signal reached the LLM
    assert "thin" in body.lower()                        # thin surface -> nudge reached the LLM


def test_suggest_thin_stages_reach_scope_gated_dispatch():
    """A non-empty theory from a thin surface must actually drive recon dispatch
    through the existing scope-gated runner — assert the runner is called."""
    from amaterasu.agent.recon_dispatch import dispatch_param_discovery_stages

    run_agent = _capture_run_agent(
        {"stages": [{"tool": "arjun", "host": "a.x", "reason": "thin crawl surface"}]})
    rs = ReconStrategist(provider=object(), in_scope=["a.x"],
                         ledger=StrategistLedger(live_hosts=1, floor_seconds=0),
                         run_agent_fn=run_agent, recall_fn=lambda *a, **k: [])
    theory = rs.suggest("a.x", {"surface": [{"url": "https://a.x/1"}]},
                        trigger="post_triage", lead_key="a.x:recon")
    assert theory.stages

    calls = []
    def fake_runner(tool, target, **kw):
        calls.append((tool, target))
        return {"ok": True, "stdout": "", "artifacts": {}}

    class _Gate:
        def allows(self, url):
            return True

    dispatch_param_discovery_stages(theory.stages, gate=_Gate(), runner_fn=fake_runner)
    assert any(t == "arjun" for t, _ in calls), "thin-surface stage must reach the runner"
