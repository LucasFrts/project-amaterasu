from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery.loader import match_templates
from amaterasu.agent.battery.schema import Match, OracleSpec, Send, Template


def _fake_send(calls, *, reflect_script=False, refused=None):
    def send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        if refused:
            return {"status": 0, "headers": {}, "body": "", "refused": refused}
        body_out = f"<div><script>{url}</script></div>" if reflect_script else "<div>ok</div>"
        return {"status": 200, "headers": {}, "body": body_out}
    return send_fn


def test_run_strong_reflection_stops_variants():
    t = Template(
        id="xss-refl", vuln_class="xss",
        match=Match(tech_sig=["*"], param_profile=["q"]),
        send=Send(method="GET", inject_at="param", payload="'\"></x{{marker}}>"),
        oracle=OracleSpec(type="reflection", marker="{{rand_marker}}"),
        tier="strong",
    )
    eps = [{"method": "GET", "path": "/s", "params": ["q"], "url": "http://h/s"}]
    matched = match_templates([t], host_tech={}, endpoints=eps)
    scenarios = ex.to_scenarios(matched, base_url="http://h")
    assert len(scenarios) >= 2  # mutate produced variants

    calls = []
    results = ex.run(scenarios, send_fn=_fake_send(calls, reflect_script=True),
                     in_scope=["h"], max_scenarios=50)
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong and strong[0]["vuln_class"] == "xss"
    # baseline (1) + first variant primary (1); remaining variants skipped after strong
    assert len(calls) == 2


def test_refused_send_records_and_continues():
    sc = ex.Scenario(template_id="t", vuln_class="xss", tier="weak", method="GET",
                     url="http://h/a", inject_at="param", param="q", payload="x",
                     oracle=OracleSpec(type="reflection", marker="zz"), marker="zz")
    calls = []
    results = ex.run([sc], send_fn=_fake_send(calls, refused="egress-leak"),
                     in_scope=["h"], max_scenarios=10)
    assert len(results) == 1
    assert results[0]["refused"] == "egress-leak"


def test_destructive_scenario_gated_out():
    sc = ex.Scenario(template_id="t", vuln_class="sqli", tier="weak", method="GET",
                     url="http://h/a", inject_at="param", param="id",
                     payload="' ; DROP TABLE users; --",
                     oracle=OracleSpec(type="sql-error"), marker=None)
    calls = []
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"], max_scenarios=10)
    assert calls == []  # never sent
    assert results[0]["refused"] == "payload-gate"


def test_confirm_payload_is_gated():
    # a destructive CONFIRM payload must never reach send_fn (payload_gate on
    # every library send, not just the primary)
    sc = ex.Scenario(template_id="t", vuln_class="sqli", tier="weak", method="GET",
                     url="http://h/a", inject_at="param", param="id", payload="1",
                     oracle=OracleSpec(type="diff", expect="x",
                                       confirm=[{"payload": "'; DROP TABLE t; --", "expect": "y"}]),
                     marker=None)
    calls = []
    ex.run([sc], send_fn=_fake_send(calls), in_scope=["h"], max_scenarios=10)
    # diff fetches a baseline + primary; the destructive confirm is gated out
    assert len(calls) == 2


def test_out_of_scope_host_header_dropped():
    sc = ex.Scenario(template_id="t", vuln_class="host-header", tier="weak", method="GET",
                     url="http://good.example/", inject_at="header", header_name="Host",
                     payload="evil.example",
                     oracle=OracleSpec(type="header", expect="host-reflected"), marker="evil.example")
    calls = []
    results = ex.run([sc], send_fn=_fake_send(calls), in_scope=["good.example"], max_scenarios=10)
    assert calls == []  # out-of-scope destination dropped pre-send
    assert results[0]["refused"] == "out-of-scope"
