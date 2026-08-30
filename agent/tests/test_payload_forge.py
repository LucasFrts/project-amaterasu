from amaterasu.agent import config as cfg
from amaterasu.agent.personas import build_context


def test_payload_config_constants():
    assert cfg.PAYLOAD_MAX_SCENARIOS == 6
    assert cfg.PAYLOAD_MAX_VARIANTS_PER_BASE == 3
    assert cfg.PAYLOAD_MAX_BYTES == 4096
    assert cfg.PAYLOAD_SLEEP_MAX_S == 10


def test_forge_budget_has_a_floor_and_scales():
    assert cfg.forge_budget(0) == 4
    assert cfg.forge_budget(1) == 4
    assert cfg.forge_budget(10) == 20


def test_payload_classes_all_have_mutators():
    from amaterasu.agent.payload_mutate import MUTATORS_FOR_CLASS
    assert cfg.PAYLOAD_CLASSES <= set(MUTATORS_FOR_CLASS)


def test_payload_smith_model_and_thinking():
    assert cfg.model_for("payload_smith") == cfg.MODEL_MID
    assert cfg.thinking_for("payload_smith") == (True, "high")


def test_payload_smith_persona_loads_with_its_skill():
    ctx = build_context("payload_smith")
    assert "AGENT PERSONA (payload_smith)" in ctx
    assert "SKILL: payloads-waf-bypass" in ctx


import json

from amaterasu.agent import payload_forge as pf
from amaterasu.agent.provider import FakeProvider

ITEM = {"url": "https://t.example/search", "param": "q", "vuln_class": "ssti",
        "seed": {"signal": "template error on quote"}}
FP = {"server": "nginx", "products": ["thymeleaf"], "waf": "cloudflare"}

GOOD_REPLY = "```json\n" + json.dumps([
    {"payload": "${7*7}",
     "inject_at": {"location": "param", "name": "q"},
     "request": "GET /search?q=%24%7B7*7%7D HTTP/1.1\nHost: t.example",
     "oracle": {"type": "reflect", "marker": "49", "expect": "body contains 49"},
     "why": "thymeleaf SpEL"},
]) + "\n```"


def _ledger(tmp_path, hosts=1):
    return pf.ForgeLedger(hosts, cache_path=tmp_path / "payload-cache.json")


def _forge(item=ITEM, *, provider, ledger, run_agent=None, model="m"):
    kw = {"run_agent": run_agent} if run_agent else {}
    return pf.forge(item, FP, host="t.example", provider=provider,
                    in_scope=["t.example"], ledger=ledger, model=model, **kw)


def test_tech_sig_is_stable_and_order_insensitive():
    a = pf.tech_sig({"server": "nginx", "products": ["a", "b"], "waf": "cf"})
    b = pf.tech_sig({"waf": "cf", "products": ["b", "a"], "server": "nginx"})
    assert a == b and len(a) == 8


def test_forge_key_includes_host_class_and_tech():
    key = pf.forge_key("t.example", "SSTI", FP)
    assert key.startswith("t.example|ssti|")


def test_forge_returns_scenarios_with_ids_ranks_and_encodings(tmp_path):
    prov = FakeProvider([GOOD_REPLY])
    out = _forge(provider=prov, ledger=_ledger(tmp_path))
    assert out and out[0]["id"] == "s1" and out[0]["rank"] == 1
    assert out[0]["vuln_class"] == "ssti"
    assert all("encoding" in s and "oracle" in s for s in out)
    # base payload first, mutated variants after it
    assert out[0]["encoding"] == []
    assert len(out) <= 6


def test_second_call_with_same_key_is_a_cache_hit(tmp_path):
    prov = FakeProvider([GOOD_REPLY, GOOD_REPLY])
    ledger = _ledger(tmp_path)
    first = _forge(provider=prov, ledger=ledger)
    calls_after_first = len(prov.calls)
    second = _forge(provider=prov, ledger=ledger)
    assert len(prov.calls) == calls_after_first     # no second LLM dispatch
    assert second == first


def test_cache_persists_across_ledger_instances(tmp_path):
    prov = FakeProvider([GOOD_REPLY])
    first = _forge(provider=prov, ledger=_ledger(tmp_path))
    prov2 = FakeProvider([])                        # would return "" -> no scenarios
    second = _forge(provider=prov2, ledger=_ledger(tmp_path))
    assert second == first and prov2.calls == []


def test_non_payload_class_is_not_forged(tmp_path):
    prov = FakeProvider([GOOD_REPLY])
    out = _forge({**ITEM, "vuln_class": "open-redirect"},
                 provider=prov, ledger=_ledger(tmp_path))
    assert out == [] and prov.calls == []


def test_budget_exhausted_returns_empty(tmp_path):
    prov = FakeProvider([GOOD_REPLY] * 10)
    ledger = _ledger(tmp_path)
    ledger.remaining = 0
    assert _forge(provider=prov, ledger=ledger) == []
    assert prov.calls == []


def test_malformed_reply_returns_empty(tmp_path):
    assert _forge(provider=FakeProvider(["no json here"]),
                  ledger=_ledger(tmp_path)) == []


def test_scenario_without_oracle_is_discarded(tmp_path):
    reply = "```json\n" + json.dumps([{"payload": "${7*7}"}]) + "\n```"
    assert _forge(provider=FakeProvider([reply]), ledger=_ledger(tmp_path)) == []


def test_destructive_scenarios_are_gated_out(tmp_path):
    reply = "```json\n" + json.dumps([
        {"payload": "'; DROP TABLE users;--",
         "oracle": {"type": "error", "marker": "sql", "expect": "sql error"}}]) + "\n```"
    assert _forge({**ITEM, "vuln_class": "sqli"},
                  provider=FakeProvider([reply]), ledger=_ledger(tmp_path)) == []


def test_run_agent_raising_does_not_propagate(tmp_path):
    def boom(*a, **kw):
        raise RuntimeError("provider down")
    assert _forge(provider=FakeProvider([]), ledger=_ledger(tmp_path),
                  run_agent=boom) == []


def test_forge_dispatches_the_payload_smith_role(tmp_path):
    seen = {}

    def spy(role, body, in_scope, **kw):
        seen.update(role=role, body=body, model=kw.get("model"))
        return {"role": role, "raw": GOOD_REPLY, "data": json.loads(
            GOOD_REPLY.split("```json")[1].split("```")[0])}

    _forge(provider=FakeProvider([]), ledger=_ledger(tmp_path), run_agent=spy,
           model="the-model")
    assert seen["role"] == "payload_smith"
    assert seen["model"] == "the-model"
    assert "thymeleaf" in seen["body"] and "q" in seen["body"]


def test_forge_bounds_the_smiths_turn_budget(tmp_path):
    """F8: the forge is a one-shot advisor, not a 40-turn agent."""
    seen = {}

    def spy(role, body, in_scope, **kw):
        seen.update(kw)
        return {"role": role, "raw": "", "data": []}

    _forge(provider=FakeProvider([]), ledger=_ledger(tmp_path), run_agent=spy)
    assert 1 <= seen["max_turns"] <= 5


OOS_REPLY = "```json\n" + json.dumps([
    {"payload": "${7*7}",
     "inject_at": {"location": "param", "name": "q"},
     "request": "GET /search?q=x HTTP/1.1\nHost: evil.tld",
     "oracle": {"type": "reflect", "marker": "49", "expect": "body contains 49"},
     "why": "hallucinated host"},
]) + "\n```"


def test_out_of_scope_request_is_dropped(tmp_path):
    """F5: the hunter is told to SEND these requests verbatim."""
    out = _forge(provider=FakeProvider([OOS_REPLY]), ledger=_ledger(tmp_path))
    # the base scenario carried the hallucinated host and is gone; the encoded
    # variants survive only because they carry no raw request at all
    assert all(not s.get("request") for s in out)
    assert not any("evil.tld" in json.dumps(s) for s in out)


def test_in_scope_request_survives_the_scope_filter(tmp_path):
    out = _forge(provider=FakeProvider([GOOD_REPLY]), ledger=_ledger(tmp_path))
    assert out and out[0]["request"].endswith("Host: t.example")


def _scenario(request):
    return {"payload": "x", "request": request, "inject_at": {},
            "oracle": {"type": "reflect", "expect": "e"}, "why": ""}


def _kept(request, in_scope=("t.example",)):
    allowed, rejected = pf.scope_filter([_scenario(request)], list(in_scope))
    assert len(allowed) + len(rejected) == 1
    return bool(allowed)


# The payload may legitimately MENTION an out-of-scope host — that is the whole
# point of SSRF/XXE/callback oracles. Only the DESTINATION is scope-relevant.
PAYLOAD_CARRIED_HOSTS = [
    "GET /?url=http://abc123.oast.fun/ HTTP/1.1\nHost: t.example",
    "GET /?url=http://127.0.0.1:8080/ HTTP/1.1\nHost: t.example",
    "GET /?url=http://169.254.169.254/latest/meta-data/ HTTP/1.1\nHost: t.example",
    ('POST /x HTTP/1.1\nHost: t.example\nContent-Type: application/xml\n\n'
     '<?xml version="1.0"?><!DOCTYPE d [<!ENTITY e SYSTEM '
     '"http://xx.oast.fun/e">]><d>&e;</d>'),
]


def test_out_of_band_payload_hosts_do_not_drop_an_in_scope_request():
    for req in PAYLOAD_CARRIED_HOSTS:
        assert _kept(req), req


def test_out_of_scope_host_header_is_still_dropped():
    assert not _kept("GET /search?q=x HTTP/1.1\nHost: evil.tld")


def test_out_of_scope_absolute_uri_request_line_is_still_dropped():
    """Proxy-style request line — the Host header alone would miss this."""
    assert not _kept("GET http://evil.tld/x HTTP/1.1\nHost: t.example")


def test_absolute_uri_destination_ignores_hosts_in_its_query():
    assert _kept("GET http://t.example/?url=http://evil.tld/ HTTP/1.1\n"
                 "Host: t.example")


def test_request_without_a_recognizable_destination_is_dropped():
    assert not _kept("GET /search?q=x HTTP/1.1")          # no Host header
    assert not _kept("just some prose, not a request")     # no request line


def test_empty_scope_drops_every_request_carrying_scenario():
    for req in PAYLOAD_CARRIED_HOSTS + ["GET / HTTP/1.1\nHost: t.example"]:
        assert not _kept(req, in_scope=[]), req


def test_scope_drop_is_emitted_with_its_own_rule_name(tmp_path):
    events = []

    class _Elog:
        def emit(self, kind, **kw):
            events.append((kind, kw))

    pf.forge(ITEM, FP, host="t.example", provider=FakeProvider([OOS_REPLY]),
             in_scope=["t.example"], ledger=_ledger(tmp_path), model="m",
             elog=_Elog())
    rules = [kw["detail"]["rule"] for k, kw in events if k == "payload_rejected"]
    assert pf.OUT_OF_SCOPE_RULE in rules


def test_cache_hit_is_revalidated_and_regated(tmp_path):
    """F7: a wrong-shaped or pre-hardening cache entry must not reach render_block."""
    ledger = _ledger(tmp_path)
    key = pf.forge_key("t.example", "ssti", FP)
    ledger.cache_put(key, [
        "not-a-dict",
        {"payload": "no oracle here"},
        {"payload": "'; DROP TABLE users;--", "encoding": [],
         "oracle": {"type": "error", "expect": "sql error"}},
        {"payload": "${7*7}", "encoding": ["url"], "request": "",
         "inject_at": {"location": "param", "name": "q"},
         "oracle": {"type": "reflect", "marker": "49", "expect": "49 in body"}},
    ])
    out = _forge(provider=FakeProvider([]), ledger=ledger)
    assert [s["payload"] for s in out] == ["${7*7}"]
    assert out[0]["id"] == "s1" and out[0]["encoding"] == ["url"]
    assert pf.render_block(out)          # renders without raising


def test_cache_hit_with_out_of_scope_request_is_dropped(tmp_path):
    ledger = _ledger(tmp_path)
    ledger.cache_put(pf.forge_key("t.example", "ssti", FP), [
        {"payload": "${7*7}", "encoding": [],
         "request": "GET / HTTP/1.1\nHost: evil.tld",
         "inject_at": {}, "oracle": {"type": "reflect", "expect": "49"}}])
    assert _forge(provider=FakeProvider([]), ledger=ledger) == []


def test_render_block_lists_scenarios_and_instructs_ordered_execution():
    scenarios = [{"id": "s1", "payload": "${7*7}", "encoding": ["url"],
                  "inject_at": {"location": "param", "name": "q"},
                  "request": "GET /search?q=x HTTP/1.1",
                  "oracle": {"type": "reflect", "marker": "49", "expect": "49 in body"},
                  "why": "spel", "rank": 1}]
    block = pf.render_block(scenarios)
    assert "TEST SCENARIOS" in block
    assert "s1" in block and "${7*7}" in block and "49" in block
    assert "in order" in block.lower()
    assert "scenario_id" in block


def test_render_block_empty_is_empty_string():
    assert pf.render_block([]) == ""
