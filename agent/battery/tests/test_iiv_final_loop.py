"""Final fix loop for the IIV battery.

A: a confirm record that is a collection row / has the wrong id can never be
   `strong` (executor-level, end to end).
B: yield structure -- endpoint-major ordering, stop-after-strong on the BASE
   template id, per-endpoint bind cap, oversize without a format-field fallback.

All response bodies use the Juice-Shop finale-REST envelope
(`{"status":"success","data":{...}}`), never flat bodies.
"""
from __future__ import annotations

import json

from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery import iv_mutate
from amaterasu.agent.battery.loader import match_templates
from amaterasu.agent.battery.schema import Match, OracleSpec, Send, Template


def _env(data):
    return json.dumps({"status": "success", "data": data})


def _ok(data):
    return {"status": 200, "headers": {}, "body": _env(data)}


def _scenario(*, field, value, base_body, payload, url="http://h/api/Users", tid="iiv-t"):
    return ex.Scenario(
        template_id=tid, vuln_class="improper-input-validation", tier="weak",
        method="POST", url=url, inject_at="body", payload=payload, base_body=base_body,
        content_type="application/json",
        oracle=OracleSpec(type="invalid-accepted", iv_field=field, iv_value=value),
        safety="minimal-write", marker=str(value))


# ---- A: correlation -------------------------------------------------------


def test_collection_returning_confirm_get_is_weak_not_strong():
    def send_fn(method, url, headers, body):
        if method == "POST":
            rid = 2 if '"role"' in body else 1
            return _ok({"id": rid, "role": "customer"})
        if url.endswith("/1"):
            return _ok({"id": 1, "role": "customer"})
        # unknown id -> the whole collection, first row a pre-existing admin
        return _ok([{"id": 9, "role": "admin"}, {"id": 1, "role": "customer"}])

    sc = _scenario(field="role", value="admin", base_body='{"email": "a@x.io"}',
                   payload='{"email": "a@x.io", "role": "admin"}')
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "weak"


def test_confirm_record_with_other_id_than_created_is_weak():
    def send_fn(method, url, headers, body):
        if method == "POST":
            return _ok({"id": 2 if '"role"' in body else 1, "role": "customer"})
        if url.endswith("/1"):
            return _ok({"id": 1, "role": "customer"})
        return _ok({"id": 5, "role": "admin"})   # different, pre-existing record

    sc = _scenario(field="role", value="admin", base_body='{"email": "a@x.io"}',
                   payload='{"email": "a@x.io", "role": "admin"}')
    results = ex.run([sc], send_fn=send_fn, in_scope=["h"])
    assert results[0]["tier"] == "weak"
    assert results[0]["oracle"].evidence["why"] == "confirm-record-not-correlated-id-mismatch"


# ---- B2: stop-after-strong on the BASE template id --------------------------


def _priv_template():
    return Template(
        id="iiv-privileged-field", vuln_class="improper-input-validation",
        match=Match(tech_sig=["*"], class_profile=["improper-input-validation"]),
        send=Send(method="POST", inject_at="body", content_type="application/json",
                  mutation="privileged-field",
                  mutation_extra_fields=[{"name": "role", "value": "admin"},
                                         {"name": "isAdmin", "value": True},
                                         {"name": "admin", "value": True}]),
        oracle=OracleSpec(type="invalid-accepted"), tier="weak", safety="minimal-write")


def _store_server(defaults):
    calls, store, nxt = [], {}, [1]

    def send_fn(method, url, headers, body):
        calls.append((method, url))
        if method == "POST":
            rec = dict(defaults)
            rec.update(json.loads(body))
            rec["id"] = nxt[0]
            store[nxt[0]] = rec
            nxt[0] += 1
            return _ok(rec)
        rid = int(url.rsplit("/", 1)[-1])
        return _ok(store[rid]) if rid in store else {"status": 404, "headers": {}, "body": ""}
    return send_fn, calls


def test_strong_on_one_variant_skips_sibling_variants():
    send_fn, calls = _store_server({"role": "customer", "isAdmin": False, "admin": False})
    ep = {"method": "POST", "path": "/api/Users", "url": "http://h/api/Users",
          "params": [], "body_shape": {"email": "str"}}
    scenarios = ex.to_scenarios([(_priv_template(), ep)], base_url="http://h")
    assert len({s.template_id for s in scenarios}) == 3      # tagged ids stay distinct
    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"])
    assert len(results) == 1 and results[0]["tier"] == "strong"
    assert len([c for c in calls if c[0] == "POST"]) == 2    # one write-pair, not three


def test_non_strong_variants_each_keep_their_own_write_slot():
    def send_fn(method, url, headers, body):
        return _ok({"id": 1, "email": "a@x.io", "role": "customer"})
    ep = {"method": "POST", "path": "/api/Users", "url": "http://h/api/Users",
          "params": [], "body_shape": {"email": "str"}}
    scenarios = ex.to_scenarios([(_priv_template(), ep)], base_url="http://h")
    results = ex.run(scenarios, send_fn=send_fn, in_scope=["h"])
    assert len(results) == 3
    assert all(r["tier"] != "strong" for r in results)


# ---- B1/B3: ordering and per-endpoint cap -----------------------------------


def _tpl(tid, mutation, names=None, types=None, extras=None):
    return Template(
        id=tid, vuln_class="improper-input-validation",
        match=Match(tech_sig=["*"], class_profile=["improper-input-validation"]),
        send=Send(method="POST", inject_at="body", content_type="application/json",
                  mutation=mutation, mutation_field_names=names or [],
                  mutation_field_types=types or [], mutation_extra_fields=extras or []),
        oracle=OracleSpec(type="invalid-accepted"), tier="weak", safety="minimal-write")


def _all_templates():
    # deliberately in low-value-first (old, template-major) order
    return [
        _tpl("iiv-empty-required", "empty-required", types=["str"]),
        _tpl("iiv-negative-zero", "negative-zero", names=["rating"], types=["int", "float"]),
        _tpl("iiv-oversize", "oversize", names=["comment"], types=["str"]),
        _tpl("iiv-privileged-field", "privileged-field",
             extras=[{"name": "role", "value": "admin"}, {"name": "isAdmin", "value": True},
                     {"name": "admin", "value": True}]),
    ]


def _ep(url, rank):
    return {"method": "POST", "path": url.split("h", 1)[1], "url": url, "params": [],
            "param": None, "inject_at": "body", "vuln_class": "improper-input-validation",
            "corpus_rank": rank,
            "body_shape": {"rating": "int", "comment": "str", "title": "str"}}


def _scenarios(eps):
    matched = match_templates(_all_templates(), host_tech={}, endpoints=eps)
    return ex.to_scenarios(matched, base_url="http://h")


def test_iiv_scenarios_are_endpoint_major_and_value_ordered():
    sc = _scenarios([_ep("http://h/api/A", 0), _ep("http://h/api/B", 1)])
    urls = [s.url for s in sc]
    assert urls == sorted(urls)                      # A's block, then B's block
    a = [s.template_id.split("#")[0] for s in sc if s.url.endswith("/A")]
    assert a[:2] == ["iiv-privileged-field", "iiv-negative-zero"]
    assert "iiv-empty-required" not in a[:2]


def test_per_endpoint_bind_cap_keeps_one_endpoint_under_the_run_budget():
    from amaterasu.agent.config import (BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT,
                                        BATTERY_MAX_WRITES_PER_RUN)
    sc = _scenarios([_ep("http://h/api/A", 0)])
    assert len(sc) == BATTERY_IIV_MAX_SCENARIOS_PER_ENDPOINT
    assert len(sc) * 2 < BATTERY_MAX_WRITES_PER_RUN
    assert len({s.template_id.split("#")[0] for s in sc}) == len(sc)  # spread across families


def test_run_cap_still_reaches_high_value_families():
    sc = _scenarios([_ep(f"http://h/api/E{i}", i) for i in range(4)])
    send_fn, _calls = _store_server({"role": "customer"})
    results = ex.run(sc, send_fn=send_fn, in_scope=["h"], max_writes=10)
    attempted = {r["scenario_id"].split("#")[0] for r in results if r["refused"] is None}
    assert {"iiv-privileged-field", "iiv-negative-zero"} <= attempted


# ---- B4: oversize needs a genuine free-text hint ----------------------------


def test_oversize_does_not_fall_back_to_email_url_or_id_fields():
    shape = {"email": "str", "callbackUrl": "str", "product_id": "str"}
    assert iv_mutate.apply(mutation="oversize", body_shape=shape,
                           target_field_names=["comment"], target_field_types=["str"]) is None
    assert iv_mutate.pick_target_field(shape, ["comment"], ["str"], require_hint=True) is None
    assert iv_mutate.pick_target_field(shape, ["comment"], ["str"]) == "email"  # others unchanged


def test_oversize_binds_the_hinted_field_and_loader_gate_agrees():
    mut = iv_mutate.apply(mutation="oversize", body_shape={"email": "str", "comment": "str"},
                          target_field_names=["comment"], target_field_types=["str"])
    assert mut is not None and mut.field == "comment"
    t = _tpl("iiv-oversize", "oversize", names=["comment"], types=["str"])
    ep = {"method": "POST", "path": "/api/Users", "url": "http://h/api/Users", "params": [],
          "param": None, "inject_at": "body", "vuln_class": "improper-input-validation",
          "body_shape": {"email": "str", "password": "str"}}
    assert match_templates([t], host_tech={}, endpoints=[ep]) == []
    ep2 = dict(ep, body_shape={"email": "str", "comment": "str"})
    assert match_templates([t], host_tech={}, endpoints=[ep2])
