"""Stored/persistent XSS roundtrip oracle + template.

A stored-XSS confirms ONLY by a roundtrip: POST a benign unique marker payload
to a store endpoint, then GET the render endpoint, and apply the executable-
context oracle on the SECOND (GET) response. A marker merely reflected in the
POST response (same request) is reflected-XSS (covered elsewhere), never stored.
"""

from pathlib import Path

from amaterasu.agent.battery import executor as ex
from amaterasu.agent.battery.loader import load_templates, match_templates
from amaterasu.agent.battery.oracle import evaluate
from amaterasu.agent.battery.payloads import resolve
from amaterasu.agent.battery.schema import OracleSpec

STORED_DIR = Path(__file__).resolve().parent.parent / "templates" / "xss-stored"


# ---- template ----

def test_stored_template_loads_as_minimal_write_post_body():
    ts = load_templates(STORED_DIR)
    assert len(ts) >= 1
    t = ts[0]
    assert t.vuln_class == "xss"
    assert t.oracle.type == "stored-xss"
    assert t.send.method == "POST"
    assert t.send.inject_at == "body"
    assert t.safety == "minimal-write"


def test_stored_payload_ref_resolves_unique_marker():
    for t in load_templates(STORED_DIR):
        out = resolve(t.send, marker="deadbeef")
        assert "deadbeef" in out
        # benign: no alert()/document.cookie/network exfil in the seed payload
        low = out.lower()
        assert "alert(" not in low
        assert "document.cookie" not in low


# ---- oracle: the roundtrip is the whole point ----

def _spec(marker):
    return OracleSpec(type="stored-xss", marker=marker)


def test_stored_strong_executable_context_in_view_response():
    marker = "ab12cd34"
    payload = f'"><img src=x onerror=x{marker}>'
    post = {"status": 201, "headers": {}, "body": "{\"ok\":true}"}
    view = {"status": 200, "headers": {},
            "body": f"<ul><li><script>var c={marker}</script></li></ul>"}
    r = evaluate(_spec(marker), baseline=None, responses=[post, view],
                 marker=marker, payload=payload)
    assert r.hit and r.tier == "strong"
    assert r.evidence.get("roundtrip") is True


def test_stored_strong_tag_breakout_in_view_response():
    marker = "ab12cd34"
    payload = f'"><img src=x onerror=x{marker}>'
    post = {"status": 201, "headers": {}, "body": "saved"}
    view = {"status": 200, "headers": {},
            "body": f'<div class="c"><img src=x onerror=x{marker}></div>'}
    r = evaluate(_spec(marker), baseline=None, responses=[post, view],
                 marker=marker, payload=payload)
    assert r.hit and r.tier == "strong"
    assert "<" in (r.evidence.get("survived_chars") or [])


def test_reflected_in_post_response_only_does_not_confirm_stored():
    # FP-safety #3: the marker lands in an executable context in the POST
    # response (reflected-XSS), but the DISTINCT view response does NOT echo
    # it. Stored must NOT confirm -- that is reflected-XSS, covered elsewhere.
    marker = "ab12cd34"
    payload = f'"><img src=x onerror=x{marker}>'
    post = {"status": 200, "headers": {},
            "body": f"<script>var echo={marker}</script>"}
    view = {"status": 200, "headers": {}, "body": "<ul></ul>"}
    r = evaluate(_spec(marker), baseline=None, responses=[post, view],
                 marker=marker, payload=payload)
    assert not r.hit and r.tier == "none"


def test_no_view_response_never_confirms():
    # FP-safety: only the POST response exists (the roundtrip GET never
    # happened / was refused). A stored verdict requires the second response.
    marker = "ab12cd34"
    post = {"status": 200, "headers": {},
            "body": f"<script>var echo={marker}</script>"}
    r = evaluate(_spec(marker), baseline=None, responses=[post],
                 marker=marker, payload=f'"><x{marker}>')
    assert not r.hit and r.tier == "none"


def test_html_encoded_in_view_is_weak_not_strong():
    # FP-safety #2: marker reflected in the view but the breakout chars are
    # HTML-encoded -> inert, never strong.
    marker = "ab12cd34"
    payload = f'"><img src=x onerror=x{marker}>'
    post = {"status": 201, "headers": {}, "body": "saved"}
    view = {"status": 200, "headers": {},
            "body": f"<div>&quot;&gt;&lt;img src=x onerror=x{marker}&gt;</div>"}
    r = evaluate(_spec(marker), baseline=None, responses=[post, view],
                 marker=marker, payload=payload)
    assert r.tier != "strong"


def test_stale_different_marker_in_view_does_not_confirm():
    # FP-safety #1: a UNIQUE per-lead marker means stored content left by a
    # prior lead (a different marker) can never satisfy THIS lead's oracle.
    marker = "ab12cd34"
    stale = "99999999"
    payload = f'"><img src=x onerror=x{marker}>'
    post = {"status": 201, "headers": {}, "body": "saved"}
    view = {"status": 200, "headers": {},
            "body": f'<div><img src=x onerror=x{stale}></div>'}
    r = evaluate(_spec(marker), baseline=None, responses=[post, view],
                 marker=marker, payload=payload)
    assert not r.hit


# ---- executor: the real roundtrip (POST store -> GET view) ----

def _stored_template():
    return load_templates(STORED_DIR)[0]


def _stateful_store_send(calls, *, render=True):
    """POST stores the last body; GET renders it verbatim into HTML."""
    state = {"stored": ""}

    def send_fn(method, url, headers, body):
        calls.append((method, url, headers, body))
        if method == "POST":
            state["stored"] = body or ""
            return {"status": 201, "headers": {}, "body": "{\"id\":1}"}
        # GET (the view / render endpoint)
        shown = state["stored"] if render else ""
        return {"status": 200, "headers": {}, "body": f"<ul><li>{shown}</li></ul>"}

    return send_fn


def test_executor_roundtrip_confirms_stored_xss():
    t = _stored_template()
    eps = [{"method": "POST", "path": "/comments", "params": ["comment"],
            "url": "http://h/comments"}]
    matched = match_templates([t], host_tech={}, endpoints=eps)
    assert matched, "stored template must bind to a comment/review store endpoint"
    scenarios = ex.to_scenarios(matched, base_url="http://h")

    calls = []
    results = ex.run(scenarios, send_fn=_stateful_store_send(calls),
                     in_scope=["h"], max_scenarios=50)
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert strong and strong[0]["vuln_class"] == "xss"
    # exactly one write slot: POST (store) then GET (view) -- a real roundtrip
    methods = [c[0] for c in calls]
    assert methods.count("POST") == 1
    assert methods.count("GET") == 1
    assert methods == ["POST", "GET"]


def test_executor_no_render_does_not_confirm():
    # The store accepts the POST but the view never renders the marker ->
    # not stored (could be reflected-only or simply not persisted).
    t = _stored_template()
    eps = [{"method": "POST", "path": "/comments", "params": ["comment"],
            "url": "http://h/comments"}]
    matched = match_templates([t], host_tech={}, endpoints=eps)
    scenarios = ex.to_scenarios(matched, base_url="http://h")

    calls = []
    results = ex.run(scenarios, send_fn=_stateful_store_send(calls, render=False),
                     in_scope=["h"], max_scenarios=50)
    strong = [r for r in results if r["oracle"].tier == "strong"]
    assert not strong
    # the roundtrip GET still fired (we must look at the view to decide)
    assert "GET" in [c[0] for c in calls]
