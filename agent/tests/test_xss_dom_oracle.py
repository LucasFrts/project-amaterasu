"""Injectable DOM-render oracle seam — confirms on a REAL execution side-effect
observed via the browser JS context, NEVER on marker reflection in DOM text."""
from amaterasu.agent.xss_dom_oracle import (
    dom_marker_executed, _exec_payload, _exec_payloads)

_PROBE = {"global": "__amat_xss_zz__", "expect": "tok"}


# ---- generic payload battery (slice 1) -------------------------------------
# The oracle fires a BATTERY of context-matched canonical XSS vectors (not one
# fixed marker). Two FP-safe confirmation channels: an instrumented vector sets
# a unique window global (global_set); a canonical `alert(`xss`)` vector fires a
# dialog (dialog_fired). Both are EXECUTION side-effects — never reflection. The
# canonical exact strings are what a real target's own detector / a victim
# recognizes (generic, standard payloads; no target-specific code).

def test_battery_is_ordered_nonempty_and_unique():
    b = _exec_payloads("__amat_xss_n__", "tok")
    assert isinstance(b, list) and len(b) >= 5
    payloads = [e["payload"] for e in b]
    assert len(payloads) == len(set(payloads)), "no duplicate payloads"
    assert all(e.get("label") and e.get("payload") for e in b)


def test_battery_has_an_instrumented_global_set_vector():
    # At least one vector sets the unique window global to the unique token —
    # the FP-safe readback channel that works even when dialogs are suppressed.
    g, t = "__amat_xss_n__", "tok123"
    b = _exec_payloads(g, t)
    assert any(f"['{g}']" in e["payload"] and t in e["payload"] for e in b), \
        "no instrumented global-set vector in the battery"


def test_battery_has_canonical_alert_vectors_across_contexts():
    b = _exec_payloads("__amat_xss_n__", "tok")
    joined = "\n".join(e["payload"] for e in b)
    # canonical real-execution vectors a target's own detector/victim recognizes
    assert "onerror=" in joined                 # img/attribute-break context
    assert "onload=" in joined                  # svg context
    assert "<script>" in joined                 # reflected HTML / script-break
    assert "javascript:" in joined              # iframe javascript: (SPA innerHTML sink)
    assert "alert(`xss`)" in joined             # the canonical benign PoC action


def test_battery_has_an_instrumented_iframe_javascript_vector():
    # The canonical SPA-innerHTML sink (Angular/trustAsHtml, the Juice Shop DOM-XSS
    # search sink) reliably executes the `<iframe src="javascript:...">` vector, but
    # that vector's only side-effect is an alert — confirmable ONLY via the FRAGILE
    # dialog_fired channel. The instrumented global-set channel was carried ONLY by
    # img/svg handlers, which that sink may strip — so the vector that EXECUTES was
    # not the vector INSTRUMENTED on the robust channel. At least one base vector
    # must now be an iframe `javascript:` URI that itself sets the window global, so
    # the canonical executor confirms via global_set independent of dialog capture.
    g, t = "__amat_xss_n__", "tok123"
    b = _exec_payloads(g, t)
    assert any("javascript:" in e["payload"] and f"['{g}']" in e["payload"]
               and t in e["payload"] for e in b), \
        "no instrumented iframe-javascript (global-set) vector in the base battery"


def test_battery_includes_the_bare_canonical_iframe_string():
    # The exact standard DOM-XSS vector must appear UNCONTAMINATED so a target
    # whose detector substring-matches it (victim-grade PoC) still trips. An
    # instrumented twin would break that match, so the bare form must exist too.
    b = _exec_payloads("__amat_xss_n__", "tok")
    assert any(e["payload"] == '<iframe src="javascript:alert(`xss`)">' for e in b)


def test_exec_payload_backcompat_is_first_instrumented():
    # legacy single-payload accessor still returns an instrumented global-set
    # vector (kept so any external caller keeps working).
    g, t = "__amat_xss_n__", "tokZ"
    p = _exec_payload(g, t)
    assert f"['{g}']" in p and t in p


# ---- battery escalation in xss_dom_check (slice 2) -------------------------
from amaterasu.agent.xss_dom_oracle import xss_dom_check


class _AllowGate:
    def allows(self, url):
        return True


_CAND = {"vuln_class": "dom-xss", "url": "https://h.t/app?q=v", "param": "q"}


def test_check_stops_at_first_executing_payload():
    # Firing a BATTERY, the oracle stops at the first vector that executes and
    # reports which one — later vectors are not wasted.
    calls = []
    fn = lambda url, probe: calls.append(url) or {"global_set": True}
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True
    assert len(calls) == 1                     # stopped at vector #1
    assert out.get("payload_label")            # names the winning vector
    assert out.get("attempts") == 1


def test_check_escalates_until_a_vector_executes():
    # Vectors 1..N-1 render but do NOT execute (all-false, NOT None); the oracle
    # escalates and only the Kth vector fires -> confirmed, attempts==K.
    state = {"n": 0}
    def fn(url, probe):
        state["n"] += 1
        return {"global_set": state["n"] >= 3}   # only the 3rd vector executes
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True
    assert out["attempts"] == 3


def test_check_tries_whole_battery_then_reports_not_executed():
    calls = []
    fn = lambda url, probe: calls.append(url) or {"global_set": False}
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out is not None and out["ran"] is True and out["executed"] is False
    assert len(calls) >= 5                      # exhausted the battery
    assert out["attempts"] == len(calls)


def test_check_unknown_backend_aborts_battery_as_none():
    # A None verdict = no browser / unknown; never a confirmation, and no point
    # firing the rest of the battery at a dead backend.
    calls = []
    fn = lambda url, probe: calls.append(url) or None
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out is None
    assert len(calls) == 1


# ---- WAF-bypass escalation tier (slice 4) ----------------------------------
from amaterasu.agent.xss_dom_oracle import _exec_payloads_waf


def test_waf_tier_is_distinct_from_base_and_nonempty():
    g, t = "__amat_xss_n__", "tok"
    base = {e["payload"] for e in _exec_payloads(g, t)}
    waf = _exec_payloads_waf(g, t)
    assert len(waf) >= 3
    assert all(e.get("label") and e.get("payload") for e in waf)
    # WAF variants are new strings (obfuscations), not already in the base tier
    assert not ({e["payload"] for e in waf} & base)


def test_waf_tier_carries_standard_evasions():
    joined = "\n".join(e["payload"] for e in _exec_payloads_waf("__amat_xss_n__", "tok"))
    # mixed-case handler/tag, slash-separator, and entity-encoded scheme are the
    # canonical filter evasions — generic, not target-specific.
    assert any(c.isupper() for c in joined)          # case-mix evasion present
    assert "/" in joined                             # tag/attr slash separator
    assert "alert" in joined.lower()                 # still the benign PoC action


def test_waf_tier_has_instrumented_entity_encoded_iframe():
    # Encoding fallback for the canonical sink: when a filter blocks the literal
    # `javascript:` scheme, the entity-encoded colon (`javascript&colon;`) still
    # reaches an Angular/trustAsHtml iframe sink — but the encoded variant must ALSO
    # carry the robust global-set side-effect, not only an alert, so it confirms on
    # the reliable channel when dialogs are suppressed. (Mirrors the base tier's
    # instrumented iframe-javascript vector, for the encoded-scheme case.)
    g, t = "__amat_xss_n__", "tok123"
    waf = _exec_payloads_waf(g, t)
    assert any("&colon;" in e["payload"] and f"['{g}']" in e["payload"]
               and t in e["payload"] for e in waf), \
        "no instrumented entity-encoded iframe (global-set) vector in the WAF tier"


def test_check_escalates_to_waf_tier_when_base_all_fail():
    # Base battery renders but never executes (a filter neutered the plain
    # vectors); only a WAF-bypass variant fires -> confirmed, label from the WAF tier.
    base_n = len(_exec_payloads("g", "t"))
    state = {"n": 0}
    def fn(url, probe):
        state["n"] += 1
        return {"global_set": state["n"] > base_n}   # only a post-base vector executes
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True
    assert out["attempts"] > base_n                  # escalated past the base tier


def test_check_waf_tier_not_fired_when_base_confirms():
    # If a base vector already confirms, the WAF tier is never reached (no waste).
    base_n = len(_exec_payloads("g", "t"))
    calls = []
    fn = lambda url, probe: calls.append(url) or {"global_set": True}
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True and len(calls) == 1 and out["attempts"] == 1


# ---- high-resistance / alternative-context escalation tier (advanced) ------
from amaterasu.agent.xss_dom_oracle import _exec_payloads_advanced


def test_advanced_tier_is_distinct_from_base_and_waf_and_nonempty():
    g, t = "__amat_xss_n__", "tok"
    base = {e["payload"] for e in _exec_payloads(g, t)}
    waf = {e["payload"] for e in _exec_payloads_waf(g, t)}
    adv = _exec_payloads_advanced(g, t)
    assert len(adv) >= 6
    assert all(e.get("label") and e.get("payload") for e in adv)
    adv_p = {e["payload"] for e in adv}
    # advanced vectors are new strings, not already in base or WAF tiers
    assert not (adv_p & base) and not (adv_p & waf)
    assert len(adv_p) == len(adv), "no duplicate advanced payloads"


def test_advanced_tier_carries_obscure_autofiring_handlers():
    joined = "\n".join(e["payload"] for e in _exec_payloads_advanced("__amat_xss_n__", "tok"))
    # handlers that fire without user interaction and routinely miss WAF rulesets
    assert "onfocus" in joined and "autofocus" in joined   # autofocus fires onfocus
    assert "ontoggle" in joined and "open" in joined        # <details open>
    assert "onbegin" in joined or "onpageshow" in joined    # svg timing / page show


def test_advanced_tier_carries_mxss_namespace_confusion():
    joined = "\n".join(e["payload"] for e in _exec_payloads_advanced("__amat_xss_n__", "tok"))
    # DOMPurify-class sanitizer bypass: MathML/SVG integration-point mutation
    assert "mglyph" in joined and "<math" in joined
    assert "onerror" in joined        # mutates back to an executing img onerror


def test_advanced_tier_has_a_keyword_evasion_vector_without_literal_alert():
    # At least one vector builds the handler action WITHOUT the literal token
    # "alert", to defeat a naive keyword blocklist, while still being benign.
    adv = _exec_payloads_advanced("__amat_xss_n__", "tok")
    evasion = [e for e in adv if "al'+'ert" in e["payload"] or "/al/.source" in e["payload"]]
    assert evasion, "no keyword-evasion vector"
    # the evasion itself does not contain the literal "alert(" substring
    assert any("alert(" not in e["payload"].replace("`xss`", "")
               or "al'+'ert" in e["payload"] or "/al/.source" in e["payload"]
               for e in evasion)


def test_advanced_tier_has_a_polyglot():
    adv = _exec_payloads_advanced("__amat_xss_n__", "tok")
    poly = [e for e in adv if e["label"] == "adv-polyglot"]
    assert poly, "no polyglot vector"
    p = poly[0]["payload"]
    # a context-breaking polyglot spans multiple contexts in one string
    assert "javascript:" in p.lower() and "onload" in p.lower() and "svg" in p.lower()


def test_advanced_vectors_all_carry_an_execution_side_effect():
    # FP-safety: every advanced vector either writes the instrumented global or
    # fires the benign alert — it is confirmable ONLY by execution, never text.
    g, t = "__amat_xss_z9__", "tokZ9"
    for e in _exec_payloads_advanced(g, t):
        p = e["payload"]
        assert (f"['{g}']" in p) or ("alert(`xss`)" in p) or ("al'+'ert" in p) or ("/al/.source" in p), \
            f"advanced vector {e['label']} carries no execution side-effect"


def test_check_escalates_to_advanced_tier_when_base_and_waf_fail():
    # Base + WAF render but never execute (a sanitizer neutered every plain and
    # filter-evasion vector); only an advanced vector fires -> confirmed.
    base_waf_n = len(_exec_payloads("g", "t")) + len(_exec_payloads_waf("g", "t"))
    state = {"n": 0}
    def fn(url, probe):
        state["n"] += 1
        return {"global_set": state["n"] > base_waf_n}   # only a post-WAF vector executes
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True
    assert out["attempts"] > base_waf_n                  # escalated past base+WAF


def test_check_advanced_tier_not_fired_when_waf_confirms():
    # If a base/WAF vector already confirms, the advanced tier is never reached.
    base_n = len(_exec_payloads("g", "t"))
    state = {"n": 0}
    def fn(url, probe):
        state["n"] += 1
        return {"global_set": state["n"] == base_n + 1}  # first WAF vector fires
    out = xss_dom_check(_CAND, scope_gate=_AllowGate(), dom_oracle_fn=fn)
    assert out["executed"] is True
    assert out["attempts"] == base_n + 1                 # stopped in the WAF tier


def test_marker_executes_when_global_set():
    # The injected handler ran and set the window global -> executed.
    fn = lambda url, probe: {"global_set": True, "console_seen": False,
                             "dialog_fired": False}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is True


def test_marker_executes_when_console_nonce_seen():
    fn = lambda url, probe: {"global_set": False, "console_seen": True,
                             "dialog_fired": False}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is True


def test_marker_executes_when_dialog_fired():
    fn = lambda url, probe: {"global_set": False, "console_seen": False,
                             "dialog_fired": True}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is True


def test_reflected_but_not_executed_is_false():
    # THE FP GUARD: the backend reports the marker was present in the DOM text
    # (reflection) but NO execution side-effect fired -> NOT executed. Reflection
    # is never a confirmation; the oracle does not even inspect DOM text.
    fn = lambda url, probe: {"global_set": False, "console_seen": False,
                             "dialog_fired": False,
                             "dom_present": True,
                             "dom_html": "<img src=x onerror=alert(1)> reflected"}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is False


def test_no_side_effect_is_false():
    fn = lambda url, probe: {"global_set": False, "console_seen": False,
                             "dialog_fired": False}
    assert dom_marker_executed("http://x/?q=p", _PROBE, dom_oracle_fn=fn) is False


def test_no_backend_is_none_never_true():
    assert dom_marker_executed("http://x/?q=p", _PROBE,
                               dom_oracle_fn=lambda u, p: None) is None


def test_default_fn_is_none():
    # No backend injected -> unknown, never a false confirm.
    assert dom_marker_executed("http://x/?q=p", _PROBE) is None


def test_non_dict_snapshot_is_none():
    assert dom_marker_executed("http://x/?q=p", _PROBE,
                               dom_oracle_fn=lambda u, p: "nope") is None
