from amaterasu.agent.battery.oracle import (
    NullCollaborator,
    OracleResult,
    evaluate,
    normalize_type,
    response_is_judgeable,
)
from amaterasu.agent.battery.schema import OracleSpec


def _resp(body="", status=200, headers=None, elapsed_ms=10):
    return {"status": status, "headers": headers or {}, "body": body, "elapsed_ms": elapsed_ms}


def test_reflection_strong_in_executable_context():
    # F1 fix: landing inside a <script> is not itself proof — the marker must
    # have escaped the quoted JS string it reflected into. Here the payload's
    # own leading quote closes the empty string and the marker lands as bare
    # (unquoted) script code, which IS proof (nothing left to escape).
    spec = OracleSpec(type="reflection", expect="unencoded", marker="ab12cd34")
    payload = '";ab12cd34//'
    resp = _resp(body='<div><script>var x="' + payload + '"</script></div>')
    r = evaluate(spec, baseline=_resp(body="<div></div>"), responses=[resp], marker="ab12cd34",
                payload=payload)
    assert isinstance(r, OracleResult)
    assert r.hit and r.tier == "strong"


def test_reflection_weak_when_encoded():
    spec = OracleSpec(type="reflection", expect="unencoded", marker="ab12cd34")
    resp = _resp(body="value is ab12cd34 shown as text")
    r = evaluate(spec, baseline=_resp(body="value is"), responses=[resp], marker="ab12cd34")
    assert r.hit and r.tier == "weak"


def test_reflection_no_hit_when_marker_in_baseline():
    spec = OracleSpec(type="reflection", marker="ab12cd34")
    resp = _resp(body="ab12cd34")
    r = evaluate(spec, baseline=_resp(body="ab12cd34 already here"), responses=[resp], marker="ab12cd34")
    assert not r.hit  # baseline pre-existence => false-positive trap


def test_sql_error_strong():
    resp = _resp(status=500, body="You have an error in your SQL syntax near")
    r = evaluate(OracleSpec(type="sql-error"), baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_time_strong_requires_two_confirmations():
    base = _resp(elapsed_ms=40)
    slow = _resp(elapsed_ms=5200)
    spec = OracleSpec(type="time", expect="5000")
    r = evaluate(spec, baseline=base, responses=[slow, slow], marker=None)
    assert r.hit and r.tier == "strong"
    r1 = evaluate(spec, baseline=base, responses=[slow], marker=None)
    assert r1.tier == "weak"


def test_ssti_strong_only_after_second_arithmetic():
    spec = OracleSpec(type="diff", expect="49", confirm=[{"expect": "72"}])
    r = evaluate(
        spec,
        baseline=_resp(body="x"),
        responses=[_resp(body="49"), _resp(body="72")],
        marker=None,
    )
    assert r.hit and r.tier == "strong"
    r1 = evaluate(spec, baseline=_resp(body="x"), responses=[_resp(body="49")], marker=None)
    assert r1.tier == "weak"  # single arithmetic => coincidence risk


def test_signature_strong_on_known_bytes():
    resp = _resp(body="[core]\n\trepositoryformatversion = 0")
    r = evaluate(OracleSpec(type="signature", expect="[core]"), baseline=None, responses=[resp], marker=None)
    assert r.hit and r.tier == "strong"


def test_header_oracle_cors_reflect():
    resp = _resp(
        headers={
            "access-control-allow-origin": "https://evil.example",
            "access-control-allow-credentials": "true",
        }
    )
    r = evaluate(
        OracleSpec(type="header", expect="acao-reflects+acac-true", marker="https://evil.example"),
        baseline=None,
        responses=[resp],
        marker="https://evil.example",
    )
    assert r.hit and r.tier == "strong"


def test_open_redirect_requires_marker_host_not_bare_slashes():
    spec = OracleSpec(type="header", expect="location-to-marker", marker="https://evil.example/")
    # benign protocol-relative redirect to a DIFFERENT host -> not a hit
    benign = _resp(headers={"location": "//cdn.good.example/asset.js"}, status=302)
    assert evaluate(spec, baseline=None, responses=[benign], marker="https://evil.example/").tier != "strong"
    # protocol-relative redirect to OUR marker host -> strong
    evil = _resp(headers={"location": "//evil.example/x"}, status=302)
    assert evaluate(spec, baseline=None, responses=[evil], marker="https://evil.example/").hit


def test_oob_weak_with_null_collaborator():
    r = evaluate(
        OracleSpec(type="oob"),
        baseline=None,
        responses=[_resp()],
        marker="tok123",
        collaborator=NullCollaborator(),
    )
    assert r.tier != "strong"


def test_normalize_type_maps_forge_vocab():
    assert normalize_type("reflect") == "reflection"
    assert normalize_type("timing") == "time"
    assert normalize_type("error") == "sql-error"
    assert normalize_type("callback") == "oob"
    assert normalize_type("diff") == "diff"


# --- not-judgeable gate: dead/archive URLs must not score as a reflection ---


def test_marker_echoed_by_404_is_not_a_reflection():
    resp = {"status": 404, "body": "<h1>Not Found</h1> /x?q=MARK123"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 404, "body": "<h1>Not Found</h1>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False
    assert "not-judgeable" in r.evidence["why"]


def test_marker_echoed_by_waf_block_is_not_a_reflection():
    resp = {"status": 403, "body": "Attention Required! Cloudflare Ray ID MARK123"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "ok"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False


def test_judgeable_200_still_scores():
    resp = {"status": 200, "body": "<div>MARK123</div>"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<div></div>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is True


def test_soft_404_body_signature_is_not_judgeable():
    resp = {"status": 200, "body": "<title>Page not found</title> MARK123"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<title>Page not found</title>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False


# --- fix round 1 regressions: the gate must not erase a real, live finding ---


def test_json_body_containing_404_substring_still_scores():
    # "404" appearing as ordinary JSON content (not a soft-404 title/heading)
    # must not be mistaken for a dead/error page.
    resp = {"status": 200,
            "body": '{"id": 404, "name": "Widget", "note": "<script>var a=\'MARK123\'</script>"}'}
    baseline = {"status": 200, "body": '{"id": 404, "name": "Widget"}'}
    r = evaluate(OracleSpec(type="reflection"), baseline=baseline, responses=[resp], marker="MARK123")
    assert r.hit is True


def test_ordinary_copy_containing_not_found_phrase_still_scores():
    # "not found" in ordinary prose (not a soft-404 title/heading) must not be
    # mistaken for a dead/error page.
    resp = {"status": 200,
            "body": "Your session has not found a match <script>var a='MARK123'</script>"}
    baseline = {"status": 200, "body": "Your session has not found a match"}
    r = evaluate(OracleSpec(type="reflection"), baseline=baseline, responses=[resp], marker="MARK123")
    assert r.hit is True


def test_waf_signature_word_in_live_200_body_still_scores():
    # A live 200 page whose branding/footer happens to mention a WAF vendor
    # name must not be refused — is_waf_block_response is status-gated to the
    # blocked-status range, so a 200 response reaches its oracle.
    resp = {"status": 200,
            "body": "Protected by Cloudflare. <script>var a='MARK123'</script>"}
    baseline = {"status": 200, "body": "Protected by Cloudflare."}
    r = evaluate(OracleSpec(type="reflection"), baseline=baseline, responses=[resp], marker="MARK123")
    assert r.hit is True


def test_time_oracle_evidence_carries_the_observed_statuses():
    # R4(d): a reviewer judging a time-based finding needs to know whether
    # the slow responses were ordinary 200s or e.g. 500 timeouts/edge
    # blocks, without re-reading the raw responses list by hand.
    base = _resp(elapsed_ms=40, status=200)
    slow_ok = _resp(elapsed_ms=5200, status=200)
    slow_blocked = _resp(elapsed_ms=5300, status=403)
    spec = OracleSpec(type="time", expect="5000")
    r = evaluate(spec, baseline=base, responses=[slow_ok, slow_blocked], marker=None)
    assert r.hit and r.tier == "strong"
    assert r.evidence["statuses"] == [200, 403]


def test_time_oracle_scores_even_when_status_is_blocked():
    # Pins the time-oracle exemption against an actually-blocked status (not
    # just the default status=200 every other time test uses) — a blocked
    # response still carries real latency.
    base = {"status": 200, "body": "", "elapsed_ms": 40}
    slow = {"status": 403, "body": "Forbidden", "elapsed_ms": 5200}
    spec = OracleSpec(type="time", expect="5000")
    r = evaluate(spec, baseline=base, responses=[slow, slow], marker=None)
    assert r.hit and r.tier == "strong"


def test_encoded_reflection_next_to_page_markup_is_weak():
    body = "<div>&lt;/x MARK123&gt;</div>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<div></div>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="'\"></xMARK123>")
    assert r.hit is True and r.tier == "weak"
    assert r.evidence["context"] == "inert"


def test_unencoded_breakout_is_strong():
    body = "<div></xMARK123></div>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<div></div>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="'\"></xMARK123>")
    assert r.hit is True and r.tier == "strong"


def test_executable_context_strong_without_payload_when_not_trapped_in_a_string():
    # F1 fix: without a payload we cannot evaluate a quote breakout, but a
    # marker that lands as BARE script code (no surrounding quote at all)
    # needs no breakout evidence — there's no string to have escaped.
    body = "<script>MARK123=1</script>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<script></script>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123")
    assert r.tier == "strong"
    assert r.evidence["context"] == "executable"


def test_executable_context_trapped_in_quoted_string_without_payload_is_weak_not_strong():
    # F1a mutation-proof case: the exact bug this fix closes — landing inside
    # ANY <script> used to be unconditionally strong with no check that the
    # marker ever escaped its surrounding quoted string literal.
    body = "<script>var a='MARK123'</script>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<script></script>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123")
    assert r.hit is True and r.tier == "weak"
    assert r.evidence["context"] == "executable"


# --- I1: oob is exempt from the not-judgeable gate — proof lives in the
# collaborator callback, not the in-band response. A blind SSRF to a metadata
# URL very often comes back 403/404/500 in-band even when the callback fired.


class _AlwaysPolledCollaborator:
    def new_token(self):
        return ("tok123", "collab.example")

    def polled(self, token):
        return True


def test_oob_strong_behind_a_404_in_band_response():
    resp = {"status": 404, "body": "<h1>Not Found</h1>"}
    r = evaluate(OracleSpec(type="oob"), baseline=None, responses=[resp],
                 marker="tok123", collaborator=_AlwaysPolledCollaborator())
    assert r.hit is True and r.tier == "strong"
    assert r.otype == "oob"


# --- I2: the gate reads responses[0] only; a dead CONFIRM send (responses[1+])
# must not discard a live primary finding or blind a diff secondary that IS
# the positive differential.


def test_live_primary_reflection_survives_a_dead_confirm_response():
    payload = "';MARK123//"
    live = {"status": 200, "body": "<script>var a='" + payload + "'</script>"}
    dead_confirm = {"status": 404, "body": "<h1>Not Found</h1>"}
    r = evaluate(OracleSpec(type="reflection"),
                 baseline={"status": 200, "body": "<script></script>"},
                 responses=[live, dead_confirm], marker="MARK123", payload=payload)
    assert r.hit is True and r.tier == "strong"


def test_boolean_sqli_len_differs_scores_when_false_branch_is_a_404():
    true_branch = {"status": 200, "body": "<html>" + ("row " * 50) + "</html>"}
    false_branch = {"status": 404, "body": "<h1>Not Found</h1>"}
    spec = OracleSpec(type="diff", expect="len-differs")
    r = evaluate(spec, baseline=None, responses=[true_branch, false_branch], marker=None)
    assert r.hit is True and r.tier == "strong"
    assert r.evidence["mode"] == "bool-len"


# --- T1 (R1/R2): the judgeability gate must not refuse a real executable-context
# reflection just because the status is 404/410 or the heading says "access
# denied" — the gate must exempt an in-<script> reflection entirely, and must
# not treat an authorization page as a dead/archive URL.


def test_marker_in_script_on_404_is_strong_not_refused():
    payload = "';MARK123//"
    body = "<h1>Not Found</h1><script>var p='" + payload + "'</script>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 404, "body": "<h1>Not Found</h1>"},
                 responses=[{"status": 404, "body": body}], marker="MARK123", payload=payload)
    assert r.hit is True and r.tier == "strong"
    assert r.evidence["context"] == "executable"


def test_access_denied_heading_with_executable_reflection_is_strong():
    payload = '";MARK123//'
    body = '<h1>Access denied</h1><script>var x="' + payload + '"</script>'
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<h1>Access denied</h1>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123", payload=payload)
    assert r.hit is True and r.tier == "strong"
    assert r.evidence["context"] == "executable"


def test_bare_404_body_text_echo_without_executable_context_still_refused():
    # Same shape as test_marker_echoed_by_404_is_not_a_reflection above: a dead
    # archive URL whose 404 page echoes the marker in plain body text (not
    # inside a script) must still be refused — the executable-context
    # exemption must not blanket-exempt every 404.
    resp = {"status": 404, "body": "<h1>Not Found</h1> plain text echo MARK123 more boilerplate copy here"}
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 404, "body": "<h1>Not Found</h1>"},
                 responses=[resp], marker="MARK123")
    assert r.hit is False
    assert "not-judgeable" in r.evidence["why"]


# --- T2 (R3/R4): reflection breakout must be positional, not set-membership —
# a benign attribute/path reflection must not score `strong`, and a payload the
# server decodes and reflects raw must not lose `strong`.


def test_attribute_value_reflection_is_not_a_tag_breakout():
    body = '<input value="MARK123" />'
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": '<input value="" />'},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="'\"></x{marker}>".replace("{marker}", "MARK123"))
    assert r.hit is True and r.tier == "weak"
    assert r.evidence["context"] == "inert"


def test_url_path_reflection_is_not_a_tag_breakout():
    body = '<img src="/u/MARK123/avatar">'
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": '<img src="/u/avatar">'},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="'\"></x{marker}>".replace("{marker}", "MARK123"))
    assert r.hit is True and r.tier == "weak"
    assert r.evidence["context"] == "inert"


def test_url_encoded_payload_decoded_and_reflected_raw_is_strong():
    body = "<div></xMARK123></div>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<div></div>"},
                 responses=[{"status": 200, "body": body}], marker="MARK123",
                 payload="%27%22%3E%3C%2FxMARK123%3E")
    assert r.hit is True and r.tier == "strong"
    assert r.evidence["context"] == "tag-breakout"


# --- F1 mutation-proof: review-hunter.md's exact breaking examples ----------


def test_F1a_escaped_quote_in_script_is_weak_not_fabricated_strong():
    # Review's exact breaking pair: js-string-breakout's payload contains no
    # </> at all, so landing in a <script> used to be its ONLY path to
    # `strong` — with no check that the quote survived. Here the server
    # escapes the payload's quote with a backslash: the string was never
    # actually broken out of.
    marker = "xab12cd34"
    payload = "\\';x" + marker + "//"  # server-escaped: \\' before ;x<marker>//
    body = "<html><head><script>window.__Q__ = '" + payload + "';</script></head></html>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<html></html>"},
                 responses=[{"status": 200, "body": body}], marker=marker, payload=payload)
    assert r.hit is True and r.tier == "weak"


def test_F1a_json_ld_script_reflection_is_weak_not_strong():
    # Review's second F1a example: ANY <script> element (including
    # non-executable JSON-LD) used to unconditionally promote to strong.
    marker = "MARKER"
    body = '<script type="application/ld+json">{"query":"' + marker + '"}</script>'
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<script></script>"},
                 responses=[{"status": 200, "body": body}], marker=marker)
    assert r.hit is True and r.tier == "weak"
    assert r.evidence["context"] == "executable"


def test_F1b_lone_survived_gt_in_text_node_is_not_a_tag_breakout():
    # Review's exact F1b breaking pair: a filter that encodes '<' and quotes
    # but passes '>' through used to satisfy the old ±2-isolated-offset
    # check on a lone, inert '>' with no '<' anywhere nearby.
    marker = "xab12cd34"
    payload = '"><' + marker + ">"
    body = '<div class="hdr">&quot;&gt;&lt;' + marker + "></div>"
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": '<div class="hdr"></div>'},
                 responses=[{"status": 200, "body": body}], marker=marker, payload=payload)
    assert r.hit is True and r.tier == "weak"


# --- F2 mutation-proof: a real breakout must not be refused by the gate ----


def test_F2_breakout_on_404_not_found_is_not_refused():
    # Review's A1 scenario: a surviving tag-breakout on a 404/410 page used
    # to be refused by the not-judgeable gate before `_reflection` got a
    # chance to score it, because the OLD exemption covered only the
    # executable branch.
    marker = "xab12cd34"
    payload = '"><' + marker + ">"
    body = ('<html><head><title>404 Not Found</title></head><body>'
            '<h1>Not Found</h1><p>No page for "><' + marker + '></p></body></html>')
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 404, "body": "<h1>Not Found</h1>"},
                 responses=[{"status": 404, "body": body}], marker=marker, payload=payload)
    assert r.hit is True and r.tier == "strong"


def test_F2_breakout_on_200_user_not_found_heading_is_not_refused():
    # Review's A2 scenario: the exact "not found" twin of the "access
    # denied" mistake T1 removed — a live 200 page whose <h1> itself says
    # "... not found" must not override a positive breakout signal.
    marker = "xab12cd34"
    payload = '"><' + marker + ">"
    body = '<html><body><h1>User "><' + marker + '> not found</h1></body></html>'
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 200, "body": "<h1>Account</h1>"},
                 responses=[{"status": 200, "body": body}], marker=marker, payload=payload)
    assert r.hit is True and r.tier == "strong"


def test_F2_breakout_on_sparse_404_boilerplate_is_not_refused():
    # Review's A3 scenario: the 404-empty boilerplate-length test strips
    # tags before measuring, so a sparse 404 whose ONLY real content is the
    # reflected breakout tag used to read as empty and get refused.
    marker = "xab12cd34"
    payload = '"><' + marker + ">"
    body = "<h1>Not found</h1>" + payload
    r = evaluate(OracleSpec(type="reflection"), baseline={"status": 404, "body": "<h1>Not found</h1>"},
                 responses=[{"status": 404, "body": body}], marker=marker, payload=payload)
    assert r.hit is True and r.tier == "strong"


# --- F3 mutation-proof: a CF-fronted real error page must still be judged --


def test_F3_cf_fronted_sql_error_500_is_judged_not_refused_as_waf():
    body = ("<html><body><h1>Internal Server Error</h1>"
            "<p>You have an error in your SQL syntax near 'OR 1=1'</p>"
            '<script defer src="https://static.cloudflareinsights.com/beacon.min.js"></script>'
            "</body></html>")
    r = evaluate(OracleSpec(type="sql-error"), baseline=None,
                 responses=[{"status": 500, "body": body}], marker=None)
    assert r.hit is True and r.tier == "strong"


def test_F3_cf_fronted_403_authz_page_is_judgeable():
    body = ("<html><body><h1>You do not have permission to view this resource.</h1>"
            "<p>Reference: 7f3a123456</p>"
            '<script defer src="https://static.cloudflareinsights.com/beacon.min.js"></script>'
            "</body></html>")
    judgeable, reason = response_is_judgeable({"status": 403, "body": body})
    assert judgeable is True


def test_F3_genuine_cloudflare_challenge_page_still_refused():
    body = ("<html><head><title>Attention Required! | Cloudflare</title></head>"
            "<body>Ray ID: 7f3a123456 blocked — checking your browser before accessing "
            "the website. cf_chl_opt = {};</body></html>")
    judgeable, reason = response_is_judgeable({"status": 403, "body": body})
    assert judgeable is False
    assert reason == "waf-block"


def test_invalid_accepted_caps_at_weak_with_no_field_to_verify():
    # No `iv_field` on the spec (not an IIV-mutation template, or a stray
    # status-only use): accepted is never proof by itself, with or without
    # a marker string sitting somewhere in a body -- a substring/marker
    # check in EITHER the confirm or the primary body (the Wave-1 false-
    # strong paths three review lenses killed) must never promote this to
    # `strong`.
    spec = OracleSpec(type="invalid-accepted", marker="iiv-mark-1")
    for responses in (
        [_resp(body="ok created resource", status=201)],                       # no marker anywhere
        [_resp(body="ok created resource", status=201),
         _resp(body='{"price": "iiv-mark-1"}', status=200)],                     # marker in confirm
        [_resp(body='{"price": "iiv-mark-1"}', status=201)],                     # marker echoed in primary
    ):
        r = evaluate(spec, baseline=_resp(body="ok baseline body", status=200),
                     responses=responses, marker="iiv-mark-1")
        assert r.hit and r.tier == "weak" and r.otype == "invalid-accepted"
        assert r.tier != "strong"
        assert r.evidence["why"] == "accepted-no-field-to-verify"


def test_invalid_accepted_strong_only_on_structural_confirm_get_persistence():
    # The real Task-3 strong-path: baseline 2xx + invalid-primary 2xx + a
    # confirm-GET record whose own `field` matches the injected `value`
    # (structural, not substring) AND the baseline record does not already
    # carry that value.
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline = _resp(body='{"id": 1, "rating": 1}', status=201)
    primary = _resp(body='{"id": 2, "rating": -1}', status=201)
    confirm = _resp(body='{"id": 2, "rating": -1}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="-1", created_id="2")
    assert r.hit and r.tier == "strong" and r.otype == "invalid-accepted"
    assert r.evidence["field"] == "rating"
    assert r.evidence["confirmed_value"] == -1


def test_invalid_accepted_weak_when_confirm_shows_value_not_persisted():
    # The server accepted (2xx) but clamped/ignored the invalid value --
    # the confirm record shows the ORIGINAL/valid value, not the injected
    # one. Must never be strong: status-only acceptance proves nothing.
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline = _resp(body='{"id": 1, "rating": 1}', status=201)
    primary = _resp(body='{"id": 2, "rating": -1}', status=201)
    confirm = _resp(body='{"id": 2, "rating": 1}', status=200)  # clamped back
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="-1")
    assert r.tier == "weak"
    assert r.evidence["why"] == "accepted-not-structurally-confirmed"


def test_invalid_accepted_weak_on_mass_assignment_ignored_field():
    # Admin Registration-shaped probe: the server silently drops the
    # unexpected `isAdmin` field rather than rejecting the request. The
    # confirm record simply never carries the key -- never strong.
    spec = OracleSpec(type="invalid-accepted", iv_field="isAdmin", iv_value=True)
    baseline = _resp(body='{"id": 1, "email": "a@b.com"}', status=201)
    primary = _resp(body='{"id": 2, "email": "c@d.com"}', status=201)
    confirm = _resp(body='{"id": 2, "email": "c@d.com"}', status=200)  # no isAdmin key
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="True")
    assert r.tier == "weak"
    assert r.evidence["why"] == "accepted-not-structurally-confirmed"


def test_invalid_accepted_weak_on_2xx_validation_rejection_that_echoes_input():
    # A validation-REJECTION dressed as 2xx (e.g. `200 {"success": false,
    # "comment": "<the invalid value>"}`): the PRIMARY body echoes the
    # invalid value, but that must never substitute for a structural
    # confirm-GET match -- the oracle never even looks at the primary body
    # for this check.
    spec = OracleSpec(type="invalid-accepted", iv_field="comment", iv_value="")
    baseline = _resp(body='{"id": 1, "comment": "x"}', status=201)
    primary = _resp(body='{"success": false, "comment": ""}', status=200)
    confirm = _resp(body='{"id": 1, "comment": "x"}', status=200)  # unchanged record
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="")
    assert r.tier == "weak"
    assert r.evidence["why"] == "accepted-not-structurally-confirmed"


def test_invalid_accepted_weak_when_no_confirm_record_recoverable():
    # No id/Location recoverable on the primary -> executor sends no
    # confirm-GET at all -> `responses` has length 1. Must cap at weak,
    # never fall back to reading the primary body as if it were the
    # confirm (that is exactly the primary-echo path Wave-1 killed).
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline = _resp(body='{"id": 1, "rating": 1}', status=201)
    primary = _resp(body='{"rating": -1}', status=201)  # no id, no Location
    r = evaluate(spec, baseline=baseline, responses=[primary], marker="-1")
    assert r.tier == "weak"
    assert r.evidence["why"] == "accepted-no-confirm-record"


def test_invalid_accepted_strong_for_empty_required_field_despite_falsy_value():
    # Spec "## Adjudication" item C: an empty-string injected value is
    # FALSY in Python -- `if marker:`/`if value:` would silently treat it
    # as "no claim to check". The real check (`confirmed_value == value`)
    # must not fall into that trap: "" == "" is a real, provable match.
    spec = OracleSpec(type="invalid-accepted", iv_field="username", iv_value="")
    baseline = _resp(body='{"id": 1, "username": "x"}', status=201)
    primary = _resp(body='{"id": 2, "username": ""}', status=201)
    confirm = _resp(body='{"id": 2, "username": ""}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="", created_id="2")
    assert r.tier == "strong"
    assert r.evidence["confirmed_value"] == ""


def test_invalid_accepted_none_when_primary_rejected():
    spec = OracleSpec(type="invalid-accepted")
    r = evaluate(spec, baseline=_resp(body="ok baseline body", status=200),
                 responses=[_resp(body='{"error":"invalid value for field"}', status=400)], marker=None)
    assert not r.hit and r.tier == "none"
    assert r.evidence["why"] == "primary-rejected"


def test_invalid_accepted_none_when_baseline_itself_rejected():
    spec = OracleSpec(type="invalid-accepted")
    r = evaluate(spec, baseline=_resp(body='{"error":"bad request"}', status=400),
                 responses=[_resp(body="ok accepted something", status=200)], marker=None)
    assert not r.hit and r.tier == "none"
    assert r.evidence["why"] == "baseline-not-2xx"


def test_invalid_accepted_none_when_baseline_is_none_distinguished_from_non_2xx():
    # Wave-1 review finding 9: "no contrast available at all" (baseline is
    # None) must be reported distinctly from "baseline present but non-2xx".
    spec = OracleSpec(type="invalid-accepted")
    r = evaluate(spec, baseline=None,
                 responses=[_resp(body="ok accepted something", status=200)], marker=None)
    assert not r.hit and r.tier == "none"
    assert r.evidence["why"] == "no-baseline-contrast"


# ---- security F1 fix: symmetric, POSITIVE baseline contrast ---------------
# (the repro at the top of this review round: S1 stale/unrelated record, S2
# non-JSON baseline, S4 server-default-equals-injected -- MUST NOT be
# `strong`; S3, the genuine positive-contrast case, MUST stay `strong`.)


def test_invalid_accepted_weak_not_strong_when_baseline_record_has_no_such_field():
    # S1/S4 shape: the baseline record parses fine but simply never carries
    # the target field at all (a server-default/optional column, or an
    # unrelated/stale record). The OLD bug: `_MISSING != value` is always
    # True in Python, so an absent field silently counted as "proven
    # different from baseline" -- a false `strong`.
    spec = OracleSpec(type="invalid-accepted", iv_field="bio", iv_value="")
    baseline = _resp(body='{"id": 1}', status=201)                      # no "bio" key at all
    confirm = _resp(body='{"id": 99, "bio": "", "name": "someone-else"}', status=200)
    primary = _resp(body='{"id": 99}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="")
    assert r.tier != "strong"
    assert r.evidence["why"] == "baseline-field-absent"
    assert r.evidence["baseline_value"] == "<absent>"


def test_invalid_accepted_weak_not_strong_when_baseline_is_non_json():
    # S2 shape: a non-JSON (plain-HTML) baseline write response/record can
    # never be read back structurally -- never treat "could not check" as
    # "it was absent" (proof).
    spec = OracleSpec(type="invalid-accepted", iv_field="bio", iv_value="")
    baseline = _resp(body="<html>ok</html>", status=200)
    confirm = _resp(body='{"id": 50, "bio": ""}', status=200)
    primary = _resp(body='{"id": 50}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="")
    assert r.tier != "strong"
    assert r.evidence["why"] == "baseline-record-unparseable"


def test_invalid_accepted_strong_still_fires_on_genuine_positive_contrast():
    # S3 control: the fix must not become so conservative it kills the real
    # positive case -- baseline record PRESENT with a DIFFERENT value, and
    # the confirm record structurally matches the injected one.
    spec = OracleSpec(type="invalid-accepted", iv_field="bio", iv_value="")
    baseline = _resp(body='{"id": 1, "bio": "x"}', status=201)
    confirm = _resp(body='{"id": 50, "bio": ""}', status=200)
    primary = _resp(body='{"id": 50}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="", created_id="50")
    assert r.tier == "strong"
    assert r.evidence["why"] == "persisted-and-differs-from-baseline-record"


def test_invalid_accepted_prefers_the_confirm_gotten_baseline_record_when_given():
    # The executor's own confirm-GET'd baseline record (security F1,
    # symmetric with the primary's own confirm-GET) is authoritative over
    # a bare/minimal baseline WRITE-response echo.
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline_write = _resp(body='{"id": 1}', status=201)          # no `rating` echoed on write
    baseline_record = _resp(body='{"id": 1, "rating": 1}', status=200)  # the real confirm-GET
    primary = _resp(body='{"id": 2, "rating": -1}', status=201)
    confirm = _resp(body='{"id": 2, "rating": -1}', status=200)
    r = evaluate(spec, baseline=baseline_write, responses=[primary, confirm], marker="-1",
                 baseline_confirm=baseline_record, created_id="2")
    assert r.hit and r.tier == "strong"
    assert r.evidence["why"] == "persisted-and-differs-from-baseline-record"


def test_invalid_accepted_weak_when_confirm_record_shares_baseline_id_stale():
    # Correlation guard (security F1 minor): a confirm-GET that lands on the
    # SAME id as the baseline record (an echoed/stale id, a cache artifact,
    # or a confused id-extraction) can never stand in for an independent
    # second write's own persisted state, even if its field value would
    # otherwise satisfy the equality check.
    spec = OracleSpec(type="invalid-accepted", iv_field="bio", iv_value="")
    baseline = _resp(body='{"id": 1, "bio": "x"}', status=201)
    primary = _resp(body='{"id": 1}', status=200)
    confirm = _resp(body='{"id": 1, "bio": ""}', status=200)   # SAME id as baseline
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="", created_id="1")
    assert r.tier == "weak"
    assert r.evidence["why"] == "confirm-record-not-correlated-stale-id"


def test_invalid_accepted_evidence_distinguishes_absent_from_json_null():
    # Security minor: a bare `None` in evidence is ambiguous between "the
    # key was never there" and "the key is there and literally `null`" --
    # these must be distinguishable without re-reading the raw body.
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=None)
    baseline = _resp(body='{"id": 1, "rating": 1}', status=201)
    primary = _resp(body='{"id": 2, "rating": null}', status=201)
    confirm = _resp(body='{"id": 2, "rating": null}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="None", created_id="2")
    assert r.tier == "strong"
    assert r.evidence["confirmed_value"] is None          # real JSON null, not absent

    spec2 = OracleSpec(type="invalid-accepted", iv_field="missingfield", iv_value=None)
    confirm2 = _resp(body='{"id": 2}', status=200)         # the key is genuinely absent
    r2 = evaluate(spec2, baseline=baseline, responses=[primary, confirm2], marker="None")
    assert r2.evidence["confirmed_value"] == "<absent>"
    assert r2.tier != "strong"


def test_invalid_accepted_data_envelope_unwrapped_on_both_sides():
    # bug-hunter F1, pure-oracle level: Juice Shop (finale REST) wraps every
    # record as `{"status": "success", "data": {...}}` on BOTH the
    # confirm-GET and the baseline record -- a flat-body fixture is the
    # trap that made this silently never fire on a real app.
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline = _resp(body='{"status":"success","data":{"id": 1, "rating": 1}}', status=201)
    primary = _resp(body='{"status":"success","data":{"id": 2, "rating": -1}}', status=201)
    confirm = _resp(body='{"status":"success","data":{"id": 2, "rating": -1}}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="-1", created_id="2")
    assert r.hit and r.tier == "strong"
    assert r.evidence["confirmed_value"] == -1


def test_invalid_accepted_data_envelope_list_form_unwrapped():
    # The `"data": [{...}]` list-of-one shape (a GET-by-id-via-query style
    # response) must unwrap to its first element.
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline = _resp(body='{"status":"success","data":[{"id": 1, "rating": 1}]}', status=201)
    primary = _resp(body='{"status":"success","data":[{"id": 2, "rating": -1}]}', status=201)
    confirm = _resp(body='{"status":"success","data":[{"id": 2, "rating": -1}]}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="-1", created_id="2")
    assert r.hit and r.tier == "strong"


# ---- final fix loop A: collection / stale / pre-existing record can never be strong ----
# (security Findings 1-3; Juice-Shop finale-REST envelope shapes throughout)


def test_invalid_accepted_multi_element_data_list_is_a_collection_not_a_record_weak():
    # A collection-returning endpoint (unknown id -> finale-REST returns the
    # WHOLE collection): `data[0]` is an UNRELATED pre-existing record that
    # happens to carry role == "admin". Must cap at weak, never strong.
    spec = OracleSpec(type="invalid-accepted", iv_field="role", iv_value="admin")
    baseline = _resp(body='{"status":"success","data":{"id": 1, "role": "customer"}}', status=201)
    primary = _resp(body='{"status":"success","data":{"id": 7, "role": "customer"}}', status=201)
    confirm = _resp(body='{"status":"success","data":['
                         '{"id": 1, "role": "admin"}, {"id": 2, "role": "customer"}]}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="admin",
                 created_id="7")
    assert r.tier == "weak"
    assert r.evidence["why"] == "accepted-no-confirm-record"


def test_invalid_accepted_empty_data_list_is_weak():
    spec = OracleSpec(type="invalid-accepted", iv_field="role", iv_value="admin")
    baseline = _resp(body='{"status":"success","data":{"id": 1, "role": "customer"}}', status=201)
    primary = _resp(body='{"status":"success","data":{"id": 7, "role": "customer"}}', status=201)
    confirm = _resp(body='{"status":"success","data":[]}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="admin",
                 created_id="7")
    assert r.tier == "weak"


def test_invalid_accepted_confirm_record_id_must_equal_created_id():
    # A single-record confirm whose id != the id our own invalid write
    # created is a stale/pre-existing record standing in -- weak.
    spec = OracleSpec(type="invalid-accepted", iv_field="role", iv_value="admin")
    baseline = _resp(body='{"status":"success","data":{"id": 1, "role": "customer"}}', status=201)
    primary = _resp(body='{"status":"success","data":{"id": 7, "role": "customer"}}', status=201)
    confirm = _resp(body='{"status":"success","data":{"id": 3, "role": "admin"}}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="admin",
                 created_id="7")
    assert r.tier == "weak"
    assert r.evidence["why"] == "confirm-record-not-correlated-id-mismatch"


def test_invalid_accepted_underscore_id_is_compared_too():
    # Security Finding 3: a Mongo-style `_id` record must be correlated as
    # strictly as an `id` record (the old guard keyed on "id" only).
    spec = OracleSpec(type="invalid-accepted", iv_field="role", iv_value="admin")
    baseline = _resp(body='{"status":"success","data":{"_id": "a1", "role": "customer"}}', status=201)
    primary = _resp(body='{"status":"success","data":{"_id": "b2", "role": "customer"}}', status=201)
    stale = _resp(body='{"status":"success","data":{"_id": "zz", "role": "admin"}}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, stale], marker="admin",
                 created_id="b2")
    assert r.tier == "weak"
    assert r.evidence["why"] == "confirm-record-not-correlated-id-mismatch"
    same_as_baseline = _resp(body='{"status":"success","data":{"_id": "a1", "role": "admin"}}', status=200)
    r2 = evaluate(spec, baseline=baseline, responses=[primary, same_as_baseline], marker="admin",
                  created_id="a1")
    assert r2.tier == "weak"
    assert r2.evidence["why"] == "confirm-record-not-correlated-stale-id"
    ok = _resp(body='{"status":"success","data":{"_id": "b2", "role": "admin"}}', status=200)
    r3 = evaluate(spec, baseline=baseline, responses=[primary, ok], marker="admin", created_id="b2")
    assert r3.tier == "strong"


def test_invalid_accepted_no_created_id_never_strong():
    spec = OracleSpec(type="invalid-accepted", iv_field="rating", iv_value=-1)
    baseline = _resp(body='{"status":"success","data":{"id": 1, "rating": 1}}', status=201)
    primary = _resp(body='{"status":"success","data":{"id": 2, "rating": -1}}', status=201)
    confirm = _resp(body='{"status":"success","data":{"id": 2, "rating": -1}}', status=200)
    r = evaluate(spec, baseline=baseline, responses=[primary, confirm], marker="-1")
    assert r.tier == "weak"
    assert r.evidence["why"] == "confirm-record-not-correlated-no-id"
