"""Tests for agent/battery/loader.py's match_templates -- R6
(docs/superpowers/plans/2026-10-24-request-corpus-pipeline.md): bind on the
param_patterns BUCKET a corpus item carries, not on an exact param-NAME hit
against a 56-entry param_profile list across the shipped templates.
"""
from __future__ import annotations

from amaterasu.agent.battery.loader import load_template_file, load_templates, match_templates
from amaterasu.agent.battery.schema import Match, OracleSpec, Send, Template


def _tpl(*, tid="t", vuln_class="idor", class_profile=None, param_profile=None,
        tier="weak"):
    return Template(
        id=tid, vuln_class=vuln_class,
        match=Match(tech_sig=["*"],
                   param_profile=list(param_profile or []),
                   class_profile=list(class_profile if class_profile is not None else [])),
        send=Send(method="GET", inject_at="param"),
        oracle=OracleSpec(type="diff"),
        tier=tier,
    )


def _ep(*, url, param, vuln_class, params=None):
    return {"method": "GET", "path": "/", "url": url,
           "params": params if params is not None else [param],
           "param": param, "vuln_class": vuln_class}


def test_non_canonical_orderid_param_binds_via_the_idor_bucket():
    """A template that declares class_profile=['idor'] must bind to an
    endpoint whose vuln_class is 'idor', regardless of the param's own
    name -- 'orderId' is not in any hardcoded param_profile list, but
    param_patterns.classify() already bucketed it as idor upstream."""
    t = _tpl(vuln_class="idor", class_profile=["idor"])
    ep = _ep(url="https://h/orders?orderId=1", param="orderId", vuln_class="idor")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1
    assert out[0][0] is t
    assert out[0][1]["bound_param"] == "orderId"


def test_non_canonical_redirect_url_param_binds_via_open_redirect_bucket():
    t = _tpl(vuln_class="open-redirect", class_profile=["open-redirect"])
    ep = _ep(url="https://h/go?redirect_url=1", param="redirect_url",
            vuln_class="open-redirect")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1
    assert out[0][1]["bound_param"] == "redirect_url"


def test_generic_bucket_param_binds_nothing_but_is_not_dropped_by_match_templates():
    """A param_patterns-unbucketed ('generic') endpoint must bind to NO
    class template (no template claims the generic bucket) -- but
    match_templates itself never drops the endpoint; it is simply absent
    from this template's own output. Reported upstream (assemble()'s own
    deduped/dropped counters), never silently vanished here."""
    t = _tpl(vuln_class="idor", class_profile=["idor"])
    ep = _ep(url="https://h/x?zzz=1", param="zzz", vuln_class="generic")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert out == []


def test_class_profile_never_double_binds_an_endpoint_already_param_profile_bound():
    """An endpoint that matches BOTH param_profile (exact name) and
    class_profile (bucket) for the same template must be bound exactly
    once, never twice (which would double-send the same template)."""
    t = _tpl(vuln_class="idor", class_profile=["idor"], param_profile=["id"])
    ep = _ep(url="https://h/x?id=1", param="id", vuln_class="idor")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1


def test_param_profile_still_binds_independent_of_class_profile():
    """param_profile keeps working standalone (ranking-boost signal, R6) --
    an endpoint whose vuln_class does NOT match class_profile but whose
    param NAME is in param_profile still binds."""
    t = _tpl(vuln_class="idor", class_profile=["idor"], param_profile=["id"])
    ep = _ep(url="https://h/x?id=1", param="id", vuln_class="generic")
    out = match_templates([t], host_tech={}, endpoints=[ep])
    assert len(out) == 1
    assert out[0][1]["bound_param"] == "id"


def test_a_real_shipped_template_gets_its_class_profile_default_from_vuln_class():
    """No YAML edits required: an existing seed template's class_profile
    defaults to its own vuln_class, when that normalizes into a
    param_patterns bucket -- verified via the real loader, not a
    hand-built Template."""
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-ssrf\n"
            "vuln_class: ssrf\n"
            "match:\n"
            "  param_profile: [url]\n"
            "send:\n"
            "  method: GET\n"
            "  inject_at: param\n"
            "oracle:\n"
            "  type: diff\n"
        )
        t = load_template_file(p)
    assert t.match.class_profile == ["ssrf"]


def test_explicit_class_profile_in_yaml_overrides_the_vuln_class_default():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-multi\n"
            "vuln_class: ssrf\n"
            "match:\n"
            "  class_profile: [ssrf, lfi]\n"
            "send:\n"
            "  method: GET\n"
            "  inject_at: param\n"
            "oracle:\n"
            "  type: diff\n"
        )
        t = load_template_file(p)
    assert t.match.class_profile == ["ssrf", "lfi"]


def test_vuln_class_outside_buckets_gets_no_default_class_profile():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-hhi\n"
            "vuln_class: host-header-injection\n"
            "match:\n"
            "  param_profile: []\n"
            "send:\n"
            "  method: GET\n"
            "  inject_at: header\n"
            "  header_name: Host\n"
            "oracle:\n"
            "  type: diff\n"
        )
        t = load_template_file(p)
    assert t.match.class_profile == []

# ---- improper-input-validation (IIV) binding -------------------------------


def _iiv_tpl(*, mutation="negative-zero", field_names=None, field_types=None,
            extra_field=None, tid="iiv-t"):
    return Template(
        id=tid, vuln_class="improper-input-validation",
        match=Match(tech_sig=["*"], class_profile=["improper-input-validation"]),
        send=Send(method="POST", inject_at="body", content_type="application/json",
                 mutation=mutation,
                 mutation_field_names=list(field_names or []),
                 mutation_field_types=list(field_types or []),
                 mutation_extra_field=extra_field),
        oracle=OracleSpec(type="invalid-accepted"),
        tier="weak", safety="minimal-write",
    )


def _corpus_endpoint(*, cls="improper-input-validation", has_body, body_shape=None,
                     url="https://h/api/Feedbacks"):
    """An endpoint dict shaped like `orchestrator._corpus_endpoints`'s own
    output -- `body_shape` carries the dotted-field -> type map
    `agent/corpus.py`'s request corpus builds from a real captured body;
    `has_body=False` means the corpus observed NO body at all for this
    endpoint (the common case before any body-capturing phase has run)."""
    return {"method": "POST", "path": "/api/Feedbacks", "url": url,
           "params": [], "param": None, "inject_at": "body", "vuln_class": cls,
           "body_shape": (body_shape or {"rating": "int", "comment": "str"})
                         if has_body else None}


def test_iiv_template_binds_only_to_endpoint_with_observed_body():
    t = _iiv_tpl(mutation="negative-zero", field_names=["rating"], field_types=["int", "float"])
    ep_with_body = _corpus_endpoint(has_body=True)
    ep_no_body = _corpus_endpoint(has_body=False)
    bound = match_templates([t], host_tech={}, endpoints=[ep_with_body])
    assert bound and bound[0][0] is t
    assert match_templates([t], host_tech={}, endpoints=[ep_no_body]) == []


def test_iiv_template_does_not_bind_without_a_compatible_field_type():
    # negative-zero needs an int/float field; this endpoint's observed body
    # is string-only (e.g. a username/email registration form) -- no
    # compatible field, so the template must not bind here even though a
    # body WAS observed.
    t = _iiv_tpl(mutation="negative-zero", field_names=["rating"], field_types=["int", "float"])
    ep = _corpus_endpoint(has_body=True, body_shape={"username": "str", "email": "str"})
    assert match_templates([t], host_tech={}, endpoints=[ep]) == []


def test_iiv_privileged_field_mutation_binds_without_any_type_requirement():
    # privileged-field ADDS a new sibling key -- it needs no particular
    # field type in the observed body, only a body at all.
    t = _iiv_tpl(mutation="privileged-field", extra_field={"name": "isAdmin", "value": True})
    ep = _corpus_endpoint(has_body=True, body_shape={"email": "str", "password": "str"})
    bound = match_templates([t], host_tech={}, endpoints=[ep])
    assert bound and bound[0][0] is t


def test_iiv_privileged_field_mutation_still_requires_some_observed_body():
    t = _iiv_tpl(mutation="privileged-field", extra_field={"name": "isAdmin", "value": True})
    ep = _corpus_endpoint(has_body=False)
    assert match_templates([t], host_tech={}, endpoints=[ep]) == []


def test_iiv_non_iiv_class_endpoint_never_binds_an_iiv_template():
    t = _iiv_tpl()
    ep = _corpus_endpoint(cls="sqli", has_body=True)
    assert match_templates([t], host_tech={}, endpoints=[ep]) == []


def test_iiv_templates_load_and_declare_minimal_write():
    tmpls = load_templates()
    iiv = [t for t in tmpls if t.vuln_class == "improper-input-validation"]
    assert iiv, "no IIV templates loaded"
    assert len(iiv) == 4
    assert all(t.send.method in ("POST", "PUT", "PATCH") for t in iiv)
    assert all(t.send.inject_at == "body" for t in iiv)
    assert all(t.safety == "minimal-write" for t in iiv)
    assert all(t.match.class_profile == ["improper-input-validation"] for t in iiv)
    assert all(t.oracle.type == "invalid-accepted" for t in iiv)
    assert {t.send.mutation for t in iiv} == {
        "negative-zero", "empty-required", "oversize", "privileged-field"}


def test_iiv_multipart_upload_endpoint_still_binds_oversize_and_privileged_field():
    # Upload Size / Missing Encoding contract (Task 2 ledger): a
    # multipart-only upload endpoint's observed body_shape is string-only
    # (agent/corpus.py's `_multipart_shape` maps every field name to "str"),
    # never JSON-typed numbers -- IIV must not be silently dropped just
    # because there is no int/float field to target. oversize/privileged-
    # field (both string-or-no-type-requirement mutations) still bind;
    # negative-zero correctly does NOT (no numeric field exists -- this is
    # a real type mismatch, not a suppression bug).
    upload_shape = {"file": "str", "description": "str"}
    oversize = _iiv_tpl(mutation="oversize", field_names=["description"], field_types=["str"],
                        tid="iiv-oversize")
    privileged = _iiv_tpl(mutation="privileged-field",
                          extra_field={"name": "isAdmin", "value": True}, tid="iiv-priv")
    neg_zero = _iiv_tpl(mutation="negative-zero", field_names=["rating"],
                        field_types=["int", "float"], tid="iiv-negzero")
    ep = _corpus_endpoint(has_body=True, body_shape=upload_shape, url="https://h/api/Uploads")

    assert match_templates([oversize], host_tech={}, endpoints=[ep])
    assert match_templates([privileged], host_tech={}, endpoints=[ep])
    assert match_templates([neg_zero], host_tech={}, endpoints=[ep]) == []


def test_privileged_field_template_declares_grounded_variants_not_one_guess():
    # bug-hunter F3: the real shipped template must ship more than a single
    # guessed sibling key -- juice-shop's own Admin Registration challenge
    # is satisfied by `role: "admin"`, not `isAdmin`.
    tmpls = load_templates()
    priv = next(t for t in tmpls if t.id == "iiv-privileged-field")
    names = {ef["name"] for ef in priv.send.mutation_extra_fields}
    assert names == {"role", "isAdmin", "admin"}
    role_variant = next(ef for ef in priv.send.mutation_extra_fields if ef["name"] == "role")
    assert role_variant["value"] == "admin"


def test_mutation_extra_fields_parses_as_a_list_from_yaml():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "t.yaml"
        p.write_text(
            "id: t-priv\n"
            "vuln_class: improper-input-validation\n"
            "match:\n"
            "  class_profile: [improper-input-validation]\n"
            "send:\n"
            "  method: POST\n"
            "  inject_at: body\n"
            "  mutation: privileged-field\n"
            "  mutation_extra_fields:\n"
            "    - name: role\n"
            "      value: admin\n"
            "    - name: isAdmin\n"
            "      value: true\n"
            "oracle:\n"
            "  type: invalid-accepted\n"
        )
        t = load_template_file(p)
    assert t.send.mutation_extra_fields == [
        {"name": "role", "value": "admin"}, {"name": "isAdmin", "value": True}]
