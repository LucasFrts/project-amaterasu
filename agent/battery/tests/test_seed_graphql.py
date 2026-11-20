"""GraphQL battery: introspection-enabled (signature oracle) + alias-batch
(advisory cost-amplification signal).

Two templates, both bound ONLY to GraphQL endpoints (path_profile `/graphql`,
`/api/graphql`) -- never the bare apex `/`:

1. introspection-enabled -- sends a single benign `{__schema{...}}` query and
   confirms via the deterministic signature oracle on the server's OWN
   schema-reflection meta-type names (`__Schema`/`__Type`/`__TypeKind`/
   `__Directive`). FP-safety is the whole point: the query we send contains only
   the LOWERCASE operational tokens `__schema`/`queryType`/`types`, so a server
   that merely ECHOES our query back can never satisfy the (capitalized) meta-
   type signature -- a hit proves the introspection machinery actually ran.

2. alias-batch -- sends a small, BOUNDED number of aliased `__typename` fields
   (N = 10, the documented cap; NO flood -- ROE) in one operation as an
   ADVISORY rate-limit-bypass / query-cost-amplification SIGNAL. Capped at
   `weak` by construction (the `graphql-alias-batch` oracle never returns
   `strong`): a lead to investigate, never a promoted finding.
"""

from pathlib import Path

from amaterasu.agent.battery.loader import load_templates, match_templates
from amaterasu.agent.battery.oracle import evaluate
from amaterasu.agent.battery.payloads import PAYLOADS
from amaterasu.agent.battery.schema import OracleSpec

GQL_DIR = Path(__file__).resolve().parent.parent / "templates" / "graphql"

# The capitalized introspection meta-type names the oracle keys on (server's own
# schema reflection -- absent from the query we send).
_SIG = ["__Schema", "__Type", "__TypeKind", "__Directive"]

# A realistic introspection RESPONSE: the `types` list always enumerates the
# introspection meta-types regardless of the concrete schema.
_INTROSPECTION_BODY = (
    '{"data":{"__schema":{"queryType":{"name":"Query"},"types":['
    '{"name":"Query"},{"name":"String"},{"name":"Boolean"},'
    '{"name":"__Schema"},{"name":"__Type"},{"name":"__TypeKind"},'
    '{"name":"__Field"},{"name":"__InputValue"},{"name":"__Directive"}]}}}'
)

# The exact query body the introspection template sends (lowercase op tokens).
_QUERY_ECHO = (
    'Syntax error while parsing: {__schema{queryType{name} types{name}}}'
)


def _resp(body="", status=200, headers=None):
    return {"status": status, "headers": headers or {}, "body": body, "elapsed_ms": 10}


# --- introspection oracle (signature any-of) --------------------------------

def test_introspection_strong_on_meta_type_names():
    spec = OracleSpec(type="signature", expect=_SIG)
    r = evaluate(spec, baseline=None, responses=[_resp(body=_INTROSPECTION_BODY)],
                 marker=None)
    assert r.hit and r.tier == "strong"
    assert r.evidence.get("match") in _SIG


def test_introspection_no_match_on_query_echo():
    # A server that merely reflects our query back: the body carries the
    # LOWERCASE op tokens (__schema / queryType / types) but NONE of the
    # capitalized meta-type signatures -> no false positive.
    spec = OracleSpec(type="signature", expect=_SIG)
    r = evaluate(spec, baseline=None, responses=[_resp(body=_QUERY_ECHO)],
                 marker=None)
    assert not r.hit and r.tier == "none"


def test_introspection_no_match_on_ordinary_body():
    spec = OracleSpec(type="signature", expect=_SIG)
    r = evaluate(spec, baseline=None,
                 responses=[_resp(body='{"data":{"me":{"name":"alice"}}}')],
                 marker=None)
    assert not r.hit


def test_introspection_no_match_when_disabled_4xx():
    # Introspection disabled: GraphQL servers answer 400 with an
    # "introspection is disabled" error -- the oracle skips >=400 responses.
    spec = OracleSpec(type="signature", expect=_SIG)
    body = '{"errors":[{"message":"GraphQL introspection is not allowed"}]}'
    r = evaluate(spec, baseline=None, responses=[_resp(body=body, status=400)],
                 marker=None)
    assert not r.hit


# --- alias-batch oracle (advisory / weak only) ------------------------------

def test_alias_batch_weak_when_all_aliases_resolved():
    # Every aliased field resolved -> no alias/batch-cost limit observed.
    spec = OracleSpec(type="graphql-alias-batch", expect="amtbatch9")
    body = ('{"data":{' +
            ",".join(f'"amtbatch{i}":"Query"' for i in range(10)) + "}}")
    r = evaluate(spec, baseline=None, responses=[_resp(body=body)], marker=None)
    assert r.hit
    assert r.tier == "weak"  # NEVER strong -- advisory signal only


def test_alias_batch_none_when_aliases_absent():
    spec = OracleSpec(type="graphql-alias-batch", expect="amtbatch9")
    r = evaluate(spec, baseline=None,
                 responses=[_resp(body='{"data":{"__typename":"Query"}}')],
                 marker=None)
    assert not r.hit


def test_alias_batch_none_on_4xx_rate_limited():
    # The server DID enforce a limit (429/400) -> not an amplification signal.
    spec = OracleSpec(type="graphql-alias-batch", expect="amtbatch9")
    body = ('{"data":{' +
            ",".join(f'"amtbatch{i}":"Query"' for i in range(10)) + "}}")
    r = evaluate(spec, baseline=None, responses=[_resp(body=body, status=429)],
                 marker=None)
    assert not r.hit


def test_alias_batch_oracle_never_returns_strong():
    # Belt-and-braces: even a body that also contains strong-looking tokens
    # cannot push this oracle past weak.
    spec = OracleSpec(type="graphql-alias-batch", expect="amtbatch9")
    body = "amtbatch9 root:x:0: __Schema"
    r = evaluate(spec, baseline=None, responses=[_resp(body=body)], marker=None)
    assert r.tier in ("weak", "none")


# --- payloads ---------------------------------------------------------------

def test_introspection_payload_present_and_fp_safe():
    body = PAYLOADS["graphql/introspection"]
    assert "__schema" in body
    assert "queryType" in body
    # FP-safety invariant: the query must NOT contain any capitalized meta-type
    # signature, or a bare echo would satisfy the oracle.
    for sig in _SIG:
        assert sig not in body, f"query carries signature token {sig!r}"


def test_alias_batch_payload_bounded_cap():
    body = PAYLOADS["graphql/alias-batch"]
    # N aliased fields, N <= 10 (documented cap -- NO flood, ROE).
    n = body.count("amtbatch")
    assert 2 <= n <= 10
    assert "amtbatch9" in body  # last alias key the oracle confirms on
    assert "__typename" in body  # schema-free field; no introspection needed


# --- template wiring + endpoint gating --------------------------------------

def test_templates_present_and_wired():
    ts = {t.id: t for t in load_templates(GQL_DIR)}
    assert "graphql-introspection-enabled" in ts
    assert "graphql-alias-batch" in ts

    intro = ts["graphql-introspection-enabled"]
    assert intro.vuln_class == "graphql"
    assert intro.oracle.type == "signature"
    assert intro.send.method == "POST"
    assert intro.send.inject_at == "body"
    assert intro.send.payload_ref == "graphql/introspection"
    assert intro.safety == "minimal-write"  # POST rides the write gate
    # any-of signature set is the server's meta-type names
    assert isinstance(intro.oracle.expect, list)
    assert set(_SIG) <= set(intro.oracle.expect)

    ab = ts["graphql-alias-batch"]
    assert ab.vuln_class == "graphql"
    assert ab.oracle.type == "graphql-alias-batch"
    assert ab.tier == "weak"  # advisory tier
    assert ab.send.payload_ref == "graphql/alias-batch"
    assert ab.safety == "minimal-write"


def test_templates_bind_only_to_graphql_paths_not_apex():
    ts = load_templates(GQL_DIR)
    endpoints = [
        {"path": "/", "params": [], "url": None},
        {"path": "/users", "params": ["id"], "url": None},
    ]
    matched = match_templates(ts, host_tech={}, endpoints=endpoints)
    # path_profile templates synthesize their OWN graphql endpoints; they must
    # never bind to the bare apex `/` or an unrelated discovered endpoint.
    paths = {ep.get("path") for _, ep in matched}
    assert paths <= {"/graphql", "/api/graphql"}
    assert "/graphql" in paths
    # both templates fired, each on each graphql path
    ids = {t.id for t, _ in matched}
    assert ids == {"graphql-introspection-enabled", "graphql-alias-batch"}
