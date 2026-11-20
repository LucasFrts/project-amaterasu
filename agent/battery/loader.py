"""Load + validate battery templates from YAML; match them to a host.

Loading is fail-soft at the directory level (a malformed file is skipped and
logged, never crashes the battery) but fail-closed at the file level
(`load_template_file` raises on a missing required field).
"""

from __future__ import annotations

import fnmatch
import logging
from pathlib import Path

import yaml

from amaterasu.agent.param_patterns import BUCKETS
from amaterasu.agent.vuln_catalog import normalize_vuln_class

from . import iv_mutate
from .schema import Match, OracleSpec, Send, Template

log = logging.getLogger("amaterasu.battery.loader")

_TEMPLATE_ROOT = Path(__file__).resolve().parent / "templates"
_REQUIRED = ("id", "vuln_class", "send", "oracle")

# improper-input-validation is NOT in `param_patterns.BUCKETS` (it is a
# method+body-shape class, not a param-NAME bucket -- see
# docs/superpowers/specs/2026-11-15-iiv-lead-gen-design.md), so it can never
# earn a default `class_profile` the way sqli/ssrf/... do; every IIV
# template declares `match.class_profile: [improper-input-validation]`
# explicitly. The normalized spelling matches `endpoint_matrix._IIV_CLASS`.
_IIV_CLASS = normalize_vuln_class("improper-input-validation")


def load_template_file(path: Path) -> Template:
    """Parse one template YAML into a Template. Raise ValueError if malformed."""
    raw = yaml.safe_load(Path(path).read_text())
    if not isinstance(raw, dict):
        raise ValueError(f"template {path}: not a mapping")
    missing = [k for k in _REQUIRED if k not in raw]
    if missing:
        raise ValueError(f"template {path}: missing required field(s) {missing}")

    m = raw.get("match") or {}
    s = raw["send"] or {}
    o = raw["oracle"] or {}
    if not isinstance(s, dict) or not isinstance(o, dict):
        raise ValueError(f"template {path}: send/oracle must be mappings")

    # R6: a template's class_profile defaults to its own `vuln_class`, when
    # that normalizes into a param_patterns bucket (BUCKETS) -- free for
    # every existing xss/sqli/ssrf/lfi/open-redirect template with zero YAML
    # edits, since a template's `vuln_class` already names exactly the
    # bucket it serves. An explicit `match.class_profile` in the YAML always
    # wins (e.g. a template that wants to serve a DIFFERENT bucket than its
    # own vuln_class, or more than one). A vuln_class outside BUCKETS (e.g.
    # host-header-injection, cors-misconfig, ssti) gets no default -- those
    # classes have no param_patterns bucket, so a corpus item's own
    # `vuln_class` can never equal them anyway; such a template still binds
    # via param_profile exact-name matching as before.
    explicit_class_profile = m.get("class_profile")
    if explicit_class_profile is not None:
        class_profile = list(explicit_class_profile)
    else:
        default_bucket = normalize_vuln_class(str(raw["vuln_class"]))
        class_profile = [default_bucket] if default_bucket in BUCKETS else []
    match = Match(
        tech_sig=list(m.get("tech_sig") or ["*"]),
        param_profile=list(m.get("param_profile") or []),
        path_profile=list(m.get("path_profile") or []),
        class_profile=class_profile,
        content_type_profile=list(m.get("content_type_profile") or []),
    )
    send = Send(
        method=str(s.get("method", "GET")).upper(),
        inject_at=str(s.get("inject_at", "param")),
        payload_ref=s.get("payload_ref"),
        payload=s.get("payload"),
        content_type=s.get("content_type"),
        header_name=s.get("header_name"),
        mutation=s.get("mutation"),
        mutation_field_names=list(s.get("mutation_field_names") or []),
        mutation_field_types=list(s.get("mutation_field_types") or []),
        mutation_extra_field=s.get("mutation_extra_field"),
        mutation_extra_fields=list(s.get("mutation_extra_fields") or []),
    )
    oracle = OracleSpec(
        type=str(o.get("type", "diff")),
        expect=o.get("expect"),
        marker=o.get("marker"),
        confirm=list(o.get("confirm") or []),
        view_path=o.get("view_path"),
    )
    return Template(
        id=str(raw["id"]),
        vuln_class=str(raw["vuln_class"]),
        match=match,
        send=send,
        oracle=oracle,
        impact_tier=str(raw.get("impact_tier", "medium")),
        tier=str(raw.get("tier", "weak")),
        safety=str(raw.get("safety", "read-only")),
    )


def load_templates(root: Path | None = None) -> list[Template]:
    """Load every *.yaml template under `root` (default: bundled templates/).

    Malformed files are skipped with a log line, not raised.
    """
    base = Path(root) if root is not None else _TEMPLATE_ROOT
    out: list[Template] = []
    for path in sorted(base.rglob("*.yaml")):
        try:
            out.append(load_template_file(path))
        except Exception as exc:  # noqa: BLE001 - fail-soft per-file
            log.warning("skipping malformed template %s: %s", path, exc)
    return out


# --- host/param matching ----------------------------------------------------


def host_tech(fingerprint: dict) -> dict:
    """Lowercased tech view for glob matching (server/waf/products/lang).

    Same shape `endpoint_matrix.endpoint_vuln_classes` accepts as `host_tech`.
    """
    fp = fingerprint or {}

    def _low(v):
        return str(v).lower() if v is not None else ""

    products = fp.get("products") or fp.get("tech") or []
    if isinstance(products, str):
        products = [products]
    return {
        "server": _low(fp.get("server")),
        "waf": _low(fp.get("waf")),
        "products": [str(p).lower() for p in products],
        "lang": _low(fp.get("lang") or fp.get("language")),
    }


def _tech_str(ht: dict) -> str:
    parts = [ht.get("server", ""), ht.get("waf", ""), ht.get("lang", "")]
    parts.extend(ht.get("products", []))
    return " ".join(p for p in parts if p)


def _tech_matches(tech_sig: list[str], ht: dict) -> bool:
    tech = _tech_str(ht)
    for pat in tech_sig or ["*"]:
        p = str(pat).lower()
        if p == "*":
            return True
        if not tech:
            continue
        if fnmatch.fnmatch(tech, p) or p in tech:
            return True
    return False


def _iv_can_bind(t: Template, ep: dict) -> bool:
    """improper-input-validation binds ONLY to an endpoint carrying an
    OBSERVED body (`ep['body_shape']`, a dotted-field -> type map
    `agent/corpus.py`'s request corpus builds from a real captured
    request): no observed body means no baseline to validate input
    against, so the template must not bind at all -- never an empty-body
    POST (spec review-focus). A field-targeting mutation (negative-zero /
    empty-required / oversize) additionally needs at least one body_shape
    field of a compatible type; `privileged-field` (adds a NEW sibling
    key) needs no such field, only a body to add it to."""
    body_shape = ep.get("body_shape")
    if not body_shape:
        return False
    if t.send.mutation == "privileged-field":
        return True
    if not t.send.mutation:
        return False
    return iv_mutate.pick_target_field(
        body_shape, t.send.mutation_field_names, t.send.mutation_field_types,
        require_hint=(t.send.mutation == "oversize")) is not None


def match_templates(templates: list[Template], *, host_tech: dict,
                    endpoints: list[dict]) -> list[tuple[Template, dict]]:
    """Pair each applicable template with the endpoint (or synthesized path) it binds to.

    - param templates bind to any endpoint carrying a `param_profile` param
      (the bound endpoint gains a `bound_param` key) -- exact name match,
      kept as a ranking boost signal (`corpus_rank.py`'s own
      `_has_signal_param`), never the sole gate (R6);
    - class templates (R6, request-corpus-pipeline plan) bind to any
      endpoint whose own `vuln_class` (a corpus item's param_patterns
      bucket, e.g. `idor`/`open-redirect`/`ssrf` -- see `_corpus_endpoints`)
      normalizes into the template's `class_profile`, REGARDLESS of the
      endpoint's param NAME. This is what makes a non-canonically-named
      param (`orderId`, `redirect_url`, `file_path`, `callbackUri`, ...)
      reachable at all -- `param_profile`'s 56-name exact list previously
      silently dropped every one of them (precision audit P5);
    - an endpoint already bound via `param_profile` is never ALSO bound via
      `class_profile` for the same template (would double-send the same
      template against the same endpoint — `_seen` dedupes by identity);
    - path templates (e.g. disclosure/lfi) synthesize a host-level endpoint per
      `path_profile` entry — no discovered endpoint needed;
    - header/body templates with none of the three profiles bind once at
      the apex `/`.
    """
    out: list[tuple[Template, dict]] = []
    for t in templates:
        if not _tech_matches(t.match.tech_sig, host_tech):
            continue
        if t.match.content_type_profile:
            # Endpoint-conditional content-type gate (XXE): bind ONLY to an
            # endpoint whose observed content_type contains one of the wanted
            # substrings (xml/soap). This is the SOLE gate when set -- never
            # the apex-`/` else-branch below -- so an XML-body class fires only
            # where the server actually speaks that format, not on every host.
            wanted_cts = [str(c).lower() for c in t.match.content_type_profile]
            for ep in endpoints:
                ct = str(ep.get("content_type") or "").lower()
                if ct and any(w in ct for w in wanted_cts):
                    bound = dict(ep)
                    bound["bound_param"] = ep.get("param") or None
                    out.append((t, bound))
            continue
        if t.match.param_profile or t.match.class_profile:
            _seen: set[int] = set()
            if t.match.param_profile:
                wanted = {p.lower() for p in t.match.param_profile}
                for ep in endpoints:
                    # `param_profile` names QUERY-PARAM names. A corpus header
                    # point is named like a header ("Host", "X-Forwarded-Host"),
                    # so matching it here bound e.g. ssrf/url-param (profile
                    # `[url, uri, host, ip, ...]`) to the synthesized Host point
                    # and sent `?Host=<internal-url>` -- a param the target
                    # never reads, standing in for the host-header probe the
                    # dedicated host-header/xfh-reflect template already owns.
                    # An endpoint with no `inject_at` at all (the non-corpus
                    # `_battery_endpoints` producer) is untouched.
                    if ep.get("inject_at") == "header":
                        continue
                    params = {str(p).lower() for p in (ep.get("params") or [])}
                    hit = wanted & params
                    if hit:
                        bound = dict(ep)
                        bound["bound_param"] = sorted(hit)[0]
                        out.append((t, bound))
                        _seen.add(id(ep))
                # Corpus-empirical override: a corpus-sourced endpoint carries its
                # OWN observed injection signal -- `rank_corpus` bucketed it from a
                # real param_echo/reflection PROBE, not a name guess. Bind this
                # param-injection template to that endpoint's own param when the
                # corpus bucketed it for THIS template's class, even if the param
                # NAME is outside `param_profile` (observed behavior beats a name
                # allowlist -- the 2026-11-20 corpus `bound=0` despite xss/sqli
                # param_echo buckets, because juice-shop's reflecting params --
                # email/key/... -- are not in any profile). Scoped to corpus
                # endpoints (`corpus_rank` set) so mined endpoints are never
                # over-bound; class-matched so an xss param gets only xss templates.
                # FP-safety unchanged (the oracle still judges real reflection/
                # error/timing); ROE unchanged (same read probe).
                _t_class = normalize_vuln_class(str(t.vuln_class or ""))
                for ep in endpoints:
                    if id(ep) in _seen:
                        continue
                    if ep.get("corpus_rank") is None or ep.get("inject_at") != "param":
                        continue
                    ep_param = ep.get("param")
                    if not ep_param:
                        continue
                    if normalize_vuln_class(str(ep.get("vuln_class") or "")) != _t_class:
                        continue
                    bound = dict(ep)
                    bound["bound_param"] = ep_param
                    out.append((t, bound))
                    _seen.add(id(ep))
            if t.match.class_profile:
                wanted_classes = {normalize_vuln_class(c) for c in t.match.class_profile}
                for ep in endpoints:
                    if id(ep) in _seen:
                        continue
                    ep_class = normalize_vuln_class(str(ep.get("vuln_class") or ""))
                    if ep_class and ep_class in wanted_classes:
                        if ep_class == _IIV_CLASS and not _iv_can_bind(t, ep):
                            continue
                        bound = dict(ep)
                        bound["bound_param"] = ep.get("param") or None
                        out.append((t, bound))
        elif t.match.path_profile:
            for frag in t.match.path_profile:
                out.append((t, {"method": t.send.method, "path": frag, "params": [], "url": None}))
        else:
            out.append((t, {"method": t.send.method, "path": "/", "params": [], "url": None}))
    return out
