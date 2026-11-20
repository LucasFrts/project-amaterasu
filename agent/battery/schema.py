"""Dataclasses for battery exploit templates (nuclei-style, hand-authored).

A Template declares, deterministically: when it applies to a host (`match`),
what single request to send (`send`), and the code oracle that judges the
response (`oracle`). It carries NO execution logic — `executor.py` runs it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Match:
    """When a template applies to a host."""

    tech_sig: list[str] = field(default_factory=lambda: ["*"])
    param_profile: list[str] = field(default_factory=list)
    path_profile: list[str] = field(default_factory=list)
    # R6 (request-corpus-pipeline plan): the agent/param_patterns.py bucket(s)
    # (BUCKETS: xss/sqli/ssrf/lfi/open-redirect/rce/idor) this template binds
    # to, independent of the endpoint's own param NAME. A corpus-sourced
    # endpoint carries its bucket as `vuln_class` (corpus_rank.py's
    # `_expand`), but match_templates previously bound ONLY on an exact
    # param-name hit against `param_profile` -- a 56-name hardcoded list
    # across 17 templates -- so `user_id`, `orderId`, `redirect_url`,
    # `file_path` etc. (all correctly bucketed by param_patterns, all
    # ranked, all probed) could never bind to a real template and were
    # always silently unsent. `param_profile` remains a ranking boost
    # (`corpus_rank.py`'s own `_has_signal_param`), never the only gate.
    class_profile: list[str] = field(default_factory=list)
    # Minimal endpoint-conditional content-type gate (XXE and any future
    # body-format-specific class). When non-empty, the template binds ONLY to
    # an endpoint whose observed `content_type` contains one of these
    # substrings (lowercased, e.g. `xml`/`soap`) -- never a JSON endpoint and
    # never the bare apex `/`. Empty (the default) for every pre-existing
    # template, which keeps binding via param/path/class profile exactly as
    # before. This is the sole gate when set: a content-type template does not
    # also fall through to the apex-`/` else-branch (which would fire XXE
    # blindly on every host).
    content_type_profile: list[str] = field(default_factory=list)


@dataclass
class Send:
    """The single request a template fires (injection is deterministic)."""

    method: str = "GET"
    inject_at: str = "param"  # param | path | header | body
    payload_ref: str | None = None
    payload: str | None = None
    content_type: str | None = None
    header_name: str | None = None
    # improper-input-validation ONLY (every other template leaves these at
    # their defaults, untouched): declares how `executor.to_scenarios`
    # mutates the corpus-rebuilt VALID body (`agent/battery/iv_mutate.py`'s
    # `build_valid_body`, from the endpoint's `body_shape`) into the invalid
    # primary. `mutation` names the family -- "negative-zero" | "empty-
    # required" | "oversize" (each targets one existing field, picked by
    # `mutation_field_names`/`mutation_field_types`) | "privileged-field"
    # (adds a NEW sibling key, `mutation_extra_field`, needs no target
    # field). None here means "not an IIV template" for every consumer
    # (`loader.match_templates`'s IIV bind-gate, `to_scenarios`'s mutation
    # branch) -- back-compat for every pre-existing template.
    mutation: str | None = None
    mutation_field_names: list[str] = field(default_factory=list)
    mutation_field_types: list[str] = field(default_factory=list)
    # Single-variant back-compat form (one extra sibling key/value).
    mutation_extra_field: dict | None = None
    # `privileged-field` ONLY (bug-hunter F3 fix): a GROUNDED list of extra
    # sibling-key variants to try, one scenario each -- Juice Shop's own
    # Admin Registration challenge is satisfied by `role: "admin"`, not just
    # `isAdmin: true`, and a generic app might honor a bare `admin: true`
    # instead of either. A single hardcoded guess silently never fires on
    # whichever shape the real target actually honors. Takes priority over
    # `mutation_extra_field` when non-empty; `to_scenarios` falls back to
    # the single-field form only when this is empty (every pre-existing
    # template that still uses the singular key keeps working unchanged).
    mutation_extra_fields: list[dict] = field(default_factory=list)


@dataclass
class OracleSpec:
    """How the response is judged. Field order is positional-stable."""

    type: str = "diff"
    expect: str | None = None
    marker: str | None = None
    confirm: list[dict] = field(default_factory=list)
    # invalid-accepted ONLY: the dotted body field the IIV mutation targeted
    # (or added) and the typed invalid value injected into it -- the
    # STRUCTURAL contract `oracle._invalid_accepted`'s `strong` path checks
    # the confirm-GET record against (never a marker-substring search, which
    # three Wave-1 review lenses proved mints false `strong` on mass-
    # assignment/common-value markers). `iv_field is None` for every
    # non-IIV oracle (back-compat) and caps `invalid-accepted` itself at
    # `weak` when a template sets no field (status-only acceptance, no
    # structural claim to verify).
    iv_field: str | None = None
    iv_value: Any = None
    # stored-xss ONLY: the render/view endpoint the roundtrip GETs to read the
    # stored marker back. A relative path (`/comments`, `?show=1`) is resolved
    # against the store URL; an absolute URL is used verbatim (still scope-
    # gated). None (the default for every other oracle) means the executor
    # re-GETs the store URL itself -- the generic collection re-read that a
    # comment/review/profile store endpoint renders its content back on.
    view_path: str | None = None


@dataclass
class Template:
    id: str
    vuln_class: str
    match: Match
    send: Send
    oracle: OracleSpec
    impact_tier: str = "medium"
    tier: str = "weak"  # strong | weak
    safety: str = "read-only"  # enforced by executor._write_gate: POST/PUT/PATCH need "minimal-write"; DELETE/unknown denied. payload_gate filters payload content separately
