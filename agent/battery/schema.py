"""Dataclasses for battery exploit templates (nuclei-style, hand-authored).

A Template declares, deterministically: when it applies to a host (`match`),
what single request to send (`send`), and the code oracle that judges the
response (`oracle`). It carries NO execution logic — `executor.py` runs it.
"""

from __future__ import annotations

from dataclasses import dataclass, field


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


@dataclass
class Send:
    """The single request a template fires (injection is deterministic)."""

    method: str = "GET"
    inject_at: str = "param"  # param | path | header | body
    payload_ref: str | None = None
    payload: str | None = None
    content_type: str | None = None
    header_name: str | None = None


@dataclass
class OracleSpec:
    """How the response is judged. Field order is positional-stable."""

    type: str = "diff"
    expect: str | None = None
    marker: str | None = None
    confirm: list[dict] = field(default_factory=list)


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
