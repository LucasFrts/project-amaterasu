"""The deterministic battery pipeline: turn templates into scenarios, send them
through a scope-gated send_fn, judge the oracle in code.

Pipeline per LIBRARY scenario (forge-sourced scenarios skip 1-2, already gated):
  1. payload_gate.filter_scenarios   (fail-closed destructive filter)
  2. payload_forge.scope_filter       (destination audit, incl. injected Host:)
  3. build request + baseline + confirm sends via send_fn (timed)
  4. oracle.evaluate
A template's remaining encoding variants are skipped after its first STRONG hit.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlparse

from amaterasu.agent import payload_gate, payload_mutate
from amaterasu.agent import payload_forge as pf
from amaterasu.agent.config import PAYLOAD_MAX_VARIANTS_PER_BASE

from . import oracle as oracle_mod
from . import payloads as payloads_mod
from .oracle import OOBCollaborator, OracleSpec
from .schema import Template


@dataclass
class Scenario:
    template_id: str
    vuln_class: str
    tier: str  # template tier (strong|weak)
    method: str
    url: str
    inject_at: str
    oracle: OracleSpec
    param: str | None = None
    payload: str = ""
    encodings: list = field(default_factory=list)
    content_type: str | None = None
    header_name: str | None = None
    marker: str | None = None
    source: str = "library"
    # R5: the item's own index in rank_corpus's output (Task 5's ranked
    # corpus), when this scenario was produced from a corpus-sourced
    # endpoint -- None for a mined-surface scenario. Carries corpus_rank's
    # own priority (bucket tier, param_echo, the §1.5 generic-tail
    # reservation) through match_templates/to_scenarios so rank_scenarios
    # can preserve it instead of re-sorting it away (R5's fix; see that
    # function's own docstring).
    corpus_rank: int | None = None
    # Non-credential headers to send on every request this scenario makes
    # (e.g. a corpus endpoint's captured X-Tenant/X-Forwarded-* — never a
    # Cookie/Authorization, which `agent/corpus.py`'s RequestRecord never
    # stores in the first place). `_inject` starts from a copy of this dict
    # rather than `{}`, so a header the endpoint needed to be reachable
    # survives into the battery's own request instead of being silently
    # dropped (review-focus item 5/19).
    base_headers: dict = field(default_factory=dict)

    @classmethod
    def from_forge(cls, d: dict, *, base_url: str) -> "Scenario":
        inj = d.get("inject_at") or {}
        o = d.get("oracle") or {}
        return cls(
            template_id=str(d.get("id", "forge")),
            vuln_class=str(d.get("vuln_class", "generic")),
            tier="weak",
            method=str(d.get("method", "GET")).upper(),
            url=d.get("url") or base_url,
            inject_at=str(inj.get("location", "param")),
            oracle=OracleSpec(type=oracle_mod.normalize_type(str(o.get("type", "diff"))),
                              expect=o.get("expect"), marker=o.get("marker")),
            param=inj.get("name"),
            payload=str(d.get("payload", "")),
            encodings=list(d.get("encoding") or []),
            marker=o.get("marker"),
            source="forge",
        )


def _marker() -> str:
    import secrets
    return secrets.token_hex(4)


def to_scenarios(matched: list[tuple[Template, dict]], *, base_url: str,
                 marker_fn=_marker, cap: int = PAYLOAD_MAX_VARIANTS_PER_BASE) -> list[Scenario]:
    """Expand matched (template, endpoint) pairs into executable library scenarios.

    One marker per matched pair (reused across its encoding variants so the
    oracle baseline check is stable). Payload is resolved then mutated into
    encoding variants via payload_mutate.expand.
    """
    out: list[Scenario] = []
    for t, ep in matched:
        # A templated marker ("{{rand_marker}}") gets a fresh random canary; a
        # literal marker (an attacker Origin/Host/URL) is used verbatim so the
        # payload and the oracle agree on the same value.
        tmpl_marker = t.oracle.marker
        if tmpl_marker and "{{" in tmpl_marker:
            marker = marker_fn()
            spec_marker = marker
        elif tmpl_marker:
            marker = tmpl_marker
            spec_marker = tmpl_marker
        else:
            marker = marker_fn()  # available for payload {{marker}} substitution
            spec_marker = None
        url = ep.get("url") or urljoin(base_url.rstrip("/") + "/", (ep.get("path") or "/").lstrip("/"))
        param = ep.get("bound_param") or (t.match.param_profile[0] if t.match.param_profile else None)
        base_headers = dict(ep.get("headers") or {})
        spec = OracleSpec(type=oracle_mod.normalize_type(t.oracle.type),
                          expect=t.oracle.expect,
                          marker=spec_marker,
                          confirm=t.oracle.confirm)
        try:
            base_payload = payloads_mod.resolve(t.send, marker=marker)
        except KeyError:
            base_payload = ""
        variants = payload_mutate.expand(base_payload, t.vuln_class, cap=cap, marker=marker) \
            if base_payload else [("", [])]
        for text, enc in variants:
            out.append(Scenario(
                template_id=t.id, vuln_class=t.vuln_class, tier=t.tier,
                method=t.send.method, url=url, inject_at=t.send.inject_at,
                oracle=spec, param=param, payload=text, encodings=enc,
                content_type=t.send.content_type, header_name=t.send.header_name,
                marker=spec_marker, source="library", base_headers=base_headers,
                corpus_rank=ep.get("corpus_rank"),
            ))
    return out


def _inject(sc: Scenario, payload: str | None) -> tuple[str, str, dict, str | None]:
    method, url, headers, body = sc.method, sc.url, dict(sc.base_headers or {}), None
    p = "" if payload is None else payload
    if sc.inject_at == "param" and sc.param:
        sep = "&" if "?" in url else "?"
        url = f"{url}{sep}{sc.param}={quote(p, safe='')}"
    elif sc.inject_at == "header" and sc.header_name:
        headers[sc.header_name] = p
    elif sc.inject_at == "body":
        body = p
        if sc.content_type:
            headers["Content-Type"] = sc.content_type
    # inject_at == "path": send url as-is (path template already encodes target)
    return method, url, headers, body


def _raw_request(method: str, url: str, headers: dict, body: str | None) -> str:
    host = headers.get("Host") or urlparse(url).netloc
    lines = [f"{method} {url} HTTP/1.1", f"Host: {host}"]
    for k, v in headers.items():
        if k.lower() != "host":
            lines.append(f"{k}: {v}")
    lines.append("")
    lines.append(body or "")
    return "\n".join(lines)


def _gate_dict(sc: Scenario, method: str, url: str, headers: dict, body: str | None) -> dict:
    return {"payload": sc.payload, "request": _raw_request(method, url, headers, body)}


def _timed_send(send_fn, method, url, headers, body) -> dict:
    t0 = time.perf_counter()
    resp = send_fn(method, url, headers, body)
    if isinstance(resp, dict) and "elapsed_ms" not in resp:
        resp = dict(resp)
        resp["elapsed_ms"] = (time.perf_counter() - t0) * 1000.0
    return resp


_NEEDS_BASELINE = {"reflection", "diff", "time"}

# The only per-host send-pacing control that exists today (the spec's §9
# cross-cutting pacer is not built yet) — named so a caller that needs to
# reason about it (e.g. orchestrator._run_battery threading the assembly
# budget) references the real number instead of a copy-pasted literal.
DEFAULT_MAX_SCENARIOS = 100


def run(scenarios: list[Scenario], *, send_fn, in_scope: list[str],
        max_scenarios: int = DEFAULT_MAX_SCENARIOS,
        collaborator: OOBCollaborator | None = None) -> list[dict]:
    """Execute scenarios; return a BatteryResult dict per scenario attempted."""
    results: list[dict] = []
    confirmed_templates: set[str] = set()
    baseline_cache: dict[str, dict] = {}
    sent = 0

    for sc in scenarios:
        if sent >= max_scenarios:
            break
        if sc.template_id in confirmed_templates:
            continue  # stop a template's remaining variants after a strong hit

        method, url, headers, body = _inject(sc, sc.payload)

        # 1 + 2: gates on library scenarios only (forge output is pre-gated)
        if sc.source == "library":
            gd = _gate_dict(sc, method, url, headers, body)
            allowed, _ = payload_gate.filter_scenarios([gd])
            if not allowed:
                results.append({"scenario_id": sc.template_id, "vuln_class": sc.vuln_class,
                                "tier": "none", "oracle": oracle_mod.OracleResult(False, "none", sc.oracle.type, {}),
                                "request": gd, "refused": "payload-gate"})
                continue
            allowed, _ = pf.scope_filter([gd], in_scope)
            if not allowed:
                results.append({"scenario_id": sc.template_id, "vuln_class": sc.vuln_class,
                                "tier": "none", "oracle": oracle_mod.OracleResult(False, "none", sc.oracle.type, {}),
                                "request": gd, "refused": "out-of-scope"})
                continue

        # 3: baseline (per url), primary, confirm sends
        baseline = None
        if sc.oracle.type in _NEEDS_BASELINE:
            if sc.url not in baseline_cache:
                bm, bu, bh, bb = _inject(sc, None)
                baseline_cache[sc.url] = _timed_send(send_fn, bm, bu, bh, bb)
                sent += 1
            baseline = baseline_cache[sc.url]

        primary = _timed_send(send_fn, method, url, headers, body)
        sent += 1
        if isinstance(primary, dict) and primary.get("refused"):
            results.append({"scenario_id": sc.template_id, "vuln_class": sc.vuln_class,
                            "tier": "none", "oracle": oracle_mod.OracleResult(False, "none", sc.oracle.type, {}),
                            "request": {"method": method, "url": url}, "refused": primary["refused"]})
            continue

        responses = [primary]
        for c in sc.oracle.confirm:
            cp = c.get("payload")
            if cp is None or sent >= max_scenarios:
                break
            # payload_gate every library confirm send too (not just the primary)
            if sc.source == "library" and payload_gate.check(cp) is not None:
                continue
            cm, cu, ch, cb = _inject(sc, cp)
            responses.append(_timed_send(send_fn, cm, cu, ch, cb))
            sent += 1

        # 4: oracle
        verdict = oracle_mod.evaluate(sc.oracle, baseline=baseline, responses=responses,
                                      marker=sc.marker, payload=sc.payload,
                                      collaborator=collaborator)
        results.append({"scenario_id": sc.template_id, "vuln_class": sc.vuln_class,
                        "tier": verdict.tier, "oracle": verdict,
                        "request": {"method": method, "url": url},
                        "endpoint_url": sc.url, "param": sc.param or "",
                        "refused": None})
        if verdict.tier == "strong":
            confirmed_templates.add(sc.template_id)

    return results
