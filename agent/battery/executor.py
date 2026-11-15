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

import re
import time
from dataclasses import dataclass, field
from urllib.parse import quote, urljoin, urlparse

from amaterasu.agent import payload_gate, payload_mutate
from amaterasu.agent import payload_forge as pf
from amaterasu.agent.config import BATTERY_MAX_WRITES_PER_RUN, PAYLOAD_MAX_VARIANTS_PER_BASE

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
    # Template `safety` declaration, carried so the executor's write gate can
    # enforce it. None (unknown/forge-sourced) is fail-closed for any write.
    safety: str | None = None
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
    # The valid, corpus-rebuilt body for an `invalid-accepted` write-PAIR
    # baseline (Wave-1 review resolution, option b). `agent/corpus.py`'s
    # RequestRecord carries no recorded valid-response status/body at all
    # (confirmed: it has no status/response field -- only a request shape),
    # so the "valid" contrast the oracle needs cannot come for free; it must
    # be a real, sanctioned SECOND write, never `_inject(sc, None)`'s empty
    # body. Distinct from `payload`, which carries the mutated/INVALID
    # value. None means no observed valid body exists -- the executor
    # refuses the scenario (`invalid-accepted-no-baseline-body`) rather than
    # fire an unbacked write; the loader's own bind-gate (Task 3, not this
    # file) is expected to never hand the executor this shape in the first
    # place, but the executor does not trust that alone.
    base_body: str | None = None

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
                safety=getattr(t, "safety", None),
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


_READ_METHODS = frozenset({"GET", "HEAD"})
_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})
_KNOWN_METHODS = _READ_METHODS | _WRITE_METHODS | frozenset({"DELETE"})

# A capture/scenario carrying one of these headers (or an equivalent body
# `_method` field) can make a server execute a DIFFERENT verb than the one
# on the wire -- the method-only gate below must judge THAT verb, not the
# bare wire-level one it was handed (Wave-1 review finding 4).
_METHOD_OVERRIDE_HEADERS = frozenset({
    "x-http-method-override", "x-method-override", "x-http-method",
})
_METHOD_OVERRIDE_BODY_RE = re.compile(
    r"[\"']?_method[\"']?\s*[:=]\s*[\"']?([A-Za-z]+)", re.IGNORECASE)


def _coerce_method(method) -> str:
    """Never raises: a non-string `method` (a list, an int, None, ...)
    stringifies to something that simply fails every known-method check
    below -- denied fail-closed, never a crashed phase (Wave-1 review
    finding 5)."""
    try:
        return str(method or "").strip().upper()
    except Exception:
        return ""


def _method_override(headers: dict | None, body) -> tuple[str | None, bool]:
    """Scans effective headers + a body `_method` field for a method-override
    signal a server might honor despite the request's own wire-level verb.
    Returns (override_or_None, unknown) -- `unknown=True` means an override
    value was present but did not parse to any known HTTP verb, which the
    caller must deny fail-closed rather than silently ignore."""
    override = None
    for k, v in (headers or {}).items():
        if str(k).lower() in _METHOD_OVERRIDE_HEADERS and v:
            override = str(v)
            break
    if override is None and isinstance(body, str) and body:
        m = _METHOD_OVERRIDE_BODY_RE.search(body)
        if m:
            override = m.group(1)
    if override is None:
        return None, False
    ov = override.strip().upper()
    if ov in _KNOWN_METHODS:
        return ov, False
    return ov, True  # present but unparseable -- fail-closed, never ignored


def _write_gate(method: str, safety: str | None, *, headers: dict | None = None,
                 body=None) -> tuple[bool, str | None, str]:
    """Fail-closed HTTP-method gate. Returns (allowed, refusal_reason, effective_method).

    Resolves a method-override escape hatch FIRST (Wave-1 review finding 4):
    the override, when present, is what gets judged, never the bare wire
    verb -- a GET carrying `X-HTTP-Method-Override: DELETE` is judged as a
    DELETE and denied exactly like a literal one. GET/HEAD (after override
    resolution) pass. POST/PUT/PATCH pass only when the template declared
    safety == "minimal-write". DELETE, any other verb, a missing/unknown
    method or safety, and an unparseable override value are all denied.
    `method` may be any type (finding 5) -- never raises.
    """
    m = _coerce_method(method)
    override, unknown_override = _method_override(headers, body)
    if unknown_override:
        return False, "method-override-denied", m
    effective = override or m
    if effective in _READ_METHODS:
        return True, None, effective
    if effective in _WRITE_METHODS:
        if safety == "minimal-write":
            return True, None, effective
        return False, "write-method-not-minimal-write", effective
    return False, "method-denied", effective


def _canonical_endpoint_key(url: str) -> str:
    """scheme+host+path, query stripped, trailing slash collapsed, host
    lowercased, default port (:80 on http / :443 on https) and userinfo
    (`user@host`) dropped -- so `/x`, `/x/`, `/x?q=1`, `H:443/x`,
    `u:p@h/x` all share ONE write-gate bound slot instead of each
    independently earning a write (Wave-1 review finding 3 + adjudication)."""
    try:
        p = urlparse(url)
        scheme = (p.scheme or "").lower()
        host = (p.hostname or "").lower()  # hostname: no userinfo, no port, lowercased
        if ":" in host:
            host = f"[{host}]"  # IPv6 literal
        port = p.port
        default = {"http": 80, "https": 443}.get(scheme)
        netloc = host if (port is None or port == default) else f"{host}:{port}"
        path = p.path or "/"
        if len(path) > 1:
            path = path.rstrip("/") or "/"
        return f"{scheme}://{netloc}{path}"
    except (ValueError, AttributeError):
        return url


@dataclass
class WriteLedger:
    """A mutable, run-wide count of real writes actually sent.

    `executor.run` is invoked once per host by the orchestrator's
    `_battery_phase`; a local counter would reset per call and turn
    `BATTERY_MAX_WRITES_PER_RUN` into a per-HOST cap (10 x hosts). The
    orchestrator creates ONE ledger per phase and passes it to every `run()`,
    so the ceiling is genuinely run-wide (Wave-1 adjudication item A.2)."""
    used: int = 0


def _leg_gate(sc: "Scenario", method, headers: dict, body) -> tuple[bool, str | None]:
    """Gate ONE write leg's OWN effective (method, headers, body) -- run
    immediately before THAT leg's send. The baseline leg's body
    (`sc.base_body`) is never the primary `payload`, so a `_method:DELETE`
    inside it must be scanned on its own (Wave-1 adjudication A.1, CRITICAL).
    Returns (allowed, refusal_reason)."""
    ok, why, _eff = _write_gate(_coerce_method(method), sc.safety, headers=headers, body=body)
    return ok, why


def _refused_result(sc: "Scenario", request: dict, why: str) -> dict:
    return {"scenario_id": sc.template_id, "vuln_class": sc.vuln_class,
            "tier": "none", "oracle": oracle_mod.OracleResult(False, "none", sc.oracle.type, {}),
            "request": request, "refused": why}


def _emit_minimal_write_audit(elog, sc: "Scenario", method: str, role: str) -> None:
    if elog is None:
        return
    try:
        elog.emit("battery_minimal_write", phase="battery", template=sc.template_id,
                  method=method, endpoint=sc.url, role=role)
    except Exception:
        pass


def run(scenarios: list[Scenario], *, send_fn, in_scope: list[str],
        max_scenarios: int = DEFAULT_MAX_SCENARIOS,
        collaborator: OOBCollaborator | None = None,
        elog=None, max_writes: int = BATTERY_MAX_WRITES_PER_RUN,
        write_ledger: "WriteLedger | None" = None) -> list[dict]:
    """Execute scenarios; return a BatteryResult dict per scenario attempted.

    Two independent write ledgers, both fail-closed (Wave-1 review):
    `write_sent` bounds a (canonical-endpoint, template) pair to ONE
    sanctioned write SLOT (a single write for an ordinary minimal-write
    template, or the `invalid-accepted` write-PAIR as one slot); the ledger's `used`
    vs. `max_writes` (`config.BATTERY_MAX_WRITES_PER_RUN`) is the run-wide
    write cap `max_scenarios` never enforced on its own (it counts every
    send, reads included, so 150 write endpoints could cost 150 real writes
    to one host before `max_scenarios` ever noticed -- finding 2).

    `write_ledger`, when given, is the run-wide write counter SHARED across
    every per-host `run()` call (the orchestrator passes one per phase), so
    `max_writes` is a genuine run-wide ceiling; omitted -> a fresh private
    ledger (single-call callers/tests). It is incremented only AFTER a
    non-refused send.
    """
    write_sent: set[tuple[str, str]] = set()
    ledger = write_ledger if write_ledger is not None else WriteLedger()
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
        method = _coerce_method(method)
        otype = oracle_mod.normalize_type(sc.oracle.type)

        # 0: write-safety gate (fail-closed; a READ-ONLY check here -- no
        # mutation of write_sent/ledger/elog yet. That mutation happens
        # below, AFTER the payload/scope gates pass, so a scope-refused send
        # never burns a slot or logs a phantom audit event (finding 6).
        ok, why, effective_method = _write_gate(method, sc.safety, headers=headers, body=body)
        is_write = ok and effective_method in _WRITE_METHODS
        canon_key = None
        writes_needed = 0
        if is_write:
            if otype == "invalid-accepted":
                if not sc.base_body:
                    ok, why = False, "invalid-accepted-no-baseline-body"
                else:
                    writes_needed = 2  # write-PAIR: baseline + invalid-primary
            else:
                writes_needed = 1
            if ok:
                canon_key = (_canonical_endpoint_key(sc.url), sc.template_id)
                if canon_key in write_sent:
                    ok, why = False, "minimal-write-bound"
                elif ledger.used + writes_needed > max_writes:
                    ok, why = False, "minimal-write-run-cap"
        if not ok:
            results.append(_refused_result(sc, {"method": method, "url": url}, why))
            continue

        # 1 + 2: gates on library scenarios only (forge output is pre-gated)
        if sc.source == "library":
            gd = _gate_dict(sc, method, url, headers, body)
            allowed, _ = payload_gate.filter_scenarios([gd])
            if not allowed:
                results.append(_refused_result(sc, gd, "payload-gate"))
                continue
            allowed, _ = pf.scope_filter([gd], in_scope)
            if not allowed:
                results.append(_refused_result(sc, gd, "out-of-scope"))
                continue

        # Commit the write bound AFTER the gates above pass, immediately
        # before the real send (finding 6) -- never on a scope/payload-
        # refused send.
        if is_write:
            write_sent.add(canon_key)

        # 3: baseline, primary, confirm sends
        baseline = None
        responses: list[dict] = []
        if otype == "invalid-accepted" and is_write:
            # Wave-1 review resolution, option (b): the corpus carries no
            # recorded valid-response status at all (agent/corpus.py's
            # RequestRecord has no status/response field -- only a request
            # shape), so option (a)'s zero-extra-write path is unavailable.
            # The "valid" baseline is therefore a real, sanctioned SECOND
            # write (sc.base_body, the corpus-rebuilt body) -- never
            # `_inject(sc, None)`'s empty body -- followed by the
            # invalid-primary write. Both writes count as ONE bound slot
            # (committed above) but TWO against the run-wide write ledger.
            # No confirm-GET: the Wave-1 oracle is weak-only (spec
            # "## Adjudication" B/C) and would ignore it.
            #
            # EACH leg is gated on its OWN effective (method, headers, body)
            # immediately before ITS send (adjudication A.1): the baseline
            # body is `sc.base_body`, never scanned by the primary-only gate
            # above. Audit + ledger only after a non-refused send (A.5).
            bm, bu, bh, bb = _inject(sc, sc.base_body)
            bm = _coerce_method(bm)
            bok, bwhy = _leg_gate(sc, bm, bh, bb)
            if not bok:
                results.append(_refused_result(sc, {"method": bm, "url": bu}, bwhy))
                continue
            if sc.source == "library":
                bgd = {"payload": sc.base_body or "", "request": _raw_request(bm, bu, bh, bb)}
                if not payload_gate.filter_scenarios([bgd])[0]:
                    results.append(_refused_result(sc, bgd, "payload-gate"))
                    continue
                if not pf.scope_filter([bgd], in_scope)[0]:
                    results.append(_refused_result(sc, bgd, "out-of-scope"))
                    continue
            baseline = _timed_send(send_fn, bm, bu, bh, bb)
            sent += 1
            if isinstance(baseline, dict) and baseline.get("refused"):
                # Baseline refused: do NOT fire the invalid primary with no
                # valid contrast (A.4); nothing was written, nothing audited.
                results.append(_refused_result(sc, {"method": bm, "url": bu}, baseline["refused"]))
                continue
            ledger.used += 1
            _emit_minimal_write_audit(elog, sc, bm, "baseline")

            pok, pwhy = _leg_gate(sc, method, headers, body)
            if not pok:
                results.append(_refused_result(sc, {"method": method, "url": url}, pwhy))
                continue
            primary = _timed_send(send_fn, method, url, headers, body)
            sent += 1
            if isinstance(primary, dict) and primary.get("refused"):
                results.append(_refused_result(sc, {"method": method, "url": url}, primary["refused"]))
                continue
            ledger.used += 1
            _emit_minimal_write_audit(elog, sc, method, "primary")

            responses = [primary]
        else:
            if is_write:
                pok, pwhy = _leg_gate(sc, method, headers, body)
                if not pok:
                    results.append(_refused_result(sc, {"method": method, "url": url}, pwhy))
                    continue

            if otype in _NEEDS_BASELINE and not is_write:  # writes: primary send only
                if sc.url not in baseline_cache:
                    bm, bu, bh, bb = _inject(sc, None)
                    baseline_cache[sc.url] = _timed_send(send_fn, bm, bu, bh, bb)
                    sent += 1
                baseline = baseline_cache[sc.url]

            primary = _timed_send(send_fn, method, url, headers, body)
            sent += 1
            if isinstance(primary, dict) and primary.get("refused"):
                results.append(_refused_result(sc, {"method": method, "url": url}, primary["refused"]))
                continue
            if is_write:
                ledger.used += 1
                _emit_minimal_write_audit(elog, sc, method, "primary")

            responses = [primary]
            for c in ([] if is_write else sc.oracle.confirm):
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
