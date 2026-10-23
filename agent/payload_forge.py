"""Payload forge: turn one lead into ranked, encoded, oracle-carrying test scenarios.

The only LLM step is base-payload generation by the `payload_smith` role. Everything
else — encoding expansion, destructive filtering, ranking, capping, caching, prompt
rendering — is deterministic code. Every failure path returns [] so a hunt is never
blocked, slowed, or crashed by the forge."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from amaterasu.agent.config import (PAYLOAD_CLASSES, PAYLOAD_MAX_SCENARIOS,
                                    PAYLOAD_MAX_VARIANTS_PER_BASE, forge_budget)
from amaterasu.agent.dispatch import run_agent as _run_agent
from amaterasu.agent.payload_gate import filter_scenarios
from amaterasu.agent.payload_mutate import expand
from amaterasu.agent.scope_gate import ScopeGate, scope_audit
from amaterasu.agent.vuln_catalog import normalize_vuln_class

_ORACLE_TYPES = frozenset({"reflect", "timing", "callback", "error", "diff"})
# turns the "read-only advisor" into a bounded one: the DeepSeek provider ignores
# tools_on, so an unbounded turn budget is a real cost/traffic risk here
FORGE_MAX_TURNS = 4
OUT_OF_SCOPE_RULE = "out_of_scope_request"
# A scenario whose request has no parseable destination is dropped for a DIFFERENT
# reason than one aimed off-host. Reporting both as out_of_scope_request sent a
# live investigation after a scope bug that did not exist.
NO_DESTINATION_RULE = "no_parseable_destination"


def tech_sig(fingerprint: dict) -> str:
    """Short, order-insensitive hash of the stack facts a payload depends on."""
    fp = fingerprint or {}
    products = fp.get("products") or fp.get("tech") or []
    if isinstance(products, str):
        products = [products]
    parts = [str(fp.get("server", "")).lower(), str(fp.get("waf", "")).lower(),
             ",".join(sorted(str(p).lower() for p in products))]
    return hashlib.sha1("|".join(parts).encode()).hexdigest()[:8]


def forge_key(host: str, vuln_class: str, fingerprint: dict) -> str:
    return f"{host}|{normalize_vuln_class(str(vuln_class))}|{tech_sig(fingerprint)}"


class ForgeLedger:
    """Per-run LLM-forge budget + on-disk scenario cache (mirrors ConsultLedger)."""

    def __init__(self, live_hosts: int, *, cache_path: Path | None = None):
        self.remaining = forge_budget(live_hosts)
        self._cache_path = Path(cache_path) if cache_path else None
        self._cache: dict[str, list] = {}
        if self._cache_path and self._cache_path.exists():
            try:
                self._cache = json.loads(self._cache_path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self._cache = {}     # corrupt cache -> start empty, never crash

    def admit(self) -> bool:
        return self.remaining > 0

    def record(self) -> None:
        self.remaining -= 1

    def cache_get(self, key: str):
        return self._cache.get(key)

    def cache_put(self, key: str, scenarios: list[dict]) -> None:
        self._cache[key] = scenarios
        if self._cache_path:
            try:
                self._cache_path.parent.mkdir(parents=True, exist_ok=True)
                self._cache_path.write_text(json.dumps(self._cache), encoding="utf-8")
            except OSError:
                pass                  # durability is best-effort; never block a hunt


def _forge_body(item: dict, fingerprint: dict) -> str:
    return (
        f"Forge attack payloads for ONE lead.\n"
        f"TARGET: {item.get('url')} (param={item.get('param')})\n"
        f"VULN CLASS: {item.get('vuln_class')}\n"
        f"TRIAGE SIGNAL: {item.get('seed')}\n"
        f"TECH FINGERPRINT: {json.dumps(fingerprint or {}, default=str)[:1200]}\n"
        "Call rag_search AT MOST ONCE to ground yourself, then return the ranked "
        "scenario array described in your persona. Non-destructive proof payloads "
        "only. Do not enumerate mechanical encodings (url/base64/case) — the runner "
        "derives those; spend your slots on genuinely different techniques.")


def validate_scenarios(data, vuln_class: str) -> list[dict]:
    """Keep only well-formed scenarios: a string payload plus a usable oracle."""
    out: list[dict] = []
    for s in (data if isinstance(data, list) else []):
        if not isinstance(s, dict):
            continue
        payload = s.get("payload")
        oracle = s.get("oracle")
        if not isinstance(payload, str) or not payload.strip():
            continue
        if not isinstance(oracle, dict) or not str(oracle.get("expect", "")).strip():
            continue
        if str(oracle.get("type", "")).strip().lower() not in _ORACLE_TYPES:
            oracle = {**oracle, "type": "diff"}     # unknown type -> weakest oracle
        inject = s.get("inject_at")
        out.append({
            "vuln_class": normalize_vuln_class(vuln_class),
            "payload": payload,
            "inject_at": inject if isinstance(inject, dict) else {},
            "request": s.get("request") if isinstance(s.get("request"), str) else "",
            "oracle": oracle,
            "why": str(s.get("why", ""))[:300],
        })
    return out


def _expand_all(base: list[dict]) -> list[dict]:
    """Base scenarios -> base + encoded variants, ranked, id'd, capped."""
    grown: list[dict] = []
    for s in base:
        marker = str((s.get("oracle") or {}).get("marker") or "") or None
        for text, encodings in expand(s["payload"], s["vuln_class"],
                                      cap=PAYLOAD_MAX_VARIANTS_PER_BASE,
                                      marker=marker):
            variant = dict(s)
            variant["payload"] = text
            variant["encoding"] = list(encodings)
            if encodings and variant.get("request"):
                # the raw request was written for the base payload; a variant must
                # be re-assembled by the hunter rather than sent verbatim
                variant["request"] = ""
            grown.append(variant)
    for i, s in enumerate(grown[:PAYLOAD_MAX_SCENARIOS], start=1):
        s["id"] = f"s{i}"
        s["rank"] = i
    return grown[:PAYLOAD_MAX_SCENARIOS]


def _merge_kb_seeds(existing: list[dict], vc: str, fingerprint: dict, item: dict,
                    in_scope: list[str]) -> list[dict]:
    """Union the deterministic Technique-KB seed floor into forge output.

    Applied AFTER the cache/LLM step on BOTH paths, so a stale pre-KB cache entry
    cannot suppress the floor. Seeds are gated + mutation-expanded + scoped like any
    base payload and are deduped against what the LLM/cache already produced. Seeds
    are NEVER written to the cache (the caller persists only the LLM base). The
    result is renumbered and capped. Returns `existing` (renumbered) on any failure
    or empty KB — never raises, never shrinks below the LLM output."""
    def _renumber(xs: list[dict]) -> list[dict]:
        for i, s in enumerate(xs, start=1):
            if isinstance(s, dict):
                s["id"], s["rank"] = f"s{i}", i
        return xs
    try:
        from amaterasu.agent import technique_kb
        seeds = technique_kb.seed_payloads(vc, fingerprint, lead=item)
        if not seeds:
            return _renumber(list(existing))
        for s in seeds:
            s.setdefault("vuln_class", vc)
        base_allowed, _ = filter_scenarios(seeds)
        grown = _expand_all(base_allowed)
        grown, _ = filter_scenarios(grown)
        grown, _ = scope_filter(grown, in_scope)
        have = {str((e or {}).get("payload")) for e in existing if isinstance(e, dict)}
        new_seeds = [s for s in grown if str(s.get("payload")) not in have]
        if not new_seeds:
            return _renumber(list(existing))
        # Reserve at least one slot for the deterministic floor: a FULL stale cache
        # (already PAYLOAD_MAX_SCENARIOS LLM scenarios) must not crowd every KB seed
        # out, or a resumed run gets zero KB grounding — the exact failure this floor
        # exists to prevent (R5).
        keep = min(len(existing), PAYLOAD_MAX_SCENARIOS - 1)
        merged = list(existing[:keep]) + new_seeds
        return _renumber(merged[:PAYLOAD_MAX_SCENARIOS])
    except Exception:
        return _renumber(list(existing))


def _revalidate_cached(cached, vuln_class: str) -> list[dict]:
    """Re-run structural validation over cached entries, one at a time so a single
    wrong-shaped entry cannot take the rest (or the hunt) down. The deterministic
    `encoding` field is carried over — validate_scenarios does not emit it."""
    out: list[dict] = []
    for entry in (cached if isinstance(cached, list) else []):
        ok = validate_scenarios([entry], vuln_class)
        if not ok:
            continue
        enc = entry.get("encoding") if isinstance(entry, dict) else None
        ok[0]["encoding"] = list(enc) if isinstance(enc, list) else []
        out.append(ok[0])
    return out[:PAYLOAD_MAX_SCENARIOS]


def _emit_rejections(elog, host: str, vc: str, rejected, *, agent_id=None) -> None:
    for s, rule in rejected or []:
        elog.emit("payload_rejected", host=host, phase="hunt", agent_id=agent_id,
                  detail={"rule": rule, "vuln_class": vc,
                          "payload": str((s or {}).get("payload"))[:120]
                          if isinstance(s, dict) else "",
                          # the request head makes a rejection checkable from the
                          # trace alone, instead of reproducible only by hand
                          "request_head": str((s or {}).get("request"))[:120]
                          if isinstance(s, dict) else ""})


_REQUEST_LINE_RE = re.compile(r"^[A-Za-z]+[ \t]+(\S+)[ \t]+HTTP/\d")
_HOST_HEADER_RE = re.compile(r"^[Hh][Oo][Ss][Tt][ \t]*:[ \t]*(\S+)$")
# absolute-form target only: the scheme must START the target, otherwise a
# `/?url=http://x/` origin-form path would be mistaken for a proxy-style request
_ABS_URI_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")


def _authority(token: str) -> str:
    """The bare authority of a URI/host token — no scheme, path, query or userinfo."""
    rest = token.split("://", 1)[1] if "://" in token else token
    for sep in ("/", "?", "#"):
        rest = rest.split(sep, 1)[0]
    return rest.rpartition("@")[2]


def request_destinations(req: str) -> list[str]:
    """Where a raw HTTP request is actually SENT: the absolute-URI authority in the
    request line (proxy-style requests) plus the `Host:` header — and nothing else.

    A host appearing in the query string, the body, or an XML entity is payload
    content aimed AT the destination (SSRF/XXE/callback oracles), not a destination,
    so it must not be audited here. Returns [] when no destination is recognizable
    (no request line, no host anywhere) — callers treat that as fail-closed."""
    lines = (req or "").replace("\r\n", "\n").split("\n")
    m = _REQUEST_LINE_RE.match(lines[0].strip()) if lines else None
    if not m:
        return []                     # not a raw request we can reason about -> drop
    dests: list[str] = []
    target = m.group(1)
    if _ABS_URI_RE.match(target):
        dests.append(_authority(target))
    for line in lines[1:]:
        if not line.strip():
            break                     # headers end at the blank line; the rest is body
        hm = _HOST_HEADER_RE.match(line.strip())
        if hm:
            dests.append(_authority(hm.group(1)))
            break                     # only the first Host: header is the destination
    return [d for d in dests if d]


def scope_filter(scenarios, in_scope) -> tuple[list[dict], list[tuple[dict, str]]]:
    """Drop scenarios whose raw `request` is SENT to an out-of-scope host.

    The forge hands the hunter a ready-to-send raw HTTP request with an "execute
    these in order" instruction, so a hallucinated absolute URL or `Host:` header
    would be sent BEFORE the post-PoC audit could notice. Only the request's
    DESTINATION is audited (see `request_destinations`) — auditing the whole text
    would drop legitimate SSRF/XXE/callback payloads that merely *mention* another
    host. Fail-closed: if the gate cannot be built, or the destination is missing,
    out of scope, or unparseable, the scenario is dropped."""
    try:
        gate = ScopeGate(list(in_scope or []))
    except Exception:
        gate = None
    allowed: list[dict] = []
    rejected: list[tuple[dict, str]] = []
    for s in scenarios or []:
        req = (s.get("request") or "") if isinstance(s, dict) else ""
        if not req:
            allowed.append(s)
            continue
        dests = request_destinations(req)
        if gate is None or not dests:
            rejected.append((s, NO_DESTINATION_RULE))
            continue
        # scope_audit owns the host matching (incl. its malformed-token
        # fail-closed path); feed it one scheme'd destination at a time.
        bad = [h for d in dests for h in scope_audit("https://" + d, gate)]
        (rejected.append((s, OUT_OF_SCOPE_RULE)) if bad else allowed.append(s))
    return allowed, rejected


def forge(item: dict, fingerprint: dict, *, host: str, provider, in_scope: list[str],
          ledger: ForgeLedger, model: str, thinking=None, elog=None,
          run_agent=_run_agent, agent_id: str | None = None) -> list[dict]:
    """Ranked test scenarios for this lead, or [] (never raises)."""
    try:
        vc = normalize_vuln_class(str(item.get("vuln_class") or ""))
        if vc not in PAYLOAD_CLASSES:
            return []
        key = forge_key(host, vc, fingerprint)
        cached = ledger.cache_get(key)
        if cached is not None:
            # NEVER trust the cache: the file is user-writable and entries written
            # before a gate/scope hardening must be re-checked, not replayed.
            safe = _revalidate_cached(cached, vc)
            safe, _ = filter_scenarios(safe)
            safe, oos = scope_filter(safe, in_scope)
            safe = _merge_kb_seeds(safe, vc, fingerprint, item, in_scope)
            if elog is not None:
                elog.emit("payload_forge", host=host, phase="hunt", agent_id=agent_id,
                          detail={"key": key, "cache_hit": True,
                                  "vuln_class": vc, "n_scenarios": len(safe)})
                _emit_rejections(elog, host, vc, oos, agent_id=agent_id)
            return safe
        if not ledger.admit():
            return []
        res = run_agent("payload_smith", _forge_body(item, fingerprint), in_scope,
                        provider=provider, model=model, vuln_class=vc,
                        thinking=thinking, max_turns=FORGE_MAX_TURNS)
        ledger.record()
        base = validate_scenarios(res.get("data"), vc)
        # Gate the BASE payloads before expansion: a destructive base must never be
        # allowed to spawn encoded variants either — an encoded "DROP TABLE" still
        # drops the table once the server decodes it, it just evades the regex.
        base_allowed, base_rejected = filter_scenarios(base)
        grown = _expand_all(base_allowed)
        allowed, rejected = filter_scenarios(grown)
        allowed, oos = scope_filter(allowed, in_scope)
        rejected = base_rejected + rejected + oos
        for i, s in enumerate(allowed, start=1):
            s["id"], s["rank"] = f"s{i}", i          # re-number after gating
        ledger.cache_put(key, allowed)               # cache the LLM base ONLY
        allowed = _merge_kb_seeds(allowed, vc, fingerprint, item, in_scope)
        if elog is not None:
            elog.emit("payload_forge", host=host, phase="hunt", agent_id=agent_id,
                      detail={"key": key, "cache_hit": False, "vuln_class": vc,
                              "model": model, "n_base": len(base),
                              "n_after_mutate": len(grown),
                              "n_rejected": len(rejected),
                              "n_scenarios": len(allowed)})
            _emit_rejections(elog, host, vc, rejected, agent_id=agent_id)
        return allowed
    except Exception:
        return []        # the forge NEVER breaks a hunt


def render_block(scenarios: list[dict]) -> str:
    """The TEST SCENARIOS prompt block prepended to the hunt body."""
    if not scenarios:
        return ""
    lines = ["\n# TEST SCENARIOS (forged for this exact lead — use these first):"]
    for s in scenarios:
        loc = s.get("inject_at") or {}
        enc = ",".join(s.get("encoding") or []) or "none"
        lines.append(
            f"[{s.get('id')}] payload={s.get('payload')!r} "
            f"inject={loc.get('location', '?')}:{loc.get('name', '?')} encoding={enc}\n"
            f"     oracle({(s.get('oracle') or {}).get('type', '?')}): "
            f"{(s.get('oracle') or {}).get('expect', '')} "
            f"[marker={(s.get('oracle') or {}).get('marker', '')}]\n"
            f"     why: {s.get('why', '')}")
        if s.get("request"):
            lines.append(f"     request: {s['request']}")
    lines.append(
        "Execute these in order and STOP at the first satisfied oracle; put the "
        "winning `scenario_id` on the candidate you return. If ALL of them fail, "
        "report what the filter did to each one (reflected-but-escaped / 403 WAF / "
        "parser error / no change) in your kill_reason or consult request — that "
        "observation is the evidence the senior needs.\n")
    return "\n".join(lines)
