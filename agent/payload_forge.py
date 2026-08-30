"""Payload forge: turn one lead into ranked, encoded, oracle-carrying test scenarios.

The only LLM step is base-payload generation by the `payload_smith` role. Everything
else — encoding expansion, destructive filtering, ranking, capping, caching, prompt
rendering — is deterministic code. Every failure path returns [] so a hunt is never
blocked, slowed, or crashed by the forge."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from amaterasu.agent.config import (PAYLOAD_CLASSES, PAYLOAD_MAX_SCENARIOS,
                                    PAYLOAD_MAX_VARIANTS_PER_BASE, forge_budget)
from amaterasu.agent.dispatch import run_agent as _run_agent
from amaterasu.agent.payload_gate import filter_scenarios
from amaterasu.agent.payload_mutate import expand
from amaterasu.agent.vuln_catalog import normalize_vuln_class

_ORACLE_TYPES = frozenset({"reflect", "timing", "callback", "error", "diff"})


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


def forge(item: dict, fingerprint: dict, *, host: str, provider, in_scope: list[str],
          ledger: ForgeLedger, model: str, thinking=None, elog=None,
          run_agent=_run_agent) -> list[dict]:
    """Ranked test scenarios for this lead, or [] (never raises)."""
    try:
        vc = normalize_vuln_class(str(item.get("vuln_class") or ""))
        if vc not in PAYLOAD_CLASSES:
            return []
        key = forge_key(host, vc, fingerprint)
        cached = ledger.cache_get(key)
        if cached is not None:
            if elog is not None:
                elog.emit("payload_forge", host=host, phase="hunt",
                          detail={"key": key, "cache_hit": True,
                                  "vuln_class": vc, "n_scenarios": len(cached)})
            return cached
        if not ledger.admit():
            return []
        res = run_agent("payload_smith", _forge_body(item, fingerprint), in_scope,
                        provider=provider, model=model, vuln_class=vc,
                        thinking=thinking)
        ledger.record()
        base = validate_scenarios(res.get("data"), vc)
        # Gate the BASE payloads before expansion: a destructive base must never be
        # allowed to spawn encoded variants either — an encoded "DROP TABLE" still
        # drops the table once the server decodes it, it just evades the regex.
        base_allowed, base_rejected = filter_scenarios(base)
        grown = _expand_all(base_allowed)
        allowed, rejected = filter_scenarios(grown)
        rejected = base_rejected + rejected
        for i, s in enumerate(allowed, start=1):
            s["id"], s["rank"] = f"s{i}", i          # re-number after gating
        ledger.cache_put(key, allowed)
        if elog is not None:
            elog.emit("payload_forge", host=host, phase="hunt",
                      detail={"key": key, "cache_hit": False, "vuln_class": vc,
                              "model": model, "n_base": len(base),
                              "n_after_mutate": len(grown),
                              "n_rejected": len(rejected),
                              "n_scenarios": len(allowed)})
            for s, rule in rejected:
                elog.emit("payload_rejected", host=host, phase="hunt",
                          detail={"rule": rule, "vuln_class": vc,
                                  "payload": str((s or {}).get("payload"))[:120]
                                  if isinstance(s, dict) else ""})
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
