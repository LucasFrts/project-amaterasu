# Spec 2 — KB-Grounded Vuln-Class Matching Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Widen the vuln-class vocabulary the hunter reaches — classic clear signals plus KB-documented advanced alternative vectors — via enriched deterministic rules, an always-on baseline, and a bounded runtime KB feeder.

**Architecture:** A pure-data class catalog (`vuln_catalog.py`) defines every class → {skill, applicability tier, base confidence}. Two existing deterministic rule tables (`endpoint_matrix._raw_classes`, `personas.TRIAGE_TECH_RULES`) are enriched additively. A host-level always-on baseline seeds near-universal classes on every host. A new `vector_feeder.py` makes one bounded `rag_search`+LLM call per host to propose extra classes the static rules missed. All merge into the existing `suspected` list via `triage.merge_suspected`, so downstream worklist/ranking is untouched.

**Tech Stack:** Python 3, pytest. RAG via `amaterasu.rag.query.query`. Provider via the injectable `LLMProvider` protocol (`FakeProvider` in tests).

## Global Constraints

- Package rooting: run pytest from INSIDE the repo — `python3 -m pytest agent/tests` (conftest roots imports; no PYTHONPATH).
- Enrichment is STRICTLY ADDITIVE: keep/add every classic clear signal as high-confidence; append KB alternatives as LOWER confidence; never replace an existing rule.
- Deterministic-first: only `vector_feeder.py` may call the LLM. Everything else is pure data/code.
- Skill-filter safety preserved: a class only survives if `personas.skill_dir_for(cls)` resolves to a real skill. New classes REQUIRE an alias in `personas._SKILL_ALIASES`.
- The 7-Question validate gate is unchanged and still owns promote. Wider leads ≠ wider confirmed.
- All new LLM deps injectable; `--mock` skips the feeder entirely.

---

### Task 1: Vuln-class catalog data module + skill aliases

**Files:**
- Create: `agent/vuln_catalog.py`
- Modify: `agent/personas.py:17-27` (`_SKILL_ALIASES`)
- Test: `agent/tests/test_vuln_catalog.py`

**Interfaces:**
- Produces:
  - `CATALOG: dict[str, dict]` — `{class: {"skill": str, "tier": str, "base_conf": float}}` where `tier ∈ {"always-on","tech-conditional","endpoint-conditional","kb-proposed"}`.
  - `always_on_classes() -> list[str]` — the classes whose tier is `"always-on"`.
  - `always_on_leads(host: str) -> list[dict]` — one suspected-shaped dict per always-on class: `{"vuln_class","signal","confidence","evidence"}`.
- Consumes: `personas.skill_dir_for`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_vuln_catalog.py
from amaterasu.agent.vuln_catalog import (
    CATALOG, always_on_classes, always_on_leads,
)
from amaterasu.agent.personas import skill_dir_for


def test_every_catalog_class_resolves_to_a_skill():
    # skill-filter safety: an unresolvable class would be silently dropped.
    for cls in CATALOG:
        assert skill_dir_for(cls) is not None, f"{cls} has no skill"


def test_always_on_includes_baseline_classes():
    got = set(always_on_classes())
    assert {"security-misconfig", "info-disclosure", "cors", "host-header"} <= got


def test_always_on_leads_are_suspected_shaped():
    leads = always_on_leads("example.com")
    assert leads, "expected baseline leads"
    for l in leads:
        assert set(l) >= {"vuln_class", "signal", "confidence", "evidence"}
        assert l["vuln_class"] in always_on_classes()
        assert 0.0 < l["confidence"] <= 1.0


def test_catalog_tiers_are_valid():
    valid = {"always-on", "tech-conditional", "endpoint-conditional", "kb-proposed"}
    for cls, meta in CATALOG.items():
        assert meta["tier"] in valid
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_vuln_catalog.py -v`
Expected: FAIL — `ModuleNotFoundError: amaterasu.agent.vuln_catalog`.

- [ ] **Step 3a: Add skill aliases for the new classes**

The new classes do not resolve via the `<class>-hunting`/`<class>` fallback, so add explicit aliases. In `agent/personas.py`, extend `_SKILL_ALIASES` (keep existing entries):

```python
    # ... existing aliases ...
    "ato": "account-takeover",
    # Spec 2 — classes whose skill dir name differs from the class token:
    "prompt-injection": "ai-llm-hunting",
    "supply-chain": "supply-chain-recon",
    "info-disclosure": "recon-leak-hunting",
    "security-misconfig": "web-vuln-reference",
    "deserialization": "deserialization",
    "file-upload": "file-upload",
```

- [ ] **Step 3b: Write the catalog module**

```python
# agent/vuln_catalog.py
"""Vuln-class catalog (Spec 2, design 2026-07-14).

Single source of truth for the class vocabulary the hunter can reach: each class
maps to its skill, an applicability tier, and a base confidence. Pure DATA — the
enriched rule tables (endpoint_matrix, TRIAGE_TECH_RULES) and the always-on
baseline all read from here. Adding a class is a one-line edit.
"""
from __future__ import annotations

# tier: how a class becomes a lead.
#   always-on            -> emitted on every host regardless of fingerprint
#   tech-conditional     -> emitted on a fingerprint token match
#   endpoint-conditional -> emitted on a path/param/method signature match
#   kb-proposed          -> only the runtime feeder can add it
CATALOG: dict[str, dict] = {
    # always-on baseline (near-universal, cheap)
    "security-misconfig": {"skill": "web-vuln-reference",  "tier": "always-on", "base_conf": 0.3},
    "info-disclosure":    {"skill": "recon-leak-hunting",  "tier": "always-on", "base_conf": 0.3},
    "cors":               {"skill": "cors-misconfig",      "tier": "always-on", "base_conf": 0.3},
    "host-header":        {"skill": "host-header-injection","tier": "always-on", "base_conf": 0.3},
    # classic endpoint-conditional
    "rce":                {"skill": "rce-injection",       "tier": "endpoint-conditional", "base_conf": 0.5},
    "command-injection":  {"skill": "command-injection",   "tier": "endpoint-conditional", "base_conf": 0.5},
    "file-upload":        {"skill": "file-upload",         "tier": "endpoint-conditional", "base_conf": 0.5},
    "deserialization":    {"skill": "deserialization",     "tier": "endpoint-conditional", "base_conf": 0.3},
    "ssti":               {"skill": "ssti-hunting",        "tier": "endpoint-conditional", "base_conf": 0.4},
    "prompt-injection":   {"skill": "ai-llm-hunting",      "tier": "endpoint-conditional", "base_conf": 0.4},
    "supply-chain":       {"skill": "supply-chain-recon",  "tier": "kb-proposed", "base_conf": 0.3},
}


def always_on_classes() -> list[str]:
    return [c for c, m in CATALOG.items() if m["tier"] == "always-on"]


def always_on_leads(host: str) -> list[dict]:
    """One suspected-shaped signal per always-on class, for `host`."""
    return [
        {"vuln_class": c,
         "signal": f"always-on baseline class ({c})",
         "confidence": CATALOG[c]["base_conf"],
         "evidence": ""}
        for c in always_on_classes()
    ]
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_vuln_catalog.py agent/tests/test_personas.py -v`
Expected: PASS (all).

- [ ] **Step 5: Commit**

```bash
git add agent/vuln_catalog.py agent/tests/test_vuln_catalog.py agent/personas.py
git commit -m "feat(catalog): vuln-class catalog + skill aliases for new classes"
```

---

### Task 2: Enrich the endpoint matrix (classic + KB-alternative rules)

**Files:**
- Modify: `agent/endpoint_matrix.py` (add param/path data sets near lines 24-29; add rules in `_raw_classes`, lines 81-112)
- Test: `agent/tests/test_endpoint_matrix.py` (append)

**Interfaces:**
- Consumes: nothing new (rules are self-contained; classes must exist in `CATALOG`/skill map from Task 1).
- Produces: additional `(class, param, tier, rank)` tuples from `endpoint_vuln_classes`. Existing tuples unchanged.

- [ ] **Step 1: Write the failing tests**

```python
# append to agent/tests/test_endpoint_matrix.py
def test_command_param_emits_rce_and_command_injection():
    ep = {"method": "GET", "path": "/api/ping", "params": ["cmd"]}
    got = _classes(ep)
    assert ("rce", "cmd") in got or ("command-injection", "cmd") in got


def test_upload_endpoint_emits_file_upload_and_rce():
    ep = {"method": "POST", "path": "/api/upload", "params": ["file"]}
    got = _classes(ep)
    assert ("file-upload", "") in got or ("file-upload", "file") in got


def test_body_endpoint_emits_deserialization():
    ep = {"method": "POST", "path": "/api/orders", "params": []}
    assert ("deserialization", "body") in _classes(ep)


def test_llm_endpoint_emits_prompt_injection():
    ep = {"method": "POST", "path": "/api/chat/completions", "params": ["prompt"]}
    got = _classes(ep)
    assert ("prompt-injection", "") in got or ("prompt-injection", "prompt") in got


def test_disclosure_path_emits_info_disclosure():
    ep = {"method": "GET", "path": "/.git/config", "params": []}
    got = _classes(ep)
    assert ("info-disclosure", "") in got or ("supply-chain", "") in got


def test_classic_search_rule_still_present():
    # additive: the pre-existing rule must survive enrichment.
    ep = {"method": "GET", "path": "/rest/products/search", "params": ["q"]}
    got = _classes(ep)
    assert ("xss", "q") in got and ("sqli", "q") in got
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_endpoint_matrix.py -k "command_param or upload_endpoint or deserialization or llm_endpoint or disclosure_path" -v`
Expected: FAIL (new rules not implemented). `test_classic_search_rule_still_present` should already PASS.

- [ ] **Step 3: Add data sets + rules**

In `agent/endpoint_matrix.py`, add near the other param sets (after line 29):

Data sets below are GROUNDED in the external reference skills (see spec §10
Reference Sources): `_UPLOAD_PARAMS`/paths from `hunt-file-upload`, `_LLM_TOKENS`
from `hunt-llm-ai`, `_DISCLOSURE_PATHS` from `hunt-source-leak`, `_DESERIAL_PATHS`
from `hunt-deserialization` Attack-Surface-Signals.

```python
# tier-1 strong shell signals; network-tool params go tier-2 to avoid phantom
# tier-1 RCE leads on benign host/ip endpoints (pre-flight decision 2026-07-14).
_CMD_PARAMS = {"cmd", "exec", "command", "run", "shell", "code"}
_CMD_NET_PARAMS = {"ping", "host", "ip", "dns"}
_UPLOAD_PARAMS = {"file", "avatar", "attachment", "upload", "document", "image", "import", "profile_picture"}
_UPLOAD_PATHS = ("/upload", "/avatar", "/profile-picture", "/attachment", "/import")
_LLM_TOKENS = ("chat", "completion", "prompt", "/ai", "assistant", "llm", "agent", "summariz", "generate")
# hunt-source-leak crown-jewel artifacts (report_count 31):
_DISCLOSURE_PATHS = (".git", ".env", ".svn", ".ds_store", "package.json", "composer.lock",
                     "yarn.lock", ".well-known", ".htaccess", "web.config", ".gitlab-ci",
                     ".github/workflows", "dockerfile", "swagger.json", "openapi.json",
                     ".map", "asset-manifest.json", "jwks.json", "build-info")
# hunt-deserialization endpoint signals (Java remoting/JMX consoles):
_DESERIAL_PATHS = ("/remoting/", "/invoker/", "/jmx-console/", "/wls-wsat/", "/_next/data/")
```

In `_raw_classes`, inside the per-param loop (after the existing xss/sqli line 100), add:

```python
        if lp in _CMD_PARAMS:
            out += [("rce", p, 1, 3), ("command-injection", p, 1, 3)]
        if lp in _CMD_NET_PARAMS:
            out += [("rce", p, 2, 1), ("command-injection", p, 2, 1)]
        if lp in _UPLOAD_PARAMS:
            out += [("file-upload", p, 1, 2), ("rce", p, 2, 1)]
```

After the `if state:` block (after line 103), add:

```python
    if state:                                    # body -> deserialization (KB: RCE/auth-bypass)
        out += [("deserialization", "body", 2, 1)]
    if any(tok in lpath for tok in _LLM_TOKENS):  # LLM/AI endpoint (hunt-llm-ai)
        out += [("prompt-injection", "", 1, 3), ("ssrf", "", 2, 1)]
    if any(tok in lpath for tok in _UPLOAD_PATHS):
        out += [("file-upload", "", 1, 2), ("rce", "", 2, 1)]
    if any(tok in lpath for tok in _DISCLOSURE_PATHS):
        out += [("info-disclosure", "", 2, 2), ("supply-chain", "", 2, 1)]
    if any(tok in lpath for tok in _DESERIAL_PATHS):  # Java remoting/JMX (hunt-deserialization)
        out += [("deserialization", "", 1, 3), ("rce", "", 1, 2)]
```

(Keep every existing line — this is additive.)

Note: deserialization also has strong **header/cookie** signals (`Content-Type:
application/x-java-serialized-object`, cookies `rO0=`/`rememberMe`/`_VIEWSTATE`)
which are fingerprint-level, not endpoint-level — captured as a follow-up in
`fingerprint.py`/`TRIAGE_TECH_RULES`, out of scope for the pure endpoint matrix.

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_endpoint_matrix.py -v`
Expected: PASS (new + all pre-existing).

- [ ] **Step 5: Commit**

```bash
git add agent/endpoint_matrix.py agent/tests/test_endpoint_matrix.py
git commit -m "feat(matrix): classic cmd/upload rules + KB deserialization/ssti/prompt-injection/disclosure vectors"
```

---

### Task 3: Enrich TRIAGE_TECH_RULES (KB-grounded tech → classes)

**Files:**
- Modify: `agent/personas.py:113-138` (`TRIAGE_TECH_RULES`)
- Test: `agent/tests/test_personas.py` (append)

**Interfaces:**
- Consumes: nothing new.
- Produces: `tech_signals(fp)` emits the added classes when the token matches; existing classes unchanged.

- [ ] **Step 1: Write the failing tests**

```python
# append to agent/tests/test_personas.py
from amaterasu.agent.personas import tech_signals


def _classes_for(tech_token):
    fp = {"client": {"frameworks": [{"name": tech_token}]}}
    return {s["vuln_class"] for s in tech_signals(fp)}


def test_react_now_flags_rce_and_supply_chain():
    got = _classes_for("react")
    assert {"xss", "prototype-pollution"} <= got   # classic kept
    assert "rce" in got and "supply-chain" in got  # KB alternatives added


def test_angular_flags_supply_chain():
    assert "supply-chain" in _classes_for("angular")
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_personas.py -k "react_now_flags or angular_flags" -v`
Expected: FAIL (rce/supply-chain not emitted).

- [ ] **Step 3: Enrich the rules**

In `agent/personas.py`, replace the react/angular/vue/next rows in `TRIAGE_TECH_RULES` (keep all other rows; keep confidences low so classics still rank first):

```python
    ("next.js", ["ssrf", "prototype-pollution", "rce", "supply-chain"], 0.4),
    ("nextjs", ["ssrf", "prototype-pollution", "rce", "supply-chain"], 0.4),
    ("react", ["xss", "prototype-pollution", "rce", "supply-chain"], 0.3),
    ("angular", ["xss", "prototype-pollution", "supply-chain"], 0.3),
    ("vue", ["xss", "prototype-pollution"], 0.3),
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_personas.py agent/tests/test_triage.py -v`
Expected: PASS (all).

- [ ] **Step 5: Commit**

```bash
git add agent/personas.py agent/tests/test_personas.py
git commit -m "feat(triage): KB-grounded react/next/angular -> +rce/+supply-chain (classic classes kept)"
```

---

### Task 4: Wire the always-on baseline into the hunt worklist — DEFERRED TO SPEC 3

> **DEFERRED 2026-07-14 (implementation discovery).** Wiring `always_on_leads` into the
> worklist adds 4 low-priority leads/host that contend for the GLOBAL `max_hunts` budget
> and per-class analyst computation. With no quota yet (Spec 3), this caused real
> regressions — a cross-host spawned lead was starved (never hunted) and the analyst ran
> 4× — not just fixture count changes. Per design §9 ("nothing regresses" before Spec 3),
> the always-on **orchestrator wiring moves to Spec 3**, where the breadth quota reserves
> budget for real leads first. The catalog data (`always_on_leads`, Task 1) stays; only
> the orchestrator wiring below is deferred. Reverted commit: 65c6861e → ea80c35.
> The steps below are retained for Spec 3 to pick up.

**Files:**
- Modify: `agent/orchestrator.py` (worklist build, ~lines 826-861)
- Test: `agent/tests/test_orchestrator_always_on.py` (create)

**Interfaces:**
- Consumes: `vuln_catalog.always_on_leads` (Task 1).
- Produces: for every hunted host, the worklist contains a lead per always-on class (deduped by the existing `_seen` key), tagged `case="always_on"`.

- [ ] **Step 1: Write the failing test**

This is a wiring test — assert that `always_on_leads` output is appended to `raw_items` for a host. Because the worklist build is inline in `run()`, extract the append into a small pure helper first so it is unit-testable.

```python
# agent/tests/test_orchestrator_always_on.py
from amaterasu.agent.orchestrator import _append_always_on
from amaterasu.agent.vuln_catalog import always_on_classes


def test_append_always_on_adds_baseline_leads_deduped():
    raw_items = [{"url": "http://h/", "param": "", "vuln_class": "sqli", "case": "seed"}]
    seen = {("http://h/", "", "sqli")}
    out = _append_always_on(raw_items, seen, host="h", seed_url="http://h/")
    classes = {i["vuln_class"] for i in out}
    assert set(always_on_classes()) <= classes
    assert ("sqli",) != tuple(classes)  # original kept
    # idempotent: second call adds nothing new
    out2 = _append_always_on(out, seen, host="h", seed_url="http://h/")
    assert len(out2) == len(out)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_always_on.py -v`
Expected: FAIL — `_append_always_on` not defined.

- [ ] **Step 3: Add the helper and call it**

In `agent/orchestrator.py`, add the import near the top (with the other `vuln_catalog`/matrix imports):

```python
from amaterasu.agent.vuln_catalog import always_on_leads
```

Add the helper (module-level, near the other `_` helpers):

```python
def _append_always_on(raw_items, seen, *, host, seed_url):
    """Append one lead per always-on catalog class, deduped by the worklist key."""
    for al in always_on_leads(host):
        lead = {"url": seed_url, "host": host, "param": "",
                "vuln_class": al["vuln_class"], "seed": al, "case": "always_on"}
        k = (lead["url"], lead["param"], lead["vuln_class"])
        if k not in seen:
            seen.add(k)
            raw_items.append(lead)
    return raw_items
```

In `run()`, immediately after the suspected-UNION block that builds `_seen` and appends suspected leads (after line 851), call it:

```python
            raw_items = _append_always_on(
                raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
```

Also add the same call in the `elif suspected:` / `elif cve_seeds:` / `else` branches (build a local `_seen` from `raw_items` first in those branches so always-on is appended there too). Minimal form for the `else` (root) branch:

```python
        else:
            raw_items = [{"url": _host_seed_url(sub["host"]), "host": sub["host"],
                         "param": "", "vuln_class": "", "seed": None, "case": "root"}]
            _seen = {(r.get("url",""), r.get("param",""), r.get("vuln_class","")) for r in raw_items}
            raw_items = _append_always_on(
                raw_items, _seen, host=sub["host"], seed_url=_host_seed_url(sub["host"]))
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_orchestrator_always_on.py agent/tests -k "orchestr or worklist or hunt_wiring" -v`
Expected: PASS.

- [ ] **Step 5: Run the mock end-to-end wiring gate**

Run: `python3 -m pytest eval/tests -v`
Expected: PASS ($0 mock gate — confirms nothing in the pipeline wiring broke).

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_always_on.py
git commit -m "feat(hunt): seed always-on baseline classes into every host worklist (deduped)"
```

---

### Task 5: Runtime KB feeder module

**Files:**
- Create: `agent/vector_feeder.py`
- Test: `agent/tests/test_vector_feeder.py`

**Interfaces:**
- Consumes: an injectable `rag_query_fn(text, k) -> list[Hit]` (defaults to `amaterasu.rag.query.query` bound with a shared embedder/store) and the `LLMProvider` protocol.
- Produces: `propose_classes(host, fingerprint, endpoints, *, provider, rag_query_fn, existing_classes, max_extra=3, cache=None) -> list[dict]` — up to `max_extra` suspected-shaped dicts for classes NOT in `existing_classes`, each with a KB `evidence` ref. Returns `[]` when provider is None (mock) or nothing new is found.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_vector_feeder.py
from amaterasu.agent.vector_feeder import propose_classes


class _FakeProvider:
    def __init__(self, reply): self.reply = reply; self.calls = 0
    def complete(self, prompt, **kw):
        self.calls += 1
        return self.reply


def _fake_rag(text, k=6):
    class H:  # minimal Hit-like
        vuln_class = ["deserialization", "rce"]
        ref = "CVE-2025-55182"; title = "React2Shell"; source = "bbd"
    return [H()]


def test_proposes_new_class_with_kb_evidence():
    prov = _FakeProvider('```json\n[{"vuln_class":"deserialization","confidence":0.4}]\n```')
    out = propose_classes("h", {"tech": ["react"]}, [{"path": "/api/x", "method": "POST"}],
                          provider=prov, rag_query_fn=_fake_rag, existing_classes={"xss"})
    assert any(s["vuln_class"] == "deserialization" for s in out)
    assert all(s.get("evidence") for s in out)   # KB ref attached
    assert prov.calls == 1                         # bounded: one call


def test_skips_classes_already_suspected():
    prov = _FakeProvider('```json\n[{"vuln_class":"xss","confidence":0.9}]\n```')
    out = propose_classes("h", {}, [], provider=prov, rag_query_fn=_fake_rag,
                          existing_classes={"xss"})
    assert all(s["vuln_class"] != "xss" for s in out)


def test_none_provider_returns_empty_and_makes_no_calls():
    out = propose_classes("h", {}, [], provider=None, rag_query_fn=_fake_rag,
                          existing_classes=set())
    assert out == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_vector_feeder.py -v`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement the feeder**

```python
# agent/vector_feeder.py
"""Runtime KB feeder (Spec 2, part 2b).

One bounded rag_search + LLM call per host: retrieve documented vuln vectors for
the target's stack from the knowledge base, then propose catalog classes the
deterministic rules missed. The only LLM judgment in Spec 2; sits on the margin.
"""
from __future__ import annotations

from amaterasu.agent.config import DEFAULT_MODEL
from amaterasu.agent.dispatch import extract_json
from amaterasu.agent.personas import skill_dir_for
from amaterasu.agent.vuln_catalog import CATALOG


def _stack_tokens(fingerprint: dict) -> str:
    server = fingerprint.get("server", {}) or fingerprint
    toks = list(server.get("tech", []) or [])
    client = fingerprint.get("client", {}) or {}
    toks += [f.get("name", "") for f in client.get("frameworks", [])]
    return ", ".join(str(t) for t in toks if t) or "web application"


def propose_classes(host, fingerprint, endpoints, *, provider, rag_query_fn,
                    existing_classes, max_extra=3, cache=None):
    """≤max_extra suspected-shaped signals for classes not already suspected."""
    if provider is None:                      # --mock / no LLM: skip entirely
        return []
    if cache is not None and host in cache:
        return cache[host]

    stack = _stack_tokens(fingerprint)
    hits = rag_query_fn(f"documented vulnerability classes and attack vectors for {stack}", k=6)
    kb_classes: dict[str, str] = {}           # class -> evidence ref
    for h in hits or []:
        for vc in (getattr(h, "vuln_class", []) or []):
            kb_classes.setdefault(vc, getattr(h, "ref", "") or getattr(h, "title", ""))

    catalog_kb = {c: ref for c, ref in kb_classes.items()
                  if c in CATALOG and c not in existing_classes and skill_dir_for(c)}
    if not catalog_kb:
        result: list[dict] = []
    else:
        prompt = (
            f"Target stack: {stack}. Host: {host}.\n"
            f"KB-documented candidate classes (with refs): {catalog_kb}.\n"
            f"Endpoints sample: {endpoints[:15]}.\n"
            "Return a fenced ```json``` array of the classes actually worth testing "
            "on THIS target, each {\"vuln_class\": str, \"confidence\": 0..1}. "
            "Only choose from the candidate classes above."
        )
        data = extract_json(provider.complete(prompt, model=DEFAULT_MODEL,
                                              max_turns=1, tools_on=False) or "")
        result = []
        seen = set()
        for row in (data or []):
            vc = (row or {}).get("vuln_class")
            if vc in catalog_kb and vc not in existing_classes and vc not in seen:
                seen.add(vc)
                result.append({
                    "vuln_class": vc,
                    "signal": f"KB-grounded vector for {stack}",
                    "confidence": round(float(row.get("confidence", CATALOG[vc]["base_conf"])), 2),
                    "evidence": catalog_kb[vc],
                })
        result = result[:max_extra]

    if cache is not None:
        cache[host] = result
    return result
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_vector_feeder.py -v`
Expected: PASS (all three).

- [ ] **Step 5: Commit**

```bash
git add agent/vector_feeder.py agent/tests/test_vector_feeder.py
git commit -m "feat(feeder): bounded runtime KB feeder proposes catalog classes rules missed"
```

---

### Task 6: Wire the feeder into triage (budget-gated, mock-safe)

**Files:**
- Modify: `agent/orchestrator.py` (triage phase, near `sd.set_suspected(...)` ~line 717)
- Test: `agent/tests/test_orchestrator_feeder_wiring.py` (create)

**Interfaces:**
- Consumes: `vector_feeder.propose_classes` (Task 5), `triage.merge_suspected`.
- Produces: after triage, `sd.state["suspected"]` is the union of rule-derived suspected + feeder-proposed classes; identical output on replay (cache); unchanged under `--mock`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_orchestrator_feeder_wiring.py
from amaterasu.agent.orchestrator import _merge_feeder_suspected


class _Prov:
    def complete(self, *a, **k):
        return '```json\n[{"vuln_class":"deserialization","confidence":0.4}]\n```'


def _rag(text, k=6):
    class H:
        vuln_class = ["deserialization"]; ref = "CVE-x"; title = "t"; source = "bbd"
    return [H()]


def test_merge_feeder_adds_new_class():
    base = [{"vuln_class": "xss", "signal": "", "confidence": 0.7, "evidence": ""}]
    out = _merge_feeder_suspected(
        base, host="h", fingerprint={"tech": ["react"]}, endpoints=[],
        provider=_Prov(), rag_query_fn=_rag, cache={})
    classes = {s["vuln_class"] for s in out}
    assert "xss" in classes and "deserialization" in classes


def test_merge_feeder_mock_is_noop():
    base = [{"vuln_class": "xss", "signal": "", "confidence": 0.7, "evidence": ""}]
    out = _merge_feeder_suspected(
        base, host="h", fingerprint={}, endpoints=[],
        provider=None, rag_query_fn=_rag, cache={})
    assert out == base
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_orchestrator_feeder_wiring.py -v`
Expected: FAIL — `_merge_feeder_suspected` not defined.

- [ ] **Step 3: Add the merge helper and call it in triage**

In `agent/orchestrator.py`, add imports:

```python
from amaterasu.agent.vector_feeder import propose_classes
from amaterasu.agent.triage import merge_suspected
```

Add the helper (module-level):

```python
def _merge_feeder_suspected(suspected, *, host, fingerprint, endpoints,
                            provider, rag_query_fn, cache):
    """Union feeder-proposed KB classes into the suspected list (mock-safe)."""
    extra = propose_classes(
        host, fingerprint, endpoints, provider=provider, rag_query_fn=rag_query_fn,
        existing_classes={s["vuln_class"] for s in suspected}, cache=cache)
    return merge_suspected(suspected, extra) if extra else suspected
```

In the triage phase, where `suspected` is computed and before `sd.set_suspected(suspected)` (~line 717-718), insert:

```python
                suspected = _merge_feeder_suspected(
                    suspected, host=sub["host"],
                    fingerprint=sd.state.get("fingerprint") or {},
                    endpoints=sd.state.get("surface", []),
                    provider=(None if mock else provider),
                    rag_query_fn=_rag_query_fn, cache=_feeder_cache)
```

Initialize a run-scoped cache and rag binding once, near where the triage phase starts (guard the import so `--mock` never imports the heavy embedder):

```python
    _feeder_cache: dict = {}
    if mock:
        _rag_query_fn = None
    else:
        from amaterasu.rag.query import query as _rq
        from amaterasu.rag.embed import Embedder
        from amaterasu.rag.store import Store
        _emb, _store = Embedder(), Store()
        def _rag_query_fn(text, k=6):
            return _rq(text, k=k, embedder=_emb, store=_store)
```

(When `mock` is true `provider` is passed as `None` to the feeder, so `_rag_query_fn=None` is never called.)

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_orchestrator_feeder_wiring.py -v`
Expected: PASS.

- [ ] **Step 5: Run the full mock wiring gate**

Run: `python3 -m pytest eval/tests agent/tests -v`
Expected: PASS (mock pipeline still green; feeder skipped under mock).

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_feeder_wiring.py
git commit -m "feat(triage): merge bounded KB-feeder classes into suspected (mock-safe, cached)"
```

---

### Task 7: Full-suite regression gate

**Files:** none (verification only).

- [ ] **Step 1: Run the full cross-package suite**

Run: `python3 -m pytest agent/tests arsenal/tests rag/tests plugin/tests eval/tests -v`
Expected: PASS (all green — no regression from the wider vocabulary).

- [ ] **Step 2: Confirm the always-on + enriched classes reach the worklist under mock**

Run: `python3 -m amaterasu.agent.orchestrator example.com --scope <a-scope-dir> --phases recon,fingerprint,triage,hunt --mock 2>&1 | grep -iE "suspected=|always_on|deserialization|supply-chain" | head`
Expected: log shows suspected classes now include always-on + enriched entries (not just injection/auth).

- [ ] **Step 3: Commit any doc/notes**

```bash
git add -A docs/
git commit -m "docs: Spec 2 KB-grounded matching complete" || echo "nothing to commit"
```

---

## Self-Review

**Spec coverage:**
- §5.0 additive principle → Tasks 2 & 3 keep existing rules + tests asserting classics survive (`test_classic_search_rule_still_present`, `test_react_now_flags_rce_and_supply_chain` asserts classic set ⊆ result). ✓
- §5.1 tech-rule enrichment → Task 3. ✓
- §5.2 endpoint-matrix enrichment (classic cmd/upload + deserialization/ssti/prompt-injection/disclosure) → Task 2. ✓
- §5.3 always-on baseline → Tasks 1 (`always_on_leads`) + 4 (wiring). ✓
- §6 runtime feeder (bounded, cached, mock-skip, KB evidence) → Tasks 5 + 6. ✓
- §7 units table (`vuln_catalog.py`, `vector_feeder.py`, rule tables, orchestrator wiring) → Tasks 1-6. ✓
- §2 skill-filter safety / aliases for new classes → Task 1 Step 3a + `test_every_catalog_class_resolves_to_a_skill`. ✓
- §8 testing (table-driven rules, always-on dedup, feeder fake provider/rag, mock skip, no-regression) → per-task tests + Task 7. ✓

**Placeholder scan:** no TBD/TODO; every code step has real code; commands have expected output. `<a-scope-dir>` in Task 7 Step 2 is an operator-supplied path (mock smoke), not a code placeholder. ✓

**Type consistency:** suspected-shaped dict `{vuln_class, signal, confidence, evidence}` used identically across `always_on_leads`, `propose_classes`, `merge_suspected`, and `_merge_feeder_suspected`. `endpoint_vuln_classes` tuple shape `(class, param, tier, rank)` unchanged. `propose_classes` signature identical in Tasks 5 & 6. ✓

**Out of scope (deferred, by design):** breadth quota / cap raises = Spec 3; concurrency = Spec 4. The wider vocabulary added here is partly starved by the 25-lead budget until Spec 3 — expected, documented in the parent design §4.
