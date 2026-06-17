# Fingerprint → Triage → Specialized Hunt Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rework the amaterasu engine so it fingerprints each host's tech (server + client + JS), triages it into suspected vuln classes via deterministic signals + a fast serious analyst agent, then dispatches specialized hunters (persona + matching skill) seeded by the triage signal — all using Burp as the request/response lens.

**Architecture:** New deterministic `fingerprint` phase fills `subdomain.tech` + `subdomain.fingerprint`. New `triage` phase merges rule-based tech→class signals with a fast `roles/triage.md` agent into `subdomain.suspected`. The `hunt` phase becomes signal-driven: Top-N suspected classes per host, each dispatched as a specialized `run_agent("hunt", …, vuln_class=…)` seeded with the triage evidence. Burp default flips to `auto`; the MCP bundle's dead `claude-bug-bounty` paths are vendored into `amaterasu/dependencies/mcp/` (bug #8).

**Tech Stack:** Python 3.10, pytest, the arsenal docker runner (`run_tool`), `claude -p` provider, RAG/chroma.

---

## File Structure

- Create `amaterasu/agent/fingerprint.py` — deterministic tech collection (parses httpx-fp JSON / nuclei / katana / linkfinder / secrets-hunter via `runner_fn`).
- Modify `amaterasu/arsenal/tools.yaml` — add the rich `httpx-fp` (JSON) tool used by fingerprint.
- Create `amaterasu/agent/triage.py` — deterministic signals + fast agent merge → suspected classes.
- Create `amaterasu/agent/roles/triage.md` — the serious-analyst triage persona.
- Modify `amaterasu/agent/personas.py` — add `TRIAGE_TECH_RULES` + `tech_signals(fp)`.
- Modify `amaterasu/agent/blackboard.py` — `set_fingerprint`, `set_suspected`, real `tech`.
- Modify `amaterasu/agent/config.py` — `PHASES`, `SPECIALIZED_PER_HOST`, `DEEP_JS_STATUS`, `TRIAGE_MAX_TURNS`, burp default.
- Modify `amaterasu/agent/orchestrator.py` — fingerprint + triage phases, signal-driven hunt dispatch.
- Modify `amaterasu/agent/preflight.py` — burp `auto` default already supported; add jar doctor hint.
- Modify `amaterasu/agent/mcp/amaterasu-mcp.json` + create `amaterasu/dependencies/mcp/` — bug #8.

Run all tests with: `cd /home/lucas/projects/bug-bounty && PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`

---

## Task 1: Blackboard — fingerprint, suspected, real tech

**Files:**
- Modify: `amaterasu/agent/blackboard.py`
- Test: `amaterasu/agent/tests/test_blackboard.py`

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_blackboard.py
def test_set_fingerprint_and_suspected_and_tech(tmp_path):
    from amaterasu.agent.blackboard import Apex
    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("api.t.com", live=True, tech=["nginx", "react"])
    sd = apex.subdomain("api.t.com")
    sd.set_fingerprint({"server": {"tech": ["nginx"]}, "client": {}, "js": {}})
    sd.set_suspected([{"vuln_class": "ssrf", "signal": "url param", "confidence": 0.8}])
    # reload from disk to prove persistence
    sd2 = apex.subdomain("api.t.com")
    assert sd2.state["fingerprint"]["server"]["tech"] == ["nginx"]
    assert sd2.state["suspected"][0]["vuln_class"] == "ssrf"
    assert [s for s in apex.state["subdomains"] if s["host"] == "api.t.com"][0]["tech"] == ["nginx", "react"]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_blackboard.py::test_set_fingerprint_and_suspected_and_tech -v`
Expected: FAIL with `AttributeError: 'Subdomain' object has no attribute 'set_fingerprint'`

- [ ] **Step 3: Add the methods + default state keys**

In `amaterasu/agent/blackboard.py`, in `Subdomain.__init__` change the default state to include the new keys:

```python
            self.state = {"host": host, "phase": "init", "surface": [],
                          "fingerprint": {}, "suspected": [],
                          "tested": [], "candidates": [], "confirmed": []}
```

And add methods to `Subdomain` (after `add_surface`):

```python
    def set_fingerprint(self, fp: dict) -> None:
        self.state["fingerprint"] = fp
        self.save()

    def set_suspected(self, items: list[dict]) -> None:
        self.state["suspected"] = items
        self.save()
```

Make existing subdomains tolerant of missing keys: at the end of `__init__`, after loading, add:

```python
        for k, default in (("fingerprint", {}), ("suspected", [])):
            self.state.setdefault(k, default)
```

(`add_subdomain` already stores `tech`; no change needed there.)

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_blackboard.py -v`
Expected: PASS (all blackboard tests)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/blackboard.py amaterasu/agent/tests/test_blackboard.py
git commit -m "feat(amaterasu): blackboard fingerprint/suspected state + tolerant load"
```

---

## Task 2: personas — tech→class rules + tech_signals()

**Files:**
- Modify: `amaterasu/agent/personas.py`
- Test: `amaterasu/agent/tests/test_personas.py`

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_personas.py
def test_tech_signals_maps_fingerprint_to_classes():
    from amaterasu.agent.personas import tech_signals
    fp = {"server": {"tech": ["nginx", "Envoy"], "cve": ["CVE-2023-1234"]},
          "client": {"frameworks": [{"name": "react", "version": "18"}]},
          "js": {"endpoints": ["https://h/graphql"]}}
    sigs = tech_signals(fp)
    classes = {s["vuln_class"] for s in sigs}
    assert "request-smuggling" in classes      # nginx/envoy proxy
    assert "graphql" in classes                # graphql endpoint in JS
    assert "xss" in classes                    # react client
    assert any(s["confidence"] >= 0.8 for s in sigs if "cve" in s["signal"].lower())
    assert all(0.0 <= s["confidence"] <= 1.0 for s in sigs)


def test_tech_signals_empty_fingerprint_is_empty():
    from amaterasu.agent.personas import tech_signals
    assert tech_signals({}) == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py::test_tech_signals_maps_fingerprint_to_classes -v`
Expected: FAIL with `ImportError: cannot import name 'tech_signals'`

- [ ] **Step 3: Implement the rules + signal builder**

Append to `amaterasu/agent/personas.py`:

```python
# Deterministic tech -> candidate-class rules for triage stage 2a. Each rule:
# (substring matched against any lowercased tech/framework token, [classes], base_confidence)
TRIAGE_TECH_RULES = [
    ("salesforce", ["business-logic", "idor", "info-disclosure"], 0.6),
    ("graphql", ["graphql"], 0.7),
    ("nginx", ["request-smuggling", "host-header", "ssrf"], 0.4),
    ("envoy", ["request-smuggling", "host-header", "ssrf"], 0.4),
    ("haproxy", ["request-smuggling", "host-header"], 0.4),
    ("varnish", ["web-cache", "request-smuggling"], 0.4),
    ("wordpress", ["sqli", "xss", "rce"], 0.5),
    ("next.js", ["ssrf", "prototype-pollution"], 0.4),
    ("nextjs", ["ssrf", "prototype-pollution"], 0.4),
    ("oauth", ["oauth-saml-sso", "auth-bypass", "mfa-bypass"], 0.6),
    ("openid", ["oauth-saml-sso", "auth-bypass"], 0.6),
    ("saml", ["oauth-saml-sso", "auth-bypass"], 0.6),
    ("okta", ["oauth-saml-sso", "mfa-bypass"], 0.6),
    ("auth0", ["oauth-saml-sso", "mfa-bypass"], 0.6),
    ("keycloak", ["oauth-saml-sso", "auth-bypass"], 0.6),
    ("react", ["xss", "prototype-pollution"], 0.3),
    ("angular", ["xss", "prototype-pollution"], 0.3),
    ("vue", ["xss", "prototype-pollution"], 0.3),
]


def _fp_tokens(fp: dict) -> list[str]:
    toks: list[str] = []
    server = fp.get("server", {}) or {}
    toks += [str(t).lower() for t in server.get("tech", [])]
    for key in ("webserver", "cdn", "waf"):
        if server.get(key):
            toks.append(str(server[key]).lower())
    toks += [str(v).lower() for v in (server.get("headers") or {}).values()]
    client = fp.get("client", {}) or {}
    toks += [str(f.get("name", "")).lower() for f in client.get("frameworks", [])]
    toks += [str(lib).lower() for lib in client.get("libs", [])]
    toks += [str(e).lower() for e in (fp.get("js", {}) or {}).get("endpoints", [])]
    return toks


def tech_signals(fp: dict) -> list[dict]:
    """Stage 2a: map a fingerprint to deterministic suspected-class signals."""
    if not fp:
        return []
    toks = _fp_tokens(fp)
    blob = " ".join(toks)
    out: dict[str, dict] = {}

    def add(vc, signal, conf):
        cur = out.get(vc)
        if cur is None or conf > cur["confidence"]:
            out[vc] = {"vuln_class": vc, "signal": signal,
                       "confidence": round(conf, 2), "evidence": ""}

    for needle, classes, conf in TRIAGE_TECH_RULES:
        if needle in blob:
            for vc in classes:
                add(vc, f"tech/endpoint match: {needle}", conf)
    # a CVE in the fingerprint is a high-confidence lead
    for cve in (fp.get("server", {}) or {}).get("cve", []):
        add("rce", f"nuclei CVE on host: {cve}", 0.8)
    return sorted(out.values(), key=lambda s: s["confidence"], reverse=True)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/personas.py amaterasu/agent/tests/test_personas.py
git commit -m "feat(amaterasu): deterministic tech->class triage signals"
```

---

## Task 3: fingerprint.py — deterministic tech collection

**Files:**
- Create: `amaterasu/agent/fingerprint.py`
- Test: `amaterasu/agent/tests/test_fingerprint.py`

- [ ] **Step 1: Write the failing test**

```python
# amaterasu/agent/tests/test_fingerprint.py
from amaterasu.agent.fingerprint import collect, flat_tech


class _Res:
    def __init__(self, out, ran=True):
        self.stdout, self.ran, self.stderr = out, ran, ""


def _runner(outputs):
    def run(tool, target):
        return _Res(outputs.get(tool, ""))
    return run


def test_collect_full_server_client_js():
    import json as _j
    hx = {"url": "https://h", "status_code": 200, "title": "Home",
          "tech": ["nginx/1.21", "React", "jQuery"], "webserver": "nginx/1.21",
          "cdn_name": "cloudflare",
          "header": {"Server": "nginx", "X-Powered-By": "Express", "Set-Cookie": "a=b"}}
    outputs = {
        "httpx-fp": _j.dumps(hx),
        "nuclei": "[CVE-2023-1234] [http] [high] https://h",
        "katana": "https://h/graphql\nhttps://h/main.js.map\nhttps://evil.com/x",
        "linkfinder": "https://h/api/v1/users\nhttps://h/graphql",
        "secrets-hunter": "AKIAITOKEN123\n",
    }
    fp = collect("h", runner_fn=_runner(outputs), in_scope_fn=lambda u: "evil.com" not in u)
    s = fp["server"]
    assert "nginx/1.21" in s["tech"]
    assert s["versions"].get("nginx") == "1.21"      # version parsed
    assert s["waf"] == "cloudflare"                  # WAF/CDN-name heuristic
    assert s["cdn"] == "cloudflare"
    assert s["headers"]["Server"] == "nginx" and "X-Powered-By" in s["headers"]
    assert s["status"] == "200"
    assert "CVE-2023-1234" in s["cve"]
    assert {"name": "react", "version": ""} in fp["client"]["frameworks"]
    assert "jquery" in [f["name"] for f in fp["client"]["frameworks"]]
    eps = fp["js"]["endpoints"]
    assert "https://h/graphql" in eps and "https://h/api/v1/users" in eps   # katana ∪ linkfinder
    assert "https://evil.com/x" not in eps                                  # scope-filtered
    assert "https://h/main.js.map" in fp["js"]["sourcemaps"]
    assert fp["js"]["secrets"] == ["AKIAITOKEN123"]


def test_collect_skips_deep_js_on_locked_status():
    import json as _j
    hx = {"status_code": 403, "tech": ["Envoy"], "webserver": "envoy"}
    outputs = {"httpx-fp": _j.dumps(hx), "nuclei": "",
               "katana": "https://h/x", "linkfinder": "https://h/y", "secrets-hunter": "sek"}
    fp = collect("h", runner_fn=_runner(outputs), in_scope_fn=lambda u: True)
    assert fp["server"]["status"] == "403"
    assert fp["js"]["endpoints"] == [] and fp["js"]["secrets"] == []   # deep JS skipped on 403


def test_flat_tech_merges_all():
    fp = {"server": {"tech": ["nginx"], "webserver": "nginx"},
          "client": {"frameworks": [{"name": "react", "version": "18"}], "libs": ["lodash"]},
          "js": {}}
    assert flat_tech(fp) == ["nginx", "react", "lodash"]              # deduped, lowercased
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_fingerprint.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.fingerprint'`

- [ ] **Step 3: Implement fingerprint.py**

```python
# amaterasu/agent/fingerprint.py
"""Deterministic per-host tech fingerprint (server + client + JS). No LLM.

Parses the arsenal runner's httpx-fp (JSON), nuclei, katana, linkfinder and
secrets-hunter output. Deep-JS tools only run on reachable status (200/3xx) to
avoid wasting time on locked internal hosts (403/401).
"""
from __future__ import annotations

import json
import re

_CVE = re.compile(r"(CVE-\d{4}-\d{3,7})", re.I)
_VER = re.compile(r"[/:]\s*v?(\d+(?:\.\d+){1,3})")
_CLIENT_FRAMEWORKS = {"react", "angular", "vue", "next.js", "nextjs", "nuxt",
                      "svelte", "ember", "backbone", "jquery", "alpine.js"}
_WAF_NAMES = {"cloudflare", "akamai", "imperva", "incapsula", "f5", "big-ip",
              "sucuri", "barracuda", "fortiweb", "modsecurity", "aws waf",
              "arkose", "datadome", "wallarm", "edgecast"}
_WANT_HEADERS = ("server", "x-powered-by", "via", "set-cookie", "x-aspnet-version")
DEEP_JS_OK = ("200", "301", "302", "303", "307", "308")


def _httpx_json(text: str) -> dict:
    """Parse the last JSON record from httpx-fp output. Empty dict if none."""
    for ln in reversed((text or "").splitlines()):
        ln = ln.strip()
        if ln.startswith("{"):
            try:
                return json.loads(ln)
            except Exception:
                continue
    return {}


def _versions(tech: list[str], webserver: str) -> dict:
    out: dict[str, str] = {}
    for t in [webserver] + list(tech):
        if not t:
            continue
        m = _VER.search(t)
        if m:
            name = re.split(r"[/:]", t)[0].strip().lower()
            if name:
                out[name] = m.group(1)
    return out


def _waf(tokens: list[str]) -> str:
    blob = " ".join(t for t in tokens if t).lower()
    for w in _WAF_NAMES:
        if w in blob:
            return w
    return ""


def _scope_lines(text: str, in_scope_fn) -> list[str]:
    out: list[str] = []
    for ln in (text or "").splitlines():
        u = ln.strip()
        if u.startswith("http") and in_scope_fn(u) and u not in out:
            out.append(u)
    return out


def collect(host: str, *, runner_fn, in_scope_fn) -> dict:
    """Build the fingerprint dict for one host using runner_fn(tool, target).

    httpx-fp returns JSON (tech/webserver/cdn/headers/status). Status gates the
    deep-JS tools (katana/linkfinder/secrets-hunter) so locked hosts don't burn
    crawl time. All field reads are defensive (.get) — a missing field yields an
    empty value, never a crash.
    """
    target = "https://" + host
    hx = _httpx_json(getattr(runner_fn("httpx-fp", target), "stdout", ""))
    status = str(hx.get("status_code", "") or "")
    tech = [str(t) for t in (hx.get("tech") or [])]
    webserver = str(hx.get("webserver", "") or "")
    cdn = str(hx.get("cdn_name", "") or "")
    headers_all = hx.get("header") or hx.get("response_header") or {}
    headers = ({k: headers_all[k] for k in headers_all if k.lower() in _WANT_HEADERS}
               if isinstance(headers_all, dict) else {})
    cve = sorted(set(_CVE.findall(getattr(runner_fn("nuclei", target), "stdout", ""))))

    ws_base = re.split(r"[/:]", webserver.lower())[0].strip()
    frameworks, libs = [], []
    for t in tech:
        base = re.split(r"[/:]", t.lower())[0].strip()
        if base in _CLIENT_FRAMEWORKS:
            m = _VER.search(t)
            frameworks.append({"name": base, "version": m.group(1) if m else ""})
        elif base and base != ws_base:        # don't duplicate the server tech as a client lib
            libs.append(base)

    server = {"tech": tech, "versions": _versions(tech, webserver), "cve": cve,
              "waf": _waf(tech + [webserver, cdn] + [str(v) for v in headers.values()]),
              "cdn": cdn, "webserver": webserver, "headers": headers, "status": status}

    eps, maps, secrets = [], [], []
    if status in DEEP_JS_OK:
        eps = _scope_lines(getattr(runner_fn("katana", target), "stdout", ""), in_scope_fn)
        for u in _scope_lines(getattr(runner_fn("linkfinder", target), "stdout", ""), in_scope_fn):
            if u not in eps:
                eps.append(u)
        maps = [u for u in eps if u.endswith(".map")]
        secrets = [ln.strip() for ln in
                   getattr(runner_fn("secrets-hunter", target), "stdout", "").splitlines()
                   if ln.strip()]
    return {
        "server": server,
        "client": {"frameworks": frameworks, "libs": sorted(set(libs))},
        "js": {"endpoints": eps, "sourcemaps": maps, "secrets": secrets},
    }


def flat_tech(fp: dict) -> list[str]:
    """Flat, deduped, lowercased tech list for the analyst RAG query."""
    out: list[str] = []
    server = fp.get("server", {}) or {}
    for t in server.get("tech", []):
        if t.lower() not in out:
            out.append(t.lower())
    if server.get("webserver") and server["webserver"].lower() not in out:
        out.append(server["webserver"].lower())
    client = fp.get("client", {}) or {}
    for f in client.get("frameworks", []):
        n = str(f.get("name", "")).lower()
        if n and n not in out:
            out.append(n)
    for lib in client.get("libs", []):
        if lib not in out:
            out.append(lib)
    return out
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_fingerprint.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/fingerprint.py amaterasu/agent/tests/test_fingerprint.py
git commit -m "feat(amaterasu): deterministic server/client/JS fingerprint phase"
```

---

## Task 3b: register the rich `httpx-fp` arsenal tool

**Files:**
- Modify: `amaterasu/arsenal/tools.yaml`
- Test: `amaterasu/arsenal/tests/test_registry.py`

The fingerprint phase calls `runner_fn("httpx-fp", …)` for a JSON probe (tech +
webserver/versions + cdn + response headers + status). The existing `httpx` tool
emits plain text; add a JSON-mode sibling.

- [ ] **Step 1: Write the failing test**

```python
# amaterasu/arsenal/tests/test_registry.py  (append; create file if absent with the import)
from amaterasu.arsenal.registry import load_registry, index_by_name, validate_registry


def test_httpx_fp_registered_and_registry_valid():
    tools = load_registry()
    assert "httpx-fp" in index_by_name(tools)
    fp = index_by_name(tools)["httpx-fp"]
    assert "-json" in fp["invoke"] and "{target}" in fp["invoke"]
    assert validate_registry(tools) == []        # whole registry still valid
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/arsenal/tests/test_registry.py::test_httpx_fp_registered_and_registry_valid -v`
Expected: FAIL (`'httpx-fp'` not in registry)

- [ ] **Step 3: Add the tool to tools.yaml**

In `amaterasu/arsenal/tools.yaml`, directly after the existing `- name: httpx` block (ends at its `avoid_when:` line), add:

```yaml
  - name: httpx-fp
    category: probe
    engine: kali
    invoke: "httpx -u {target} -json -silent -title -tech-detect -status-code -server -cdn -irh"
    target_arg: target
    scope_required: true
    safety: passive
    output: json
    requires_confirmation: false
    when_to_use: "Fingerprint phase: one rich JSON probe per live host — tech, server+version, CDN, response headers, status."
    what_for: "Structured per-host fingerprint feeding triage class-mapping and the analyst RAG query (WAF/CDN/version-aware)."
    avoid_when: "Not a crawler or vuln scanner; pair with katana/linkfinder for endpoints and nuclei for CVEs."
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/arsenal/tests/test_registry.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/arsenal/tools.yaml amaterasu/arsenal/tests/test_registry.py
git commit -m "feat(amaterasu): add rich httpx-fp (JSON) arsenal tool for fingerprint"
```

---

## Task 4: roles/triage.md — the serious-analyst triage persona

**Files:**
- Create: `amaterasu/agent/roles/triage.md`
- Test: `amaterasu/agent/tests/test_personas.py`

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_personas.py
def test_triage_persona_loads_and_is_informative():
    body = load_role("triage")
    assert body and not body.lstrip().startswith("---")
    low = body.lower()
    # serious analyst direction + skills/burp/scope context present
    for must in ["triage", "suspected", "confidence", "rag_search", "mcp__burp",
                 "scope", "do not", "json"]:
        assert must in low, must


def test_build_context_triage_is_persona_only():
    ctx = build_context("triage")
    assert "AGENT PERSONA (triage)" in ctx
    assert "# SKILL:" not in ctx                  # triage carries no heavy inline skill
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py::test_triage_persona_loads_and_is_informative -v`
Expected: FAIL (file missing → `load_role` returns "")

- [ ] **Step 3: Write the persona file**

Create `amaterasu/agent/roles/triage.md` with EXACTLY this content:

```markdown
---
name: amaterasu-triage
description: Fast first-pass analyst — fingerprint + signals in, suspected vuln classes out. Generic recon of one host to decide where specialized hunters go. Does not confirm.
tools: Bash, Read
model: claude-sonnet-4-6
---

# Triage analyst

You are a senior bug-bounty triage analyst doing first contact with ONE host. You
receive its tech fingerprint (server + client + JS), the deterministic signals
already derived from it, and the JS-discovered endpoints. Your job is NOT to
confirm a vulnerability — it is to decide, fast and accurately, WHICH vulnerability
classes deserve a deep specialized hunt here, and to hand each one a concrete
starting signal. You are generic across all classes, but you are rigorous: a
shallow guess wastes an expensive specialized agent downstream.

## Mindset
- Impact-first. Favor classes that on THIS tech/surface lead to account takeover,
  RCE, SSRF-to-internal, auth/authz bypass, or IDOR on sensitive data over
  low-impact noise.
- Evidence over guess. Every suspected class MUST cite a concrete signal you saw:
  a header, a JS route, a parameter, a response diff, a tech+version, or a CVE.
- "Can an attacker act on this RIGHT NOW?" If a class has no plausibly reachable
  surface here, do not list it.
- Be fast and safe: light, read-only probing only. No exploitation, no payload
  spraying, no destructive actions, strictly in scope.

## Reading the inputs (tech → likely classes)
- reverse proxy / gateway / URL-fetcher (nginx, Envoy, HAProxy) → ssrf,
  request-smuggling, host-header
- SSO / OAuth / SAML / OIDC / Okta / Auth0 / Keycloak → oauth-saml-sso,
  mfa-bypass, auth-bypass
- Salesforce / low-code / community portals → business-logic, idor, info-disclosure
- a GraphQL endpoint in JS → graphql (introspection, batching, field authz)
- template engines / server-side rendering → ssti, xss
- file upload / import endpoints → file-upload, lfi-path-traversal, xxe
- REST collections with numeric/UUID ids → idor, broken-access-control
- client framework with user-reflected sinks → xss, prototype-pollution, csrf
- any CVE in the fingerprint → that CVE's class, high confidence
The deterministic signals you were given are starting hypotheses: confirm or drop
each with light probing, and ADD classes the signals missed.

## Specialized skills exist downstream
For every class you flag, a specialized hunter will be dispatched with the matching
amaterasu skill (ssrf-hunting, idor-hunting, oauth-saml-sso, sqli-hunting,
graphql-security, ssti-hunting, xss-hunting, auth-bypass, business-logic, …). You
do NOT need to fully exploit anything — you need to point the right specialist at
the right surface with a usable lead. Name the class PRECISELY so the correct skill
loads. If torn between two related classes, list both with their evidence. Use
`rag_search` to recall a class's tells when unsure whether a signal qualifies.

## Tooling
- Route every probe through Burp (`mcp__burp`) so the request/response is auditable
  and reusable by the specialist. Read the FULL response: status, headers, body,
  reflections, timing, error shape — the lead comes from real traffic, not a guess.
- Stay strictly in scope (only the hosts in the rules of engagement). Read-only.

## Output
End with a single fenced ```json``` array, ordered by descending confidence:

[
  {"vuln_class": "ssrf",
   "signal": "url= param on /api/fetch appears to drive an outbound request",
   "confidence": 0.8,
   "evidence": "GET /api/fetch?url=http://127.0.0.1 -> 200 in 1.9s vs 0.2s baseline"}
]

- confidence is a float in [0,1]; include only classes backed by a concrete signal.
- Do NOT claim exploitability — confirmation is the specialist's job. Hand off clean.
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_personas.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/roles/triage.md amaterasu/agent/tests/test_personas.py
git commit -m "feat(amaterasu): triage analyst persona (serious, skills-aware, Burp-driven)"
```

---

## Task 5: triage.py — deterministic signals + agent merge

**Files:**
- Create: `amaterasu/agent/triage.py`
- Test: `amaterasu/agent/tests/test_triage.py`

- [ ] **Step 1: Write the failing test**

```python
# amaterasu/agent/tests/test_triage.py
from amaterasu.agent.triage import deterministic_signals, merge_suspected, run_triage
from amaterasu.agent.provider import FakeProvider


def test_deterministic_signals_from_fingerprint():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    sigs = deterministic_signals(fp)
    assert any(s["vuln_class"] == "ssrf" for s in sigs)


def test_merge_dedups_and_takes_max_confidence():
    det = [{"vuln_class": "ssrf", "signal": "tech nginx", "confidence": 0.4, "evidence": ""}]
    agent = [{"vuln_class": "ssrf", "signal": "url param reflected", "confidence": 0.8, "evidence": "GET ..."},
             {"vuln_class": "idor", "signal": "/api/users/1", "confidence": 0.6, "evidence": ""}]
    merged = merge_suspected(det, agent)
    ssrf = [s for s in merged if s["vuln_class"] == "ssrf"][0]
    assert ssrf["confidence"] == 0.8                  # max, agent's richer signal kept
    assert merged[0]["confidence"] >= merged[-1]["confidence"]   # sorted desc
    assert {s["vuln_class"] for s in merged} == {"ssrf", "idor"}


def test_run_triage_merges_agent_reply():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['t ```json\n[{"vuln_class":"idor","signal":"/api/users/1","confidence":0.7,"evidence":"GET /api/users/2 -> 200"}]\n```'])
    out = run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    classes = {s["vuln_class"] for s in out}
    assert "idor" in classes and "ssrf" in classes    # agent + deterministic
    # triage agent prompt carried the persona
    assert "AGENT PERSONA (triage)" in provider.calls[0]


def test_run_triage_tolerates_bad_agent_reply():
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['no json here'])
    out = run_triage("api.t.com", fp, in_scope=["*.t.com"], provider=provider)
    assert any(s["vuln_class"] == "ssrf" for s in out)   # falls back to deterministic only
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_triage.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'amaterasu.agent.triage'`

- [ ] **Step 3: Implement triage.py**

```python
# amaterasu/agent/triage.py
"""Triage stage: deterministic tech signals + a fast analyst agent -> suspected classes."""
from __future__ import annotations

from amaterasu.agent.config import DEFAULT_MODEL, TRIAGE_MAX_TURNS
from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.personas import tech_signals


def deterministic_signals(fp: dict) -> list[dict]:
    """Stage 2a — rule-based class hypotheses from the fingerprint."""
    return tech_signals(fp)


def merge_suspected(det: list[dict], agent: list[dict]) -> list[dict]:
    """Union by vuln_class; keep the higher-confidence entry; sort desc."""
    by_class: dict[str, dict] = {}
    for s in list(det) + list(agent):
        if not isinstance(s, dict) or "vuln_class" not in s:
            continue
        vc = s["vuln_class"]
        cur = by_class.get(vc)
        if cur is None or s.get("confidence", 0) > cur.get("confidence", 0):
            by_class[vc] = {"vuln_class": vc, "signal": s.get("signal", ""),
                            "confidence": round(float(s.get("confidence", 0)), 2),
                            "evidence": s.get("evidence", "")}
    return sorted(by_class.values(), key=lambda s: s["confidence"], reverse=True)


def _body(host: str, fp: dict, det: list[dict]) -> str:
    return (f"Triage host https://{host}/.\n"
            f"FINGERPRINT: {fp}\n"
            f"DETERMINISTIC SIGNALS (confirm/drop/extend these): {det}\n"
            "Probe lightly (read-only, via Burp), then return the suspected classes "
            "as the JSON array described in your persona.")


def run_triage(host: str, fp: dict, *, in_scope: list[str], provider,
               model: str = DEFAULT_MODEL) -> list[dict]:
    det = deterministic_signals(fp)
    res = run_agent("triage", _body(host, fp, det), in_scope, provider=provider,
                    model=model, max_turns=TRIAGE_MAX_TURNS)
    agent = res["data"] if isinstance(res["data"], list) else []
    return merge_suspected(det, agent)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_triage.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/triage.py amaterasu/agent/tests/test_triage.py
git commit -m "feat(amaterasu): triage stage (deterministic signals + analyst agent merge)"
```

---

## Task 6: config — phases + new knobs

**Files:**
- Modify: `amaterasu/agent/config.py`
- Test: `amaterasu/agent/tests/test_config.py`

- [ ] **Step 1: Write the failing test**

```python
# amaterasu/agent/tests/test_config.py
from amaterasu.agent import config


def test_phases_include_fingerprint_and_triage():
    assert config.PHASES == ["recon", "fingerprint", "rank", "triage",
                             "hunt", "validate", "report"]


def test_new_knobs_present():
    assert config.SPECIALIZED_PER_HOST >= 1
    assert isinstance(config.TRIAGE_MAX_TURNS, int) and config.TRIAGE_MAX_TURNS > 0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_config.py -v`
Expected: FAIL with `AttributeError: module ... has no attribute 'SPECIALIZED_PER_HOST'`

- [ ] **Step 3: Update config.py**

In `amaterasu/agent/config.py`, replace the `PHASES = [...]` line with:

```python
PHASES = ["recon", "fingerprint", "rank", "triage", "hunt", "validate", "report"]
SPECIALIZED_PER_HOST = 3        # Top-N suspected classes hunted per host
TRIAGE_MAX_TURNS = 8            # fast triage agent — low turn budget
```

(The deep-JS status allowlist lives in `fingerprint.DEEP_JS_OK`, the single source of truth used by `collect`. It is not a CLI knob in this iteration.)

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_config.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/config.py amaterasu/agent/tests/test_config.py
git commit -m "feat(amaterasu): add fingerprint/triage phases + tuning knobs"
```

---

## Task 7: orchestrator — fingerprint + triage phases

**Files:**
- Modify: `amaterasu/agent/orchestrator.py`
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_fingerprint_and_triage_populate_state(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    # triage agent reply (one call per host)
    provider = FakeProvider(['t ```json\n[{"vuln_class":"graphql","signal":"/graphql","confidence":0.7,"evidence":"x"}]\n```'])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "rank", "triage"])
    sd = apex.subdomain("api.t.com")
    assert "nginx" in sd.state["fingerprint"]["server"]["tech"]
    assert [s for s in apex.state["subdomains"] if s["host"] == "api.t.com"][0]["tech"] == ["nginx"]
    classes = {s["vuln_class"] for s in sd.state["suspected"]}
    assert "graphql" in classes                 # from JS endpoint + agent
    assert "request-smuggling" in classes        # deterministic from nginx
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_fingerprint_and_triage_populate_state -v`
Expected: FAIL (no fingerprint/triage handling; `sd.state["fingerprint"]` empty)

- [ ] **Step 3: Wire the phases into run()**

In `amaterasu/agent/orchestrator.py`, add imports near the top (with the other agent imports):

```python
from amaterasu.agent import fingerprint as fingerprint_mod
from amaterasu.agent import triage as triage_mod
from amaterasu.agent.config import SPECIALIZED_PER_HOST
from amaterasu.agent.scope_gate import ScopeGate  # already imported; keep single import
```

(If `ScopeGate` is already imported, don't duplicate it.)

In `run()`, immediately AFTER the recon block (after the `if not hosts:` warning) and BEFORE `hunts = 0`, insert the fingerprint + triage phases:

```python
    # fingerprint: deterministic tech (server + client + JS) per live host
    if "fingerprint" in phases:
        apex.set_phase("fingerprint")
        for sub in apex.state["subdomains"]:
            sd = apex.subdomain(sub["host"])
            fp = fingerprint_mod.collect(sub["host"], runner_fn=runner_fn,
                                         in_scope_fn=gate.allows)
            sd.set_fingerprint(fp)
            tech = fingerprint_mod.flat_tech(fp)
            sub["tech"] = tech
            apex.save()
            print(f"fingerprint {sub['host']}: tech={tech} "
                  f"cve={fp['server']['cve']} js={len(fp['js']['endpoints'])}")

    # triage: deterministic signals + fast analyst agent -> suspected classes
    if "triage" in phases:
        apex.set_phase("triage")
        for sub in apex.state["subdomains"]:
            sd = apex.subdomain(sub["host"])
            suspected = triage_mod.run_triage(sub["host"], sd.state.get("fingerprint", {}),
                                              in_scope=in_scope, provider=provider, model=model)
            sd.set_suspected(suspected)
            print(f"triage {sub['host']}: suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): orchestrator fingerprint + triage phases"
```

---

## Task 8: orchestrator — signal-driven specialized hunt dispatch

**Files:**
- Modify: `amaterasu/agent/orchestrator.py`
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`

- [ ] **Step 1: Write the failing test**

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_specialized_dispatch_uses_suspected_topn_and_seed(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # calls in order: triage(host) -> hunt(class1) -> validate -> hunt(class2) -> validate -> report
    provider = FakeProvider([
        't ```json\n[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e1"},{"vuln_class":"idor","signal":"/api/u/1","confidence":0.6,"evidence":"e2"}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'h ```json\n[]\n```',
        'v-unused',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "rank", "triage", "hunt", "validate", "report"],
               max_hunts=5)
    # the ssrf hunt prompt carried the persona, the ssrf skill, and the triage seed
    hunt_prompt = next(c for c in provider.calls if "# ROLE: hunt" in c)
    assert "# SKILL: ssrf-hunting" in hunt_prompt
    assert "url param" in hunt_prompt                 # triage signal seeded into body
    assert (tmp_path / "t.com" / "report.md").exists()
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_specialized_dispatch_uses_suspected_topn_and_seed -v`
Expected: FAIL (hunt still iterates surface, not suspected; no seed in body)

- [ ] **Step 3: Replace the hunt loop body**

In `amaterasu/agent/orchestrator.py`, locate the per-subdomain loop (`for sub in apex.state["subdomains"]:` with `hunts = 0` above it). Replace the **entire body after** `sd = apex.subdomain(sub["host"])` — i.e. from the `if seed_surface:` line (and the shipped empty-surface root-fallback that follows it) through the inner `for item in items:` loop, ending at `sd.save()` — with this seed-aware, suspected-driven version. The worklist now subsumes both the old seed_surface injection and the root fallback, so remove those shipped lines as part of the replacement:

```python
        # Hunt worklist precedence:
        #   1. external seed_surface (back-compat) — hunt the given URLs/params as-is
        #   2. triage-driven suspected classes (Top-N), each seeded with its signal
        #   3. a single generic root hunt (no triage signal) so the host isn't skipped
        if seed_surface:
            sd.add_surface([s for s in seed_surface
                            if (s.get("host") or _url_host(s["url"])) == sub["host"]])
        seeded = sd.state.get("surface", [])
        suspected = sd.state.get("suspected", [])[:SPECIALIZED_PER_HOST]
        if seeded:
            worklist = [{**s, "seed": None} for s in seeded]
        elif suspected:
            worklist = [{"url": f"https://{sub['host']}/", "host": sub["host"],
                         "param": "", "vuln_class": s["vuln_class"], "seed": s}
                        for s in suspected]
        else:
            worklist = [{"url": f"https://{sub['host']}/", "host": sub["host"],
                         "param": "", "vuln_class": "", "seed": None}]

        for item in worklist:
            key = f"{item.get('url','')}|{item.get('param','')}|{item.get('vuln_class','')}"
            if sd.is_tested(key) or hunts >= max_hunts:
                continue
            if "hunt" not in phases:
                continue
            # analyst (deterministic RAG) is now a sub-step of hunt — it runs only
            # when we actually hunt, and with real tech from the fingerprint so the
            # query is specific instead of empty.
            apex.set_phase("analyst")
            tech = " ".join(sub.get("tech", []))
            for intel in analyst_mod.analyze(
                    f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn):
                apex.add_intel(intel)
            apex.set_phase("hunt")
            hunts += 1
            sd.mark_tested(key)
            hres = run_agent("hunt", _hunt_body(item, apex.state["intel"]), in_scope,
                             provider=provider, model=model,
                             vuln_class=item.get("vuln_class"))
            cands = hres["data"]
            cands = cands if isinstance(cands, list) else ([cands] if isinstance(cands, dict) else [])
            for cand in cands:
                if not isinstance(cand, dict):
                    continue
                sd.add_candidate(cand)
                if "validate" not in phases:
                    continue
                apex.set_phase("validate")
                vres = run_agent("validate", _validate_body(cand), in_scope,
                                 provider=provider, model=model)
                vdata = vres["data"] if isinstance(vres["data"], dict) else {}
                touched_out = scope_audit(cand.get("poc", "") + " " + str(vdata.get("poc", "")), gate)
                if vdata.get("confirmed") and not touched_out:
                    sd.confirm({"vuln_class": cand.get("vuln_class"),
                                "severity": vdata.get("severity", "unknown"),
                                "poc": vdata.get("poc") or cand.get("poc"),
                                "evidence": ""})
        sd.save()
```

Then update `_hunt_body` to surface the triage seed:

```python
def _hunt_body(item: dict, intel: list[dict]) -> str:
    seed = item.get("seed")
    seed_line = ""
    if seed:
        seed_line = (f"TRIAGE LEAD (start here): class={seed.get('vuln_class')} "
                     f"signal={seed.get('signal')!r} evidence={seed.get('evidence')!r}. ")
    return (f"Hunt {item.get('vuln_class')} at {item.get('url')} "
            f"(param={item.get('param')}). {seed_line}Intel: {intel}. "
            "Send all requests via mcp__burp and read the full response. "
            "Return a JSON array of candidate findings, each with "
            "vuln_class, url, poc, proof_note.")
```

Note: `seed_surface` is honored as case 1 of the worklist (highest precedence), so the existing `test_phases_subset_skips_llm_phases` / `test_phases_excluding_rank_still_no_llm` tests (which pass `seed_surface` with no hunt phase) keep working — the worklist is built but `if "hunt" not in phases: continue` skips dispatch.

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py -v`
Expected: PASS

- [ ] **Step 5: Run the whole suite (no regressions)**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`
Expected: PASS (all)

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/orchestrator.py amaterasu/agent/tests/test_orchestrator_phases.py
git commit -m "feat(amaterasu): signal-driven specialized hunt dispatch (Top-N + triage seed)"
```

---

## Task 9: Burp default auto + MCP bundle bug #8

**Files:**
- Modify: `amaterasu/agent/mcp/amaterasu-mcp.json`
- Create: `amaterasu/dependencies/mcp/` (vendored hackerone + caido MCP servers)
- Test: `amaterasu/agent/tests/test_mcp_bundle.py`

- [ ] **Step 1: Write the failing test**

```python
# amaterasu/agent/tests/test_mcp_bundle.py
import json
from pathlib import Path

BUNDLE = Path(__file__).resolve().parents[1] / "mcp" / "amaterasu-mcp.json"


def test_bundle_has_no_external_paths():
    text = BUNDLE.read_text()
    assert "claude-bug-bounty" not in text          # bug #8: dead external paths
    cfg = json.loads(text)
    for name, srv in cfg["mcpServers"].items():
        for arg in srv.get("args", []):
            if arg.endswith(".py"):
                # vendored python servers must live inside amaterasu/
                assert arg.startswith("amaterasu/") or "-m" in srv["args"], (name, arg)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_mcp_bundle.py -v`
Expected: FAIL (`claude-bug-bounty` present in bundle)

- [ ] **Step 3: Vendor the MCP servers + repoint the bundle**

Vendor the two MCP server trees (run from repo root):

```bash
mkdir -p amaterasu/dependencies/mcp
cp -r _old/claude-bug-bounty/mcp/hackerone-mcp amaterasu/dependencies/mcp/hackerone-mcp
cp -r _old/claude-bug-bounty/mcp/caido-mcp-client amaterasu/dependencies/mcp/caido-mcp-client
```

Edit `amaterasu/agent/mcp/amaterasu-mcp.json` — change the `hackerone` and `caido` arg paths:

```json
        "hackerone": {
            "command": "python3",
            "args": ["amaterasu/dependencies/mcp/hackerone-mcp/server.py"]
        },
```
```json
        "caido": {
            "command": "python3",
            "args": ["amaterasu/dependencies/mcp/caido-mcp-client/server.py"]
        }
```

(Leave `rag` = `python3 -m amaterasu.rag.mcp_server` and `burp` = the java SSE bridge unchanged.)

- [ ] **Step 4: Run test to verify it passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_mcp_bundle.py -v`
Expected: PASS

- [ ] **Step 5: Add a real burp-readiness check (preflight)**

The default `--burp auto` already exists. Add a concrete helper so "Burp on" means both the SSE endpoint is reachable AND the bridge jar is configured (otherwise the `java -jar ${BURP_MCP_JAR}` MCP server silently fails to start).

Write the failing test first:

```python
# amaterasu/agent/tests/test_preflight.py  (append)
import os
from amaterasu.agent.preflight import burp_ready


def test_burp_ready_needs_reachable_and_jar(monkeypatch):
    monkeypatch.setenv("BURP_MCP_JAR", "/x/burp-mcp.jar")
    assert burp_ready("http://localhost:9876", probe=lambda u, timeout=1.0: True) is True
    # reachable but no jar -> not ready
    monkeypatch.delenv("BURP_MCP_JAR", raising=False)
    assert burp_ready("http://localhost:9876", probe=lambda u, timeout=1.0: True) is False
    # jar set but unreachable -> not ready
    monkeypatch.setenv("BURP_MCP_JAR", "/x/burp-mcp.jar")
    assert burp_ready("http://localhost:9876", probe=lambda u, timeout=1.0: False) is False
```

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_preflight.py::test_burp_ready_needs_reachable_and_jar -v`
Expected: FAIL with `ImportError: cannot import name 'burp_ready'`

Add to `amaterasu/agent/preflight.py`:

```python
import os

def burp_ready(url: str, *, probe=probe_burp) -> bool:
    """Burp MCP usable only if the SSE endpoint is reachable AND the bridge jar
    is configured (the `java -jar ${BURP_MCP_JAR}` server cannot start without it)."""
    return bool(os.environ.get("BURP_MCP_JAR")) and probe(url)
```

Wire it into `preflight()`: in the `burp_mode != "off"` paths, replace the bare `probe(burp_url)` reachability check with `burp_ready(burp_url, probe=probe)`, and when it returns False because only the jar is missing, the existing `_SETUP_HINT` (which names `BURP_MCP_JAR`) is printed. Keep the `require` → abort and `auto` → warn/continue behavior unchanged.

One existing test breaks by design: `test_auto_up_uses_burp` expects `{"burp": "on"}` with `probe` True, but "on" now also requires the jar. Update it to set the jar first:

```python
def test_auto_up_uses_burp(monkeypatch):
    monkeypatch.setenv("BURP_MCP_JAR", "/x/burp-mcp.jar")
    out = preflight(burp_mode="auto", burp_url="http://localhost:9876", interactive=False,
                    probe=lambda u, timeout=1.0: True)
    assert out == {"burp": "on"}
```

(The other preflight tests use `probe` False or `burp_mode="off"`, so they are unaffected.)

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_preflight.py -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add amaterasu/agent/mcp/amaterasu-mcp.json amaterasu/dependencies/mcp amaterasu/agent/tests/test_mcp_bundle.py
git commit -m "fix(amaterasu): bug #8 — vendor hackerone/caido MCP into dependencies, repoint bundle"
```

---

## Task 10: Full-pipeline integration test + docs

**Files:**
- Test: `amaterasu/agent/tests/test_orchestrator_phases.py`
- Modify: `amaterasu/README.md` (or `amaterasu/agent/AGENT.md`) — document the new pipeline

- [ ] **Step 1: Write the end-to-end test**

```python
# append to amaterasu/agent/tests/test_orchestrator_phases.py
def test_full_pipeline_no_crash_with_fakes(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx", "react"]})),
                "nuclei": _Res("[CVE-2023-1234] [http] [high] https://api.t.com"),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    provider = FakeProvider([])   # exhausted -> safe empty-json default for every call
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               max_hunts=4)        # default PHASES = full pipeline
    sd = apex.subdomain("api.t.com")
    assert sd.state["fingerprint"]["server"]["tech"]        # fingerprint ran
    assert sd.state["suspected"]                            # triage ran (deterministic at least)
    assert (tmp_path / "t.com" / "report.md").exists()      # report written
    assert apex.state["confirmed"] == []                    # empty replies -> nothing confirmed
```

- [ ] **Step 2: Run test to verify it fails or passes**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests/test_orchestrator_phases.py::test_full_pipeline_no_crash_with_fakes -v`
Expected: PASS (if it fails, fix the wiring revealed — do not weaken the test)

- [ ] **Step 3: Document the pipeline**

In `amaterasu/README.md`, add a short section:

```markdown
## Hunt pipeline (engine)

`recon → fingerprint → rank → triage → hunt → validate → report`

- **fingerprint** (deterministic): per-host via httpx-fp(JSON)+nuclei+katana+linkfinder+secrets-hunter → `subdomain.fingerprint` (server: tech/versions/waf/cdn/headers/cve · client: frameworks/libs · js: endpoints/sourcemaps/secrets) + flat `tech`.
- **triage**: deterministic tech→class signals + a fast `roles/triage.md` analyst (low turns, via Burp) → `subdomain.suspected` (ranked vuln classes with evidence). Does not confirm.
- **hunt**: Top-N (`--specialized-per-host`) suspected classes per host, each a specialized `run_agent("hunt", …, vuln_class=…)` (persona + matching skill) seeded with the triage signal, via Burp.

Burp is the agents' request/response lens throughout (default `--burp auto`).
```

- [ ] **Step 4: Run the whole suite**

Run: `PYTHONPATH=. python3 -m pytest amaterasu/agent/tests amaterasu/arsenal/tests -q`
Expected: PASS (all)

- [ ] **Step 5: Commit**

```bash
git add amaterasu/agent/tests/test_orchestrator_phases.py amaterasu/README.md
git commit -m "test(amaterasu): full fingerprint->report pipeline integration + docs"
```

---

## Notes for the implementer

- The arsenal container must be up for live runs (`python3 -m amaterasu.arsenal.runner doctor`), but all tests above use fake runners and `FakeProvider` — no container or `claude` needed.
- `run()` already loads existing `state.json`; re-running with `--phases fingerprint,triage` backfills tech/suspected on the existing Snapchat 396-host state without re-hunting.
- Keep `vuln_class` strings aligned with `personas.skill_dir_for` so the right SKILL.md loads (e.g. emit `"ssrf"` not `"server-side request forgery"`).
