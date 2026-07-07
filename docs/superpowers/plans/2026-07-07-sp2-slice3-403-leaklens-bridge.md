# SP2 Slice 3 — 403 JS-bundle → leaklens Bridge + linkfinder Retire (Implementation Plan)

> **STATUS: ✅ COMPLETE (2026-07-07).** `collect_js_bundles` +
> `scan_bundles_for_secrets` + `merge_bundle_secrets` in `agent/crawl.py`;
> linkfinder auto-call removed from `agent/fingerprint.py` (MCP tool untouched);
> `agent/tests/test_crawl_bundles.py` (5 tests) + `test_fingerprint.py` updated.
> Full agent suite green (475). Live `body_fn`/`scan_fn` land with the crawl driver.
> Next: SP2 Slice 4 (bounded LLM flow-walk).

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:subagent-driven-development or superpowers:executing-plans. Steps use `- [ ]`.

**Goal:** Close the secrets-blind-on-403 gap — the browser (real Chrome, passes Cloudflare) captures the live JS bundles a bot-blocked apex serves, and those bodies feed the existing `leaklens` parser so a 403 host finally gets a secrets sweep. Also retire the no-op `linkfinder` auto-call from the fingerprint.

**Architecture:** `agent/crawl.py` gains `collect_js_bundles` (JS-bundle URLs from network records — resource `script` or `.js/.map`, in-scope, deduped), `scan_bundles_for_secrets` (fetch each bundle body via an injected `body_fn`, scan via an injected `scan_fn`, parse with the existing `fingerprint._leaklens_secrets`), and `merge_bundle_secrets` (fold into `fp["js"]["secrets"]`). The live `body_fn`/`scan_fn` are integration seams (browser response body + leaklens on local files); unit tests inject fakes. `agent/fingerprint.py` drops the `runner_fn("linkfinder", …)` call (katana carries endpoint harvest); the linkfinder MCP tool the agent calls on a specific JS file is untouched.

**Tech Stack:** Python 3.10, pytest. No new deps.

**Parent spec:** `docs/superpowers/specs/2026-07-07-sp2-deep-crawl-endpoint-harvest-design.md` §3.3 + §7. **Slice 3 of 4.** Depends on Slice 1 (`agent/crawl.py`) — DONE.

## Global Constraints

- Deterministic bundle selection; the leaklens engine + its `_leaklens_secrets` parser are reused (no new scanner).
- Live `body_fn`/`scan_fn` injected — no browser/leaklens in unit tests.
- Secret hygiene: bundle bodies are scanned in a temp dir and never persisted to `crawl.json`/events/reports; only the parsed secret **lines** (rule + location) merge into the fingerprint, exactly like today's fingerprint `js.secrets`.
- linkfinder retire is scoped to the fingerprint auto-call ONLY (spec §7). Leave the `mcp__arsenal__arsenal_linkfinder` tool (agent runs it on a found JS file — correct input shape).

## File Structure

- `agent/crawl.py` — MODIFY. Add `collect_js_bundles`, `scan_bundles_for_secrets`, `merge_bundle_secrets`.
- `agent/tests/test_crawl_bundles.py` — NEW. Bundle selection + scan orchestration + merge tests (fakes).
- `agent/fingerprint.py` — MODIFY. Remove the `linkfinder` call + docstring/comment mentions.
- `agent/tests/test_fingerprint.py` — MODIFY. Move the `/api/v1/users` endpoint into katana; drop the linkfinder input.

---

### Task 1: `collect_js_bundles` + `merge_bundle_secrets`

- [ ] **Step 1: Failing tests** (`agent/tests/test_crawl_bundles.py`):

```python
from amaterasu.agent import crawl as C


def _in_scope(url):
    from urllib.parse import urlparse
    h = (urlparse(url).hostname or "").lower()
    return h == "t.com" or h.endswith(".t.com")


def test_collect_js_bundles_by_resource_and_ext():
    recs = [
        {"url": "https://app.t.com/a.js", "resource": "script", "status": 200},
        {"url": "https://app.t.com/b.js", "resource": "script", "status": 200},
        {"url": "https://app.t.com/main.js.map", "resource": "other", "status": 200},
        {"url": "https://app.t.com/api/me", "resource": "xhr", "status": 200},   # not a bundle
        {"url": "https://cdn.evil.io/x.js", "resource": "script", "status": 200}, # out of scope
        {"url": "https://app.t.com/a.js", "resource": "script", "status": 200},   # dup
    ]
    b = C.collect_js_bundles(recs, _in_scope)
    assert b == ["https://app.t.com/a.js", "https://app.t.com/b.js",
                 "https://app.t.com/main.js.map"]


def test_merge_bundle_secrets_dedups_into_fp():
    fp = {"js": {"secrets": ["existing: /x"]}}
    out = C.merge_bundle_secrets(fp, ["new: /y", "existing: /x"])
    assert out["js"]["secrets"] == ["existing: /x", "new: /y"]
    fp2 = {}                                        # no js key yet
    assert C.merge_bundle_secrets(fp2, ["a: /z"])["js"]["secrets"] == ["a: /z"]
```

- [ ] **Step 2: Run — FAIL.**  `cd amaterasu && python3 -m pytest agent/tests/test_crawl_bundles.py -v`
- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
_JS_BUNDLE_EXT = (".js", ".map", ".mjs")


def collect_js_bundles(records: list[dict], in_scope_fn) -> list[str]:
    """In-scope JS-bundle URLs from network records: resource == script, or a
    .js/.map/.mjs path. Deduped, first-seen order. These are the live bundles the
    browser captured even on a 403 host, to feed leaklens."""
    out: list[str] = []
    for rec in records or []:
        url = str(rec.get("url", "") or "")
        if not url:
            continue
        res = (rec.get("resource") or "").lower()
        path = urlparse(url).path.lower()
        if (res == "script" or path.endswith(_JS_BUNDLE_EXT)) and in_scope_fn(url) and url not in out:
            out.append(url)
    return out


def merge_bundle_secrets(fp: dict, secrets: list[str]) -> dict:
    """Fold browser-bundle secret lines into fp['js']['secrets'], deduped, order
    preserved (existing first)."""
    js = fp.setdefault("js", {})
    merged = list(js.get("secrets") or [])
    for s in secrets or []:
        if s not in merged:
            merged.append(s)
    js["secrets"] = merged
    return fp
```

- [ ] **Step 4: Run — PASS.**
- [ ] **Step 5: Commit** (`feat(crawl): collect JS bundles + merge browser-captured secrets into the fingerprint`).

---

### Task 2: `scan_bundles_for_secrets` (browser body → leaklens → parse)

- [ ] **Step 1: Append failing tests:**

```python
def test_scan_bundles_orchestrates_body_scan_parse():
    seen = {}

    def body_fn(url):
        return "var k='AKIA...';" if url.endswith("a.js") else ""   # only a.js has content

    def scan_fn(bodies):
        seen["bodies"] = bodies
        import json
        return json.dumps([{"rule": "aws-key", "url": "a.js", "validation": "valid"}])

    out = C.scan_bundles_for_secrets(["https://app.t.com/a.js", "https://app.t.com/b.js"],
                                     body_fn=body_fn, scan_fn=scan_fn)
    assert out == ["aws-key: a.js [valid]"]
    assert set(seen["bodies"]) == {"https://app.t.com/a.js"}   # empty body dropped


def test_scan_bundles_empty_when_no_bodies():
    out = C.scan_bundles_for_secrets(["https://app.t.com/a.js"],
                                     body_fn=lambda u: "", scan_fn=lambda b: "x")
    assert out == []


def test_scan_bundles_swallows_scan_error():
    def boom(bodies):
        raise RuntimeError("leaklens died")
    out = C.scan_bundles_for_secrets(["https://app.t.com/a.js"],
                                     body_fn=lambda u: "code", scan_fn=boom)
    assert out == []
```

- [ ] **Step 2: Run — FAIL.**
- [ ] **Step 3: Implement** in `agent/crawl.py`:

```python
def scan_bundles_for_secrets(bundle_urls: list[str], *, body_fn, scan_fn) -> list[str]:
    """Fetch each bundle body (body_fn(url)->js text, via the browser so a 403
    host's bundles are still read), scan them with leaklens (scan_fn(bodies)->
    leaklens JSON stdout), and parse to secret lines via fingerprint._leaklens_secrets.
    Fail-open: a body/scan error yields no secrets, never raises."""
    from amaterasu.agent.fingerprint import _leaklens_secrets
    bodies: dict = {}
    for u in bundle_urls or []:
        try:
            txt = body_fn(u)
        except Exception:
            txt = ""
        if txt:
            bodies[u] = txt
    if not bodies:
        return []
    try:
        stdout = scan_fn(bodies)
    except Exception:
        return []
    seen: set = set()
    out: list[str] = []
    for line in _leaklens_secrets(stdout):
        if line not in seen:
            seen.add(line)
            out.append(line)
    return out
```

- [ ] **Step 4: Run — PASS.**
- [ ] **Step 5: Commit** (`feat(crawl): scan_bundles_for_secrets — browser bodies through the leaklens parser`).

---

### Task 3: Retire the linkfinder auto-call from fingerprint

- [ ] **Step 1: Update the test first** (`agent/tests/test_fingerprint.py`): in the `outputs` dict, fold the linkfinder endpoints into katana and drop the linkfinder key:

```python
        "katana": "https://h/graphql\nhttps://h/api/v1/users\nhttps://h/main.js.map\nhttps://evil.com/x",
        # linkfinder retired from the fingerprint auto-run (SP2 §7) — katana carries harvest
        "leaklens": _j.dumps([
            {"rule": "aws-access-key", "url": "https://h/main.js", "validation": "valid"}]),
```

And update the assertion comment on the `eps` line:

```python
    assert "https://h/graphql" in eps and "https://h/api/v1/users" in eps   # katana harvest
```

- [ ] **Step 2: Run — the fingerprint test should still PASS** with katana now carrying `/api/v1/users`, proving parity BEFORE the code change is even made? No — the code still calls linkfinder (now absent from outputs → `_runner` returns default ""). `_runner` must tolerate a missing key. Run: `cd amaterasu && python3 -m pytest agent/tests/test_fingerprint.py -v`. If it passes, the linkfinder call already degrades gracefully; proceed to remove it. If the `_runner` fake raises on a missing key, that surfaces here.

- [ ] **Step 3: Remove the linkfinder call** in `agent/fingerprint.py` `collect` (the two-line loop after katana):

```python
        eps = _scope_lines(getattr(runner_fn("katana", target), "stdout", ""), in_scope_fn)
        if fuzz_ok:
```

(Delete the `for u in _scope_lines(getattr(runner_fn("linkfinder", target), …` loop.) Update the module docstring (line ~3) and the deep-JS comment (line ~120) to drop "linkfinder".

- [ ] **Step 4: Run the fingerprint + orchestrator-phase suites.**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_fingerprint.py agent/tests/test_orchestrator_phases.py -q`
Expected: PASS. (test_orchestrator_phases feeds a `linkfinder` output that is now simply ignored — harmless.)

- [ ] **Step 5: Full agent regression.**  `python3 -m pytest agent/tests -q`
- [ ] **Step 6: Commit** (`refactor(fingerprint): retire the no-op linkfinder auto-call (katana carries harvest)`).

---

## Self-Review

**Spec coverage (§3.3 + §7):** JS-bundle selection from browser records → Task 1 (`collect_js_bundles`). 403-host bodies → leaklens parser → js.secrets → Tasks 2 (`scan_bundles_for_secrets`) + 1 (`merge_bundle_secrets`). linkfinder retire from the fingerprint auto-run → Task 3 (MCP tool untouched). The live `body_fn` (browser `get_network_request` response body) + `scan_fn` (leaklens over the captured bundle files) are integration seams — offline tests inject fakes, matching the SP1/SP2 pattern; wiring them to the real chrome-devtools-mcp session + the leaklens runner lands with the live crawl driver (Slice-1's deferred seam).

**Placeholder scan:** none — every function carries complete code; the injected seams are explicit parameters, not stubs inside these functions.

**Type consistency:** `collect_js_bundles(records, in_scope_fn) -> list[str]` feeds `scan_bundles_for_secrets(bundle_urls, body_fn, scan_fn) -> list[str]` feeds `merge_bundle_secrets(fp, secrets) -> fp`. `_leaklens_secrets` is the existing fingerprint parser, reused unchanged.

**Scope:** the deterministic secrets-bridge core (which bundles, dedup, parse, merge) + the linkfinder cleanup — fully offline-testable. Closes the exact 403 gap the macro map named. The browser body-fetch + leaklens-on-local-files land at integration.
