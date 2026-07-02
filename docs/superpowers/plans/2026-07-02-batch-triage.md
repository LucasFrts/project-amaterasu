# Batch Triage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Cut triage's LLM call count ~10x by batching up to 10 hosts into one LLM call (fingerprint analysis only, no live probing) instead of one call per host.

**Architecture:** A new `run_triage_batch()` in `agent/triage.py` replaces the per-host `run_triage()` call site in `agent/orchestrator.py`'s triage phase. The orchestrator chunks the same score-sorted host list into groups of `TRIAGE_BATCH_SIZE`, dispatches one LLM call per chunk, and fans the single batched reply back out to each host's state. A new `triage_batch` telemetry event (one per host, linked via `parent` to the one cost-bearing `llm_call` event) preserves per-host dashboard visibility without double-counting cost.

**Tech Stack:** Python (pytest), JS (vitest), the existing DeepSeek/Claude-Code provider abstraction (`agent/provider.py`'s `FakeProvider` for tests), React Flow dashboard (`explain.js`/`NodeCard.jsx`/`storyline.js`/`graph.py`).

## Global Constraints

- Batch size: exactly 10 hosts per LLM call (`TRIAGE_BATCH_SIZE = 10`).
- Batch max turns: 2 (`TRIAGE_BATCH_MAX_TURNS = 2`) — single-shot text analysis, +1 turn margin for a stray tool call.
- No live probing in batch triage — analysis is fingerprint-only. The persona (`agent/roles/triage_batch.md`) must say so explicitly.
- A host missing from the batch's JSON reply, or a total parse failure for the whole batch, falls back to deterministic-signals-only for that host (never left with nothing).
- Telemetry: exactly one `llm_call` event per batch (`host: None`, carries real `input_tokens`/`output_tokens`/`cost_usd`/`thoughts`) + exactly one `triage_batch` event **per host in the chunk** (`host: <that host>`, `parent: <the llm_call's id>`, carries `batch_hosts` = the full chunk host list). This is the one deliberate new event type in this plan — do not reuse `llm_call` per-host (would double-count cost) or skip per-host events (would lose per-host dashboard visibility).
- Not touching `cve_analyst`, `hunt`, `validate`, `report` phases, or `DeepSeekProvider`'s `tools_on` handling — all explicitly out of scope per the spec.

---

## File Structure

| File | Responsibility |
|---|---|
| `agent/roles/triage_batch.md` | New persona: multi-host, fingerprint-only, no-probing triage analyst. |
| `agent/triage.py` | Gains `run_triage_batch()` + `_batch_body()`. `run_triage()`/`_body()` stay (existing single-host code), not deleted unless Task 2 confirms zero remaining callers. |
| `agent/config.py` | Gains `TRIAGE_BATCH_SIZE`, `TRIAGE_BATCH_MAX_TURNS`. |
| `agent/telemetry.py` | `EventLog` gains `last_llm_call_id()`. |
| `agent/orchestrator.py` | Triage phase loop rewritten from per-host to per-batch. |
| `agent/graph.py` | `_label()` gains a `triage_batch` case. |
| `dashboard/frontend/src/components/nodes/NodeCard.jsx` | `NODE_STYLE` + `semanticLabel` gain a `triage_batch` case. |
| `dashboard/frontend/src/flow/storyline.js` | `ROLLUP` set gains `'triage_batch'`. |
| `dashboard/frontend/src/explain.js` | Gains a `triage_batch` case (rollup scan + direct-node switch), reusing the existing `pushThoughts` helper. |

---

### Task 1: `TRIAGE_BATCH_SIZE` + `TRIAGE_BATCH_MAX_TURNS` config constants

**Files:**
- Modify: `agent/config.py:44` (right after the existing `TRIAGE_MAX_TURNS` line)
- Test: `agent/tests/test_config.py`

**Interfaces:**
- Produces: `TRIAGE_BATCH_SIZE: int = 10`, `TRIAGE_BATCH_MAX_TURNS: int = 2` — both plain module-level constants in `agent/config.py`, importable as `from amaterasu.agent.config import TRIAGE_BATCH_SIZE, TRIAGE_BATCH_MAX_TURNS`.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_config.py`, right after `test_triage_max_turns_is_three` (if present) or after `test_new_knobs_present`:

```python
def test_batch_triage_knobs_present():
    assert config.TRIAGE_BATCH_SIZE == 10
    assert config.TRIAGE_BATCH_MAX_TURNS == 2
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_config.py::test_batch_triage_knobs_present -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.config' has no attribute 'TRIAGE_BATCH_SIZE'`

- [ ] **Step 3: Add the constants**

In `agent/config.py`, find this line:

```python
TRIAGE_MAX_TURNS = 3            # fast triage agent — low turn budget (cut from
                                  # 8: triage was spending its full budget doing
                                  # hunt-style path enumeration instead of a
                                  # light first pass — see 2026-07-02 spec)
```

Add directly after it:

```python
TRIAGE_BATCH_SIZE = 10          # hosts per triage LLM call (was 1 per host)
TRIAGE_BATCH_MAX_TURNS = 2      # single-shot text analysis; +1 turn margin in
                                  # case the model attempts a stray tool call
                                  # despite the no-probing instruction
```

(If your checkout's `agent/config.py:44` doesn't show `TRIAGE_MAX_TURNS = 3` exactly as above, search for the line starting `TRIAGE_MAX_TURNS = ` and add the new constants immediately after its full comment block instead — do not duplicate `TRIAGE_MAX_TURNS`.)

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_config.py::test_batch_triage_knobs_present -v`
Expected: PASS

- [ ] **Step 5: Run the full config test suite**

Run: `python3 -m pytest agent/tests/test_config.py -v`
Expected: PASS (all tests, no regressions)

- [ ] **Step 6: Commit**

```bash
git add agent/config.py agent/tests/test_config.py
git commit -m "feat(agent): add TRIAGE_BATCH_SIZE + TRIAGE_BATCH_MAX_TURNS config"
```

---

### Task 2: `EventLog.last_llm_call_id()`

**Files:**
- Modify: `agent/telemetry.py`
- Test: `agent/tests/test_telemetry.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `EventLog.last_llm_call_id(self) -> str | None` — an instance method returning the `id` of the most recently `emit()`-ed event whose `type == "llm_call"`, or `None` if none has been emitted yet on this `EventLog` instance. Later tasks (Task 5) call this right after emitting a batch's `llm_call` event, to get the `parent` id for the per-host `triage_batch` events.

- [ ] **Step 1: Write the failing test**

Add to `agent/tests/test_telemetry.py`, at the end of the file:

```python
def test_last_llm_call_id_none_before_any_emitted(tmp_path):
    log = EventLog(tmp_path)
    assert log.last_llm_call_id() is None


def test_last_llm_call_id_tracks_most_recent(tmp_path):
    log = EventLog(tmp_path)
    log.emit("phase_change", detail={"old": "recon", "new": "triage"})
    first = log.emit("llm_call", detail={"model": "x"})
    assert log.last_llm_call_id() == first
    log.emit("heartbeat")
    second = log.emit("llm_call", detail={"model": "y"})
    assert log.last_llm_call_id() == second
    # a non-llm_call emitted after the last llm_call must not change the answer
    log.emit("triage_batch", host="a.x", detail={})
    assert log.last_llm_call_id() == second
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_telemetry.py -v -k last_llm_call_id`
Expected: FAIL — `AttributeError: 'EventLog' object has no attribute 'last_llm_call_id'`

- [ ] **Step 3: Implement `last_llm_call_id`**

In `agent/telemetry.py`, the `EventLog.__init__` currently ends with:

```python
        self._current_phase: str | None = None
        self._current_host: str | None = None
        self._seq = 0
        if self.path.exists():
            self._seq = sum(
                1 for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()
            )
```

Add a new tracking field right after `self._seq = 0` (before the `if self.path.exists()` block):

```python
        self._current_phase: str | None = None
        self._current_host: str | None = None
        self._seq = 0
        self._last_llm_call_id: str | None = None
        if self.path.exists():
            self._seq = sum(
                1 for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()
            )
```

Then, in `emit()`, update `self._last_llm_call_id` right after a successful write. The current `emit()` body is:

```python
    def emit(self, type: str, *, host: str | None = None,
              phase: str | None = None, detail: dict | None = None,
              parent: str | None = None) -> str:
        with self._lock:
            eid = f"e{self._seq}"
            rec = {"id": eid, "parent": parent, "ts": _now(), "host": host,
                   "phase": phase, "type": type, "detail": detail or {}}
            line = json.dumps(rec) + "\n"
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
                self._seq += 1
            except OSError as exc:
                # Telemetry must never be a single point of failure for the hunt
                # pipeline. Log the error to stdout and continue.
                print(f"telemetry: failed to write event ({exc}) — continuing")
            return eid
```

Change the `try` block to also track the id on success:

```python
            try:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(line)
                self._seq += 1
                if type == "llm_call":
                    self._last_llm_call_id = eid
            except OSError as exc:
```

Finally, add the new method anywhere in the `EventLog` class (e.g. right after `note_position`):

```python
    def last_llm_call_id(self) -> str | None:
        """Id of the most recently successfully-emitted llm_call event, or None.
        Used to link a batch triage call's per-host marker events back to the
        one event that carries the real cost/token numbers."""
        return self._last_llm_call_id
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_telemetry.py -v`
Expected: PASS (all tests, including the 2 new ones)

- [ ] **Step 5: Commit**

```bash
git add agent/telemetry.py agent/tests/test_telemetry.py
git commit -m "feat(agent): add EventLog.last_llm_call_id() for batch-triage linking"
```

---

### Task 3: `agent/roles/triage_batch.md` persona

**Files:**
- Create: `agent/roles/triage_batch.md`

**Interfaces:**
- Consumes: nothing (a static persona file, loaded by `amaterasu.agent.personas.load_role("triage_batch")` — that function already handles a missing file gracefully by returning `""`, and works for any role name without code changes, so no other file needs to change for this task).
- Produces: the persona text `agent/personas.py::build_context("triage_batch", ...)` will inject ahead of the batch prompt body in Task 4.

- [ ] **Step 1: Create the persona file**

```markdown
---
name: amaterasu-triage-batch
description: Fast first-pass analyst — fingerprint + signals in, suspected vuln classes out, for MULTIPLE hosts in one pass. No live probing. Does not confirm.
tools: Bash, Read
model: claude-sonnet-4-6
---

# Triage analyst (batch mode)

You are a senior bug-bounty triage analyst doing first contact with MULTIPLE
hosts at once, from their tech fingerprints ALONE — you do NOT send any live
HTTP requests in this pass (no Burp, no shell curl). Your job is NOT to
confirm a vulnerability — it is to decide, fast and accurately, WHICH
vulnerability classes deserve a deep specialized hunt on EACH host, from its
fingerprint (server + client + JS), the deterministic signals already derived
from it, and any known-CVE leads. A later, specialized hunt phase does the
real live probing — you are the cheap, fast filter that decides where that
expensive probing should go.

## Mindset
- Impact-first. Favor classes that on THIS tech/surface lead to account
  takeover, RCE, SSRF-to-internal, auth/authz bypass, or IDOR on sensitive
  data over low-impact noise.
- Evidence over guess. Every suspected class MUST cite a concrete signal from
  the fingerprint/deterministic-signal data you were given: a header, a tech
  name+version, a JS route, a CVE match.
- Do NOT invent a signal you weren't given — you have no live traffic in this
  pass, only the static data below.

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
The deterministic signals you were given per host are starting hypotheses:
confirm, drop, or extend each from the fingerprint text alone.

## Specialized skills exist downstream
For every class you flag, a specialized hunter will be dispatched with the
matching amaterasu skill. You do NOT need to fully exploit anything — you
need to point the right specialist at the right host with a usable lead.
Name the class PRECISELY so the correct skill loads. If torn between two
related classes, list both with their evidence.

## Output
You will be given several hosts, each in its own block (host name,
fingerprint, deterministic signals, optional sector hint, optional CVE
leads). Return ONE fenced ```json``` array covering EVERY host you were
given, even a host with nothing suspected (empty `suspected` list) — do not
silently drop a host from your reply:

```json
[
  {"host": "api.example.com",
   "suspected": [
     {"vuln_class": "ssrf",
      "signal": "reverse-proxy tech (nginx) fronting an internal fetch pattern",
      "confidence": 0.7,
      "evidence": "server.tech includes 'nginx'; JS endpoint /api/fetch present"}
   ]},
  {"host": "cdn.example.com", "suspected": []}
]
```

- confidence is a float in [0,1]; include only classes backed by a concrete
  signal from the data you were given.
- Do NOT claim exploitability — confirmation is the specialist's job.
- Do NOT send any HTTP request or call any tool — this pass is fingerprint
  analysis only.
```

- [ ] **Step 2: Verify the file loads correctly**

Run: `python3 -c "from amaterasu.agent.personas import load_role; s = load_role('triage_batch'); assert 'MULTIPLE hosts' in s; assert s.startswith('# Triage analyst'); print('OK', len(s), 'chars')"`
Expected: prints `OK <N> chars` with no traceback (confirms the YAML frontmatter is stripped correctly, same as every other role file).

- [ ] **Step 3: Commit**

```bash
git add agent/roles/triage_batch.md
git commit -m "feat(agent): add triage_batch persona (multi-host, fingerprint-only)"
```

---

### Task 4: `run_triage_batch()` in `agent/triage.py`

**Files:**
- Modify: `agent/triage.py`
- Test: `agent/tests/test_triage.py`

**Interfaces:**
- Consumes: `TRIAGE_BATCH_MAX_TURNS` from `agent/config.py` (Task 1). `deterministic_signals`, `merge_suspected`, `detect_sector`, `SECTOR_MIN_CONFIDENCE` — all already imported/defined in `agent/triage.py`. `run_agent` from `agent/dispatch.py` (already imported).
- Produces: `run_triage_batch(hosts: list[dict], *, in_scope: list[str], provider, model: str = DEFAULT_MODEL, context_text: str = "") -> dict[str, list[dict]]`. `hosts` is `[{"host": str, "fp": dict, "cve_leads": str}, ...]`. Returns one entry per input host (same key set, in the same order iterated), each value being the same shape `run_triage()` already returns per host (list of `{"vuln_class", "signal", "confidence", "evidence"}` dicts, possibly with a trailing `sector-intel` advisory entry). Task 6 (orchestrator) calls this once per chunk.

- [ ] **Step 1: Write the failing tests**

Add to `agent/tests/test_triage.py`, at the end of the file:

```python
# --- batch triage tests ---

def test_run_triage_batch_merges_per_host():
    fp_a = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    fp_b = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['t ```json\n'
        '[{"host": "a.t.com", "suspected": '
        '[{"vuln_class":"idor","signal":"/api/u/1","confidence":0.7,"evidence":"GET /api/u/2 -> 200"}]},'
        '{"host": "b.t.com", "suspected": []}]\n```'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider)
    assert set(out.keys()) == {"a.t.com", "b.t.com"}
    a_classes = {s["vuln_class"] for s in out["a.t.com"]}
    assert "idor" in a_classes and "ssrf" in a_classes   # agent + deterministic (nginx)
    b_classes = {s["vuln_class"] for s in out["b.t.com"]}
    assert "ssrf" in b_classes                            # deterministic only, no agent contribution
    # the batch prompt carried the persona and both hosts
    assert "AGENT PERSONA (triage_batch)" in provider.calls[0]
    assert "a.t.com" in provider.calls[0] and "b.t.com" in provider.calls[0]


def test_run_triage_batch_host_missing_from_reply_falls_back_to_deterministic():
    fp_a = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    fp_b = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    # agent reply only covers a.t.com — b.t.com is silently missing
    provider = FakeProvider(['t ```json\n'
        '[{"host": "a.t.com", "suspected": '
        '[{"vuln_class":"idor","signal":"x","confidence":0.7,"evidence":"y"}]}]\n```'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider)
    assert {"a.t.com", "b.t.com"} == set(out.keys())      # both hosts still present
    assert any(s["vuln_class"] == "idor" for s in out["a.t.com"])
    assert any(s["vuln_class"] == "ssrf" for s in out["b.t.com"])   # deterministic fallback
    assert not any(s["vuln_class"] == "idor" for s in out["b.t.com"])  # no agent contribution


def test_run_triage_batch_malformed_reply_falls_back_for_every_host():
    fp_a = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    fp_b = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['no json here'])
    out = run_triage_batch(
        [{"host": "a.t.com", "fp": fp_a, "cve_leads": ""},
         {"host": "b.t.com", "fp": fp_b, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider)
    assert any(s["vuln_class"] == "ssrf" for s in out["a.t.com"])
    assert any(s["vuln_class"] == "ssrf" for s in out["b.t.com"])


def test_run_triage_batch_sector_advisory_still_per_host():
    fp = {"server": {"tech": ["Cerner"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    out = run_triage_batch(
        [{"host": "portal.t.com", "fp": fp, "cve_leads": ""}],
        in_scope=["*.t.com"], provider=provider,
        context_text="regional hospital patient portal")
    advisory = [s for s in out["portal.t.com"] if s.get("vuln_class") == "sector-intel"]
    assert advisory, "expected sector-intel advisory in batch output"
    assert advisory[0]["signal"] == "healthcare"


def test_run_triage_batch_uses_batch_max_turns():
    from amaterasu.agent.config import TRIAGE_BATCH_MAX_TURNS
    fp = {"server": {"tech": ["nginx"], "cve": []}, "client": {}, "js": {}}
    provider = FakeProvider(['[]'])
    run_triage_batch([{"host": "a.t.com", "fp": fp, "cve_leads": ""}],
                     in_scope=["*.t.com"], provider=provider)
    assert provider.last_kwargs["max_turns"] == TRIAGE_BATCH_MAX_TURNS
```

Add `run_triage_batch` to the existing import line at the top of the test file (find the line starting `from amaterasu.agent.triage import` and add it to that import tuple).

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_triage.py -v -k batch`
Expected: FAIL — `ImportError: cannot import name 'run_triage_batch' from 'amaterasu.agent.triage'`

- [ ] **Step 3: Implement `_batch_body` and `run_triage_batch`**

In `agent/triage.py`, add the import for the new config constant. Change:

```python
from amaterasu.agent.config import DEFAULT_MODEL, TRIAGE_MAX_TURNS
```

to:

```python
from amaterasu.agent.config import DEFAULT_MODEL, TRIAGE_MAX_TURNS, TRIAGE_BATCH_MAX_TURNS
```

Then add these two functions at the end of the file (after `run_triage`):

```python
def _host_block(host: str, fp: dict, det: list[dict], sector: dict | None,
                cve_leads: str) -> str:
    lines = [
        f"### HOST: {host}",
        f"FINGERPRINT: {fp}",
        f"DETERMINISTIC SIGNALS (confirm/drop/extend these): {det}",
    ]
    if sector:
        lines.append(
            f'SECTOR (detected, confidence {sector["confidence"]:.2f}): {sector["sector"]}. '
            f'Prioritise rag_search "{sector["sector"]} sector baseline" for compliance/data-class intel.'
        )
    if cve_leads:
        lines.append(
            "KNOWN-STACK CVEs (B2 intel — prioritise; chase the PoC link, "
            "confirm in-scope before acting):\n" + cve_leads
        )
    return "\n".join(lines)


def _batch_body(hosts: list[dict], det_by_host: dict[str, list[dict]],
                sector_by_host: dict[str, dict | None]) -> str:
    header = (
        f"Triage {len(hosts)} hosts from their fingerprints ONLY — no live "
        "requests in this pass. For each host below, decide the suspected "
        "vulnerability classes as described in your persona."
    )
    blocks = [
        _host_block(item["host"], item["fp"], det_by_host[item["host"]],
                    sector_by_host[item["host"]], item.get("cve_leads", ""))
        for item in hosts
    ]
    footer = (
        f"Return ONE JSON array covering all {len(hosts)} hosts listed above "
        "(use empty suspected:[] for a host with nothing suspected — never "
        "omit a host)."
    )
    return "\n\n".join([header] + blocks + [footer])


def run_triage_batch(hosts: list[dict], *, in_scope: list[str], provider,
                     model: str = DEFAULT_MODEL, context_text: str = "") -> dict[str, list[dict]]:
    """hosts: [{"host": str, "fp": dict, "cve_leads": str}, ...], typically
    len <= TRIAGE_BATCH_SIZE. Returns {host: merged_suspected_list} for every
    host in the input, in the same order. Deterministic signals and sector
    detection are computed per host in Python (same logic as run_triage);
    only the LLM call is batched."""
    det_by_host: dict[str, list[dict]] = {}
    sector_by_host: dict[str, dict | None] = {}
    for item in hosts:
        det_by_host[item["host"]] = deterministic_signals(item["fp"])
        hits = [h for h in detect_sector(item["fp"], f"{context_text} {item['host']}")
                if h["confidence"] >= SECTOR_MIN_CONFIDENCE]
        sector_by_host[item["host"]] = hits[0] if hits else None

    body = _batch_body(hosts, det_by_host, sector_by_host)
    res = run_agent("triage_batch", body, in_scope, provider=provider,
                    model=model, max_turns=TRIAGE_BATCH_MAX_TURNS)
    raw = res["data"] if isinstance(res["data"], list) else []
    agent_by_host: dict[str, list[dict]] = {
        row.get("host"): row.get("suspected", [])
        for row in raw if isinstance(row, dict) and row.get("host")
    }

    out: dict[str, list[dict]] = {}
    for item in hosts:
        h = item["host"]
        merged = merge_suspected(det_by_host[h], agent_by_host.get(h, []))
        sector = sector_by_host[h]
        if sector:
            merged.append({"vuln_class": "sector-intel", "signal": sector["sector"],
                           "confidence": sector["confidence"], "evidence": sector["evidence"]})
        out[h] = merged
    return out
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_triage.py -v`
Expected: PASS (all tests, including the 5 new ones and the pre-existing single-host `run_triage` tests, which are untouched)

- [ ] **Step 5: Commit**

```bash
git add agent/triage.py agent/tests/test_triage.py
git commit -m "feat(agent): add run_triage_batch — one LLM call analyzes N hosts' fingerprints"
```

---

### Task 5: Rewire the orchestrator's triage phase to batch

**Files:**
- Modify: `agent/orchestrator.py:400-430`
- Test: `agent/tests/test_orchestrator_phases.py`

**Interfaces:**
- Consumes: `triage_mod.run_triage_batch` (Task 4), `TRIAGE_BATCH_SIZE` (Task 1), `elog.last_llm_call_id()` (Task 2). `triage_model_for`, `TRIAGE_SONNET_CAP`, `_host_signal_score`, `cve_match_mod.match_cves`, `_format_cve_leads` — all already present in `agent/orchestrator.py`, unchanged.
- Produces: the triage phase now emits one `llm_call` event per batch (`host=None`, from inside `run_triage_batch` → `run_agent` → the provider's existing telemetry — unchanged plumbing) plus one `triage_batch` event per host in each chunk, `parent`-linked to that batch's `llm_call` id. `sd.state["suspected"]` is populated exactly as before (same shape, same call to `sd.set_suspected(...)`), so nothing downstream (cve_analyst, hunt ranking) needs to change.

- [ ] **Step 1: Write the failing tests**

These replace/extend `agent/tests/test_orchestrator_phases.py`'s existing triage-phase tests to expect the new batched-JSON-reply format and the new per-host `triage_batch` event. First, find and **replace** `test_fingerprint_and_triage_populate_state` (currently uses the old flat-array reply format):

```python
def test_fingerprint_and_triage_populate_state(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""),
                "katana": _Res("https://api.t.com/graphql\n")}.get(tool, _Res(""))
    # batched triage agent reply — one call covers the whole (1-host) chunk
    provider = FakeProvider(['t ```json\n'
        '[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"graphql","signal":"/graphql","confidence":0.7,"evidence":"x"}]}]\n```'])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage"])
    sd = apex.subdomain("api.t.com")
    assert "nginx" in sd.state["fingerprint"]["server"]["tech"]
    assert [s for s in apex.state["subdomains"] if s["host"] == "api.t.com"][0]["tech"] == ["nginx"]
    classes = {s["vuln_class"] for s in sd.state["suspected"]}
    assert "graphql" in classes                 # from JS endpoint + agent
    assert "request-smuggling" in classes        # deterministic from nginx
```

Next, **replace** `test_specialized_dispatch_uses_suspected_topn_and_seed` (only its scripted triage reply changes — the rest of the pipeline is unaffected):

```python
def test_specialized_dispatch_uses_suspected_topn_and_seed(tmp_path):
    from amaterasu.agent.provider import FakeProvider
    def runner_fn(tool, target):
        import json
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    # calls in order: triage(batch) -> hunt(class1) -> validate -> hunt(class2) -> validate -> report
    provider = FakeProvider([
        't ```json\n[{"host": "api.t.com", "suspected": '
        '[{"vuln_class":"ssrf","signal":"url param","confidence":0.9,"evidence":"e1"},'
        '{"vuln_class":"idor","signal":"/api/u/1","confidence":0.6,"evidence":"e2"}]}]\n```',
        'h ```json\n[{"vuln_class":"ssrf","url":"https://api.t.com/","poc":"p"}]\n```',
        'v ```json\n{"confirmed": false, "severity": "low", "poc": "p"}\n```',
        'h ```json\n[]\n```',
        'v-unused',
        'r ```json\n{}\n```',
    ])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage", "hunt", "validate", "report"],
               max_hunts=5)
    hunt_prompt = next(c for c in provider.calls if "# ROLE: hunt" in c)
    assert "# SKILL: ssrf-hunting" in hunt_prompt
    assert "url param" in hunt_prompt                 # triage signal seeded into body
    assert (tmp_path / "t.com" / "report.md").exists()
```

Next, **replace** `test_triage_no_signal_host_uses_cheap_tier` (same batched-reply update):

```python
def test_triage_no_signal_host_uses_cheap_tier(tmp_path):
    # A reachable host with no real deterministic signal must triage on the cheap
    # tier even though it is "in the top N" (the airbnb regression: 9/9 hosts on pro).
    from amaterasu.agent.config import MODEL_CHEAP
    import json
    def runner_fn(tool, target):
        return {"subfinder": _Res("api.t.com\n"),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": []})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider(['t ```json\n[{"host": "api.t.com", "suspected": []}]\n```'])
    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        phases=["recon", "fingerprint", "triage"])
    assert provider.models == [MODEL_CHEAP]     # the one batched triage call ran cheap
```

Finally, add a new test asserting the batching + telemetry behavior directly, appended after the above:

```python
def test_triage_batches_hosts_and_emits_per_host_batch_event(tmp_path):
    """3 hosts, TRIAGE_BATCH_SIZE-independent assertion: one triage_batch event
    per host, all sharing the same parent (the one llm_call id), all sharing
    the same batch_hosts list."""
    from amaterasu.agent.provider import FakeProvider
    from amaterasu.agent.telemetry import parse_events
    def runner_fn(tool, target):
        import json
        hosts_by_target = {"t.com": "a.t.com\nb.t.com\nc.t.com\n"}
        return {"subfinder": _Res(hosts_by_target.get(target, "")),
                "httpx-fp": _Res(json.dumps({"status_code": 200, "tech": ["nginx"]})),
                "nuclei": _Res(""), "katana": _Res("")}.get(tool, _Res(""))
    provider = FakeProvider(['t ```json\n'
        '[{"host": "a.t.com", "suspected": []},'
        '{"host": "b.t.com", "suspected": []},'
        '{"host": "c.t.com", "suspected": []}]\n```'])
    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["recon", "fingerprint", "triage"])
    events = parse_events(apex.dir / "events.jsonl")
    batch_events = [e for e in events if e["type"] == "triage_batch"]
    assert {e["host"] for e in batch_events} == {"a.t.com", "b.t.com", "c.t.com"}
    parents = {e["parent"] for e in batch_events}
    assert len(parents) == 1 and next(iter(parents)) is not None
    llm_call_ids = {e["id"] for e in events if e["type"] == "llm_call" and e["phase"] == "triage"}
    assert parents == llm_call_ids
    for e in batch_events:
        assert set(e["detail"]["batch_hosts"]) == {"a.t.com", "b.t.com", "c.t.com"}
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_orchestrator_phases.py -v -k "triage or specialized_dispatch"`
Expected: FAIL — the rewritten tests fail because the orchestrator still dispatches one `run_triage` call per host with the old flat-array reply contract, so `FakeProvider`'s single scripted batched-format reply is misinterpreted (or the new `test_triage_batches_hosts_and_emits_per_host_batch_event` fails with no `triage_batch` events found at all).

- [ ] **Step 3: Rewrite the orchestrator's triage phase**

In `agent/orchestrator.py`, replace the whole block from the `if "triage" in phases:` line through the end of that `for sub in apex.state["subdomains"]:` loop (currently lines 400-430, reproduced here for exact match):

```python
    if "triage" in phases:
        _set_phase("triage")
        eligible = [sub for sub in apex.state["subdomains"]
                    if apex.subdomain(sub["host"]).state.get("fingerprint")]

        def _triage_score(sub):
            return _host_signal_score(apex.subdomain(sub["host"]).state.get("fingerprint", {}))

        ranked = sorted(eligible, key=_triage_score, reverse=True)
        sonnet_hosts = {s["host"] for s in ranked[:TRIAGE_SONNET_CAP]}

        for sub in apex.state["subdomains"]:
            sd = apex.subdomain(sub["host"])
            if not sd.state.get("fingerprint"):
                continue   # no signal yet — host not fingerprinted this run (tier filter)
            elog.note_position(host=sub["host"])   # attribute triage llm_calls to this host
            triage_model = triage_model_for(
                signal_score=_triage_score(sub),
                in_top=sub["host"] in sonnet_hosts,
                override=model)
            fp = sd.state.get("fingerprint", {})
            context_cves = cve_match_mod.match_cves(fp)
            sd.state["context_cves"] = context_cves
            suspected = triage_mod.run_triage(sub["host"], fp,
                                              in_scope=in_scope, provider=provider,
                                              model=triage_model,
                                              context_text=context_text,
                                              cve_leads=_format_cve_leads(context_cves))
            sd.set_suspected(suspected)
            print(f"triage {sub['host']}: model={triage_model} suspected="
                  f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

with:

```python
    if "triage" in phases:
        _set_phase("triage")
        eligible = [sub for sub in apex.state["subdomains"]
                    if apex.subdomain(sub["host"]).state.get("fingerprint")]

        def _triage_score(sub):
            return _host_signal_score(apex.subdomain(sub["host"]).state.get("fingerprint", {}))

        ranked = sorted(eligible, key=_triage_score, reverse=True)
        sonnet_hosts = {s["host"] for s in ranked[:TRIAGE_SONNET_CAP]}

        for i in range(0, len(ranked), TRIAGE_BATCH_SIZE):
            chunk = ranked[i:i + TRIAGE_BATCH_SIZE]
            batch_items = []
            for sub in chunk:
                sd = apex.subdomain(sub["host"])
                fp = sd.state.get("fingerprint", {})
                context_cves = cve_match_mod.match_cves(fp)
                sd.state["context_cves"] = context_cves
                batch_items.append({"host": sub["host"], "fp": fp,
                                    "cve_leads": _format_cve_leads(context_cves)})
            batch_score = max((_triage_score(sub) for sub in chunk), default=0)
            in_top = any(item["host"] in sonnet_hosts for item in batch_items)
            batch_model = triage_model_for(signal_score=batch_score, in_top=in_top, override=model)

            elog.note_position(host=None)   # cross-host batch — no single "current host"
            results = triage_mod.run_triage_batch(
                batch_items, in_scope=in_scope, provider=provider,
                model=batch_model, context_text=context_text)

            batch_hosts = [item["host"] for item in batch_items]
            llm_call_id = elog.last_llm_call_id()
            for sub in chunk:
                sd = apex.subdomain(sub["host"])
                suspected = results.get(sub["host"], [])
                sd.set_suspected(suspected)
                elog.emit("triage_batch", host=sub["host"], phase="triage",
                          parent=llm_call_id,
                          detail={"batch_hosts": batch_hosts, "model": batch_model,
                                  "suspected_count": len(suspected)})
                print(f"triage {sub['host']}: model={batch_model} suspected="
                      f"{[(s['vuln_class'], s['confidence']) for s in suspected]}")
```

Add `TRIAGE_BATCH_SIZE` to the existing `from amaterasu.agent.config import (...)` block near the top of `agent/orchestrator.py` (it already imports `TRIAGE_SONNET_CAP` and several other config names from the same multi-line import — add `TRIAGE_BATCH_SIZE` alongside them).

- [ ] **Step 4: Run tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_orchestrator_phases.py -v`
Expected: PASS (all tests, including the rewritten ones and the new batching/telemetry test)

- [ ] **Step 5: Run the full agent test suite**

Run: `python3 -m pytest agent/tests agent/deepseek/tests -v`
Expected: PASS, no regressions elsewhere (cve_analyst/hunt/validate/report phases are untouched by this change, so their tests should be unaffected — if any other test scripts a triage reply in the OLD flat-array format and now fails, find it and apply the same host-wrapping fix shown in Step 1 above)

- [ ] **Step 6: Confirm `run_triage` (single-host) has no remaining caller**

Run: `grep -rn "triage_mod.run_triage(\|triage\.run_triage(" agent/ --include="*.py" | grep -v "run_triage_batch\|def run_triage"`
Expected: no output (the only remaining reference to `run_triage` should be its own `def` line and any direct unit tests of it in `test_triage.py`, which still exercise it directly and must keep passing). If this grep finds a live call site outside `agent/triage.py` and `agent/tests/test_triage.py`, do NOT delete `run_triage` — leave it and note this in your task report as a concern for the controller to resolve.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_orchestrator_phases.py
git commit -m "feat(agent): batch triage into TRIAGE_BATCH_SIZE-host LLM calls

692 core hosts -> ~70 LLM calls (was 692). Triage now analyzes N hosts'
fingerprints in one call (no live probing — hunt still probes real
leads). One llm_call event per batch carries the real cost; one
triage_batch event per host (parent-linked to it) preserves per-host
dashboard visibility without double-counting cost."
```

---

### Task 6: Dashboard — surface `triage_batch` events

**Files:**
- Modify: `agent/graph.py`
- Modify: `dashboard/frontend/src/components/nodes/NodeCard.jsx`
- Modify: `dashboard/frontend/src/flow/storyline.js`
- Modify: `dashboard/frontend/src/explain.js`
- Test: `agent/tests/test_graph.py`, `dashboard/frontend/src/explain.test.js`, `dashboard/frontend/src/flow/storyline.test.js`

**Interfaces:**
- Consumes: the `triage_batch` event shape from Task 5 — `{"type": "triage_batch", "host": <str>, "phase": "triage", "parent": <llm_call event id>, "detail": {"batch_hosts": [str, ...], "model": str, "suspected_count": int}}`. Note: this event has NO `thoughts` field (that lives on the linked `llm_call` event, not duplicated here — per the spec, `explain.js`'s `triage_batch` case therefore does NOT call `pushThoughts`, it just lists the batch's host group).
- Produces: `agent/graph.py::_label()` returns a descriptive label for a `triage_batch` node. `NodeCard.jsx`'s `NODE_STYLE`/`semanticLabel` render it distinctly. `storyline.js` collapses it into the triage phase card. `explain.js` surfaces the host-group line on that card/node.

- [ ] **Step 1: Write the failing backend test**

Add to `agent/tests/test_graph.py`, at the end of the file:

```python
def test_triage_batch_label_shows_host_count():
    events = [
        {"id": "b1", "parent": "l1", "ts": "t1", "host": "a.x", "phase": "triage",
         "type": "triage_batch",
         "detail": {"batch_hosts": ["a.x", "b.x", "c.x"], "model": "ds-flash", "suspected_count": 2}},
    ]
    g = build_graph(events, apex="x")
    node = next(n for n in g["nodes"] if n["id"] == "b1")
    assert node["label"] == "group triage (3 hosts)"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_graph.py::test_triage_batch_label_shows_host_count -v`
Expected: FAIL — `AssertionError: assert 'triage_batch' == 'group triage (3 hosts)'` (falls through to the generic `t or "event"` fallback in `_label()`)

- [ ] **Step 3: Add the `_label()` case**

In `agent/graph.py`, the `_label()` function currently is:

```python
def _label(ev: dict) -> str:
    d = ev.get("detail") or {}
    t = ev.get("type")
    if t == "reasoning":
        return d.get("summary", "reasoning")[:80] or "reasoning"
    if t == "tool_run":
        return f"{d.get('tool', 'tool')} [{d.get('exit')}]"
    if t == "finding":
        vc = d.get("vuln_class", "finding")
        return f"{vc} ✓" if d.get("confirmed") else f"{vc} ?"
    if t == "consult":
        return f"consult: {d.get('reason', '')}"
    if t == "phase_change":
        return f"phase → {ev.get('phase')}"
    return t or "event"
```

Add a `triage_batch` case right before the final `return`:

```python
    if t == "phase_change":
        return f"phase → {ev.get('phase')}"
    if t == "triage_batch":
        return f"group triage ({len(d.get('batch_hosts', []))} hosts)"
    return t or "event"
```

- [ ] **Step 4: Run the backend test to verify it passes**

Run: `python3 -m pytest agent/tests/test_graph.py -v`
Expected: PASS (all tests, including the new one)

- [ ] **Step 5: Write the failing frontend tests**

Add to `dashboard/frontend/src/explain.test.js`, after the `llm_call` describe blocks:

```js
describe('explain — triage_batch raw node', () => {
  const node = {
    type: 'triage_batch', host: 'a.x', phase: 'triage',
    detail: { batch_hosts: ['a.x', 'b.x', 'c.x'], model: 'deepseek-v4-flash', suspected_count: 1 },
  }
  it('lists the host group', () => {
    const r = explain(node)
    expect(r.lines.join(' ')).toMatch(/3 hosts/)
    expect(r.lines.join(' ')).toMatch(/a\.x/)
    expect(r.lines.join(' ')).toMatch(/b\.x/)
    expect(r.lines.join(' ')).toMatch(/c\.x/)
  })
})

describe('explain — phase rollup card with a triage_batch sub-event', () => {
  const card = {
    type: 'phase', host: 'a.x', phase: 'triage', label: 'Triage · 1 ação',
    detail: {},
    subEvents: [
      { type: 'triage_batch', detail: { batch_hosts: ['a.x', 'b.x'], model: 'deepseek-v4-flash', suspected_count: 0 } },
    ],
  }
  it('surfaces the host group on the rollup card', () => {
    const r = explain(card)
    expect(r.lines.join(' ')).toMatch(/2 hosts/)
  })
})
```

- [ ] **Step 6: Run frontend tests to verify they fail**

Run: `cd dashboard/frontend && npx vitest run src/explain.test.js`
Expected: FAIL — the two new `describe` blocks fail (`triage_batch` currently falls to the `default` case in `explain()`'s switch, and isn't scanned for in the rollup block either)

- [ ] **Step 7: Add `triage_batch` handling to `explain.js`**

In `dashboard/frontend/src/explain.js`, the milestone-rollup block currently ends with (after Task 4 of the prior plan added the `llm_call` scan):

```js
    const advice = [...subs].reverse().find((e) => e.type === 'consult' && e.detail && (e.detail.advice || e.detail.reason))
    if (advice) quotes.push(advice.detail.advice || advice.detail.reason)
    for (const e of subs) if (e.type === 'llm_call') pushThoughts(e.detail, lines, quotes)
  }
```

Add a `triage_batch` scan right after the `llm_call` scan line:

```js
    const advice = [...subs].reverse().find((e) => e.type === 'consult' && e.detail && (e.detail.advice || e.detail.reason))
    if (advice) quotes.push(advice.detail.advice || advice.detail.reason)
    for (const e of subs) if (e.type === 'llm_call') pushThoughts(e.detail, lines, quotes)
    for (const e of subs) if (e.type === 'triage_batch') {
      const bh = (e.detail && e.detail.batch_hosts) || []
      lines.push(`grupo de triagem: ${bh.length} hosts (${bh.join(', ')})`)
    }
  }
```

Then, in the `switch (node?.type)` block, add a case right after the `llm_call` case added by the prior plan:

```js
    case 'llm_call':
      pushThoughts(d, lines, quotes)
      break
    case 'triage_batch': {
      const bh = d.batch_hosts || []
      lines.push(`grupo de triagem: ${bh.length} hosts (${bh.join(', ')})`)
      break
    }
    default:
      break
```

- [ ] **Step 8: Run frontend tests to verify they pass**

Run: `cd dashboard/frontend && npx vitest run src/explain.test.js`
Expected: PASS (all tests, including the 2 new ones)

- [ ] **Step 9: Write the failing storyline test**

Add to `dashboard/frontend/src/flow/storyline.test.js`, wherever the file's existing `ROLLUP` behavior is tested for `llm_call` (find that test and add a parallel one after it — if no exact precedent exists, append this standalone test at the end of the file):

```js
it('collapses a triage_batch event into the enclosing phase card, like llm_call', () => {
  const events = [
    { id: 'e0', ts: 't0', host: 'a.x', phase: 'triage', type: 'triage_batch',
      detail: { batch_hosts: ['a.x'], model: 'deepseek-v4-flash', suspected_count: 0 } },
  ]
  const story = buildStoryline(events)
  const lane = story.lanes.find((l) => l.host === 'a.x')
  const phaseCard = lane.cards.find((c) => c.type === 'phase' && c.phase === 'triage')
  expect(phaseCard).toBeTruthy()
  expect(phaseCard.subEvents.some((e) => e.type === 'triage_batch')).toBe(true)
})
```

- [ ] **Step 10: Run the storyline test to verify it fails**

Run: `cd dashboard/frontend && npx vitest run src/flow/storyline.test.js -t "collapses a triage_batch"`
Expected: FAIL — `triage_batch` is currently treated as a `STANDALONE` (or falls through unrecognized) event type, so it does not land inside a `phase` card's `subEvents`

- [ ] **Step 11: Add `'triage_batch'` to `storyline.js`'s `ROLLUP` set**

In `dashboard/frontend/src/flow/storyline.js`, find:

```js
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning'])
```

Change to:

```js
const ROLLUP = new Set(['tool_run', 'tool_call', 'llm_call', 'reasoning', 'triage_batch'])
```

- [ ] **Step 12: Run the storyline test to verify it passes**

Run: `cd dashboard/frontend && npx vitest run src/flow/storyline.test.js`
Expected: PASS (all tests, including the new one)

- [ ] **Step 13: Add `NodeCard.jsx` styling**

In `dashboard/frontend/src/components/nodes/NodeCard.jsx`, the `NODE_STYLE` object currently is:

```js
export const NODE_STYLE = {
  target:    { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' },
  host:      { ring: 'border-cyan-500',    dot: 'bg-cyan-400' },
  reasoning: { ring: 'border-violet-500',  dot: 'bg-violet-400' },
  tool_run:  { ring: 'border-sky-500',     dot: 'bg-sky-400' },
  tool_call: { ring: 'border-sky-800',     dot: 'bg-sky-700' },
  llm_call:  { ring: 'border-violet-700',  dot: 'bg-violet-600' },
  consult:   { ring: 'border-amber-500',   dot: 'bg-amber-400' },
  finding:   { ring: 'border-emerald-500', dot: 'bg-emerald-400' },
  decision:  { ring: 'border-slate-500',   dot: 'bg-slate-400' },
}
```

Add a `triage_batch` entry:

```js
export const NODE_STYLE = {
  target:    { ring: 'border-fuchsia-500', dot: 'bg-fuchsia-400' },
  host:      { ring: 'border-cyan-500',    dot: 'bg-cyan-400' },
  reasoning: { ring: 'border-violet-500',  dot: 'bg-violet-400' },
  tool_run:  { ring: 'border-sky-500',     dot: 'bg-sky-400' },
  tool_call: { ring: 'border-sky-800',     dot: 'bg-sky-700' },
  llm_call:  { ring: 'border-violet-700',  dot: 'bg-violet-600' },
  consult:   { ring: 'border-amber-500',   dot: 'bg-amber-400' },
  finding:   { ring: 'border-emerald-500', dot: 'bg-emerald-400' },
  decision:  { ring: 'border-slate-500',   dot: 'bg-slate-400' },
  triage_batch: { ring: 'border-amber-600', dot: 'bg-amber-500' },
}
```

Then add a `semanticLabel` case. The function currently is:

```js
export function semanticLabel(type, host, d = {}) {
  switch (type) {
    case 'host':
    case 'target': return host || d.label || ''
    case 'tool_run': return `${d.tool || 'tool'} → exit ${d.exit}`
    case 'tool_call': return `${d.tool || d.name || 'tool call'}`
    case 'llm_call': return `LLM ${d.model || d.phase || 'call'}`
    case 'reasoning': return d.summary || 'reasoning'
    case 'decision': return `decision: ${d.summary || d.choice || ''}`.trim()
    case 'consult': return `consult: ${d.reason || ''}`.trim()
    case 'finding': return `${d.vuln_class || 'finding'} ${d.confirmed ? '✓' : '?'}`
    case 'loop_detected': return 'loop detected'
    case 'limit_hit': return 'token limit'
    case 'directive_consumed': return 'directive'
    default: return type
  }
}
```

Add a case right after `'llm_call'`:

```js
    case 'llm_call': return `LLM ${d.model || d.phase || 'call'}`
    case 'triage_batch': return `Group triage (${(d.batch_hosts || []).length} hosts)`
    case 'reasoning': return d.summary || 'reasoning'
```

- [ ] **Step 14: Manually verify `NodeCard.jsx` renders (no automated test needed — pure styling addition to an already-tested component)**

Run: `cd dashboard/frontend && npx vitest run` (full suite)
Expected: PASS — confirms adding the `NODE_STYLE`/`semanticLabel` entries didn't break any existing `NodeCard` test (there is no NodeCard-specific test asserting the exact set of keys in `NODE_STYLE`, so this is a safe additive change; if the full run reveals one that does, add `triage_batch` to its expected set).

- [ ] **Step 15: Run the full frontend suite**

Run: `cd dashboard/frontend && npx vitest run`
Expected: PASS, no regressions (`explain.test.js`, `storyline.test.js`, `laneLayout.test.js`, `Timeline.test.jsx`, `MapView` tests, etc.)

- [ ] **Step 16: Commit**

```bash
git add agent/graph.py agent/tests/test_graph.py \
        dashboard/frontend/src/components/nodes/NodeCard.jsx \
        dashboard/frontend/src/flow/storyline.js \
        dashboard/frontend/src/flow/storyline.test.js \
        dashboard/frontend/src/explain.js \
        dashboard/frontend/src/explain.test.js
git commit -m "feat(dashboard): render triage_batch events (group triage label + rollup)

graph.py labels it 'group triage (N hosts)'; NodeCard styles it
distinctly; storyline.js collapses it into the triage phase card like
llm_call; explain.js lists the host group on both the Flow rollup card
and the raw Map node."
```

---

## Manual verification (after all 6 tasks)

- [ ] **Step 1: Run the full backend test suite**

Run: `python3 -m pytest agent/tests agent/deepseek/tests -v`
Expected: PASS, no regressions.

- [ ] **Step 2: Run the full frontend test suite**

Run: `cd dashboard/frontend && npx vitest run`
Expected: PASS, no regressions.

- [ ] **Step 3: Smoke-test the batched triage phase end-to-end with `--mock`**

Run: `cd .. && python3 -m amaterasu.agent.orchestrator smoketest --scope demo.example.com --phases recon,fingerprint,triage --mock`
Expected: exits 0 — confirms the rewritten triage loop runs without crashing under the full phase machine (mock mode uses `FakeProvider([])`, which returns an empty-JSON default for every call, exercising the "malformed/empty reply → deterministic fallback for every host in the batch" path for real).

- [ ] **Step 4: Confirm the real call-count reduction on a multi-host program**

Run: `python3 -m amaterasu.agent.orchestrator smoketest2 --scope <a scope dir with >=15 in-scope hosts> --phases recon,fingerprint,triage --mock` then inspect `targets/smoketest2/events.jsonl` — count `llm_call` events with `phase == "triage"` and compare to the number of fingerprinted hosts: with `TRIAGE_BATCH_SIZE = 10`, 15 hosts should produce exactly 2 triage `llm_call` events (chunks of 10 and 5), not 15.
Expected: `llm_call` count with `phase=="triage"` equals `ceil(host_count / 10)`.
