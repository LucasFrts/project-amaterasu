# Hunt Act/Observe/Decide Loop Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Convert the hunt phase from "LLM opines → catalog" into "act → observe → decide → escalate": a candidate must carry a real in-scope sent request, probe observations become new leads, and the senior consult hands back an executable next probe.

**Architecture:** Two new deterministic modules — `agent/evidence.py` (the gate) and `agent/pivots.py` (`Lead`/`Worklist` priority queue + pivot extraction). The orchestrator hunt loop is rewired to a queue: pop lead → analyst → hunt → gate → enqueue pivots → validate → record probe memory. The LLM only supplies *candidate* pivots and *claimed* evidence; code verifies both. Senior gains a `next_probe` directive.

**Tech Stack:** Python 3 (stdlib only — `dataclasses`, `heapq`, `re`, `urllib.parse`), pytest. Matches the existing `agent/` package and `FakeProvider` test pattern.

## Global Constraints

- Run pytest from INSIDE the repo: `python3 -m pytest agent/tests/...` (root `conftest.py` roots imports; no PYTHONPATH). Commands below assume cwd = repo root (`amaterasu/`).
- All external deps stay injectable (provider, scope predicate, burp verifier) so `--mock` and tests stay deterministic.
- Fail-closed everywhere: on any error or missing data, demote/reject — never promote a candidate or enqueue an out-of-scope/dup lead.
- Stdlib only — add no new third-party dependency.
- New code lives in `amaterasu.agent.*`; import as `from amaterasu.agent.X import Y`.
- Work happens on branch `feat/hunt-act-loop` (already created; spec committed there).

---

### Task 1: Config constants + pivot priority weight

**Files:**
- Modify: `agent/config.py` (append after the senior-consult block, ~line 173)
- Test: `agent/tests/test_config_pivot.py`

**Interfaces:**
- Consumes: existing `IMPACT_CLASSES` (`config.py:172`).
- Produces: `PIVOT_DEPTH_CAP: int`, `PROBE_MEMORY_CAP: int`, `PIVOT_PRIORITY_CLASSES: frozenset[str]`, `impact_weight(vuln_class) -> float`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_config_pivot.py`:

```python
from amaterasu.agent import config


def test_constants_present():
    assert config.PIVOT_DEPTH_CAP == 2
    assert config.PROBE_MEMORY_CAP == 20


def test_impact_weight_ranks_impact_above_low_value():
    assert config.impact_weight("rce") > config.impact_weight("open-redirect")
    assert config.impact_weight("idor") > config.impact_weight("open-redirect")


def test_impact_weight_accepts_list_and_blank():
    assert config.impact_weight(["open-redirect", "ssrf"]) == config.impact_weight("ssrf")
    assert config.impact_weight("") == 0.0
    assert config.impact_weight(None) == 0.0
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_config_pivot.py -v`
Expected: FAIL — `AttributeError: module ... has no attribute 'PIVOT_DEPTH_CAP'`.

- [ ] **Step 3: Add the constants + helper**

Append to `agent/config.py` after the `IMPACT_CLASSES` block (after line 173):

```python
# --- Act/observe/decide hunt loop -------------------------------------------
PIVOT_DEPTH_CAP = 2          # max hops a pivot chain may grow from an original seed
PROBE_MEMORY_CAP = 20        # per-host ring of recent probe records injected into hunts
# Classes that sort a lead to the front of the worklist (impact-first). Superset of
# IMPACT_CLASSES with the high-value injection classes a pivot commonly surfaces.
PIVOT_PRIORITY_CLASSES = IMPACT_CLASSES | frozenset({"idor", "sqli", "ssti", "xxe"})


def impact_weight(vuln_class) -> float:
    """Priority weight for a lead's class: 1.0 if any class is high-value, else 0.0.
    Accepts a string, a list of strings, or None."""
    classes = vuln_class if isinstance(vuln_class, (list, tuple)) else [vuln_class]
    for v in classes:
        if v and str(v).strip().lower() in PIVOT_PRIORITY_CLASSES:
            return 1.0
    return 0.0
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_config_pivot.py -v`
Expected: PASS (3 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/config.py agent/tests/test_config_pivot.py
git commit -m "feat(config): pivot depth cap, probe-memory cap, impact_weight"
```

---

### Task 2: Evidence gate (`agent/evidence.py`)

**Files:**
- Create: `agent/evidence.py`
- Test: `agent/tests/test_evidence.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces:
  - `has_probe_evidence(cand: dict) -> bool`
  - `request_host(cand: dict) -> str | None`
  - `gate(cand: dict, in_scope_host, *, burp_verify=None) -> dict` where `in_scope_host: Callable[[str], bool]` and `burp_verify: Callable[[str], bool | None] | None`. Returns `{"verdict": "candidate"|"hypothesis", "evidence_source": "burp"|"self"|"none", "reason": str}`.

Note on `burp_verify`: the orchestrator has no in-process Burp-history API today (Burp is reached only through MCP tools the agent calls). So `burp_verify` is an injected callable; Task 7 passes `None` (→ self-report accepted, tagged `self`). A real Burp-history adapter is a follow-up — this task fixes the interface so it drops in without touching the gate.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_evidence.py`:

```python
from amaterasu.agent import evidence

REQ_IN = "GET /api?url=http://169.254.169.254/ HTTP/1.1\nHost: t.example.com\n\n"
REQ_OUT = "GET / HTTP/1.1\nHost: evil.example.org\n\n"


def in_scope(host):
    return host == "t.example.com"


def test_request_host_from_host_header():
    assert evidence.request_host({"request": REQ_IN}) == "t.example.com"


def test_request_host_malformed_returns_none():
    assert evidence.request_host({"request": "garbage"}) is None


def test_has_probe_evidence():
    assert evidence.has_probe_evidence({"request": REQ_IN, "response": "HTTP/1.1 200"})
    assert not evidence.has_probe_evidence({"request": REQ_IN, "response": ""})
    assert not evidence.has_probe_evidence({"response": "HTTP/1.1 200"})


def test_gate_no_probe_demotes():
    g = evidence.gate({"vuln_class": "ssrf"}, in_scope)
    assert g == {"verdict": "hypothesis", "evidence_source": "none", "reason": "no_probe"}


def test_gate_out_of_scope_probe_demotes():
    g = evidence.gate({"request": REQ_OUT, "response": "HTTP/1.1 200"}, in_scope)
    assert g["verdict"] == "hypothesis"
    assert g["reason"] == "out_of_scope_probe"


def test_gate_self_report_accepted_when_no_burp():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope)
    assert g == {"verdict": "candidate", "evidence_source": "self", "reason": ""}


def test_gate_burp_match():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=lambda r: True)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "burp"


def test_gate_burp_no_match_demotes():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=lambda r: False)
    assert g["verdict"] == "hypothesis" and g["reason"] == "unverified_vs_burp"


def test_gate_burp_down_falls_to_self():
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=lambda r: None)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "self"


def test_gate_burp_raises_falls_to_self():
    def boom(r):
        raise RuntimeError("burp down")
    g = evidence.gate({"request": REQ_IN, "response": "HTTP/1.1 200"}, in_scope,
                      burp_verify=boom)
    assert g["verdict"] == "candidate" and g["evidence_source"] == "self"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_evidence.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.evidence'`.

- [ ] **Step 3: Write the module**

Create `agent/evidence.py`:

```python
"""Deterministic evidence gate: a hunt candidate is promoted only if it carries a
real, in-scope sent request. Otherwise it is demoted to a logged hypothesis — never
validated, never reported. Hybrid verification: self-reported request/response is
accepted (tagged `self`) unless a Burp-history verifier is wired and disagrees."""
from __future__ import annotations

import re
from typing import Callable, Optional
from urllib.parse import urlparse

_HOST_HDR = re.compile(r"^host:\s*(.+)$", re.I | re.M)
_REQ_LINE = re.compile(r"^[A-Z]+\s+(\S+)", re.M)


def has_probe_evidence(cand: dict) -> bool:
    return bool(str(cand.get("request", "")).strip()
                and str(cand.get("response", "")).strip())


def request_host(cand: dict) -> Optional[str]:
    """Best-effort host of the candidate's claimed request: Host: header first,
    then an absolute-URL request line. None if neither is present."""
    req = str(cand.get("request", ""))
    m = _HOST_HDR.search(req)
    if m:
        return m.group(1).strip().split("@")[-1].split(":")[0] or None
    m = _REQ_LINE.search(req)
    if m and "//" in m.group(1):
        netloc = urlparse(m.group(1)).netloc
        return netloc.split("@")[-1].split(":")[0] or None
    return None


def gate(cand: dict, in_scope_host: Callable[[str], bool], *,
         burp_verify: Optional[Callable[[str], Optional[bool]]] = None) -> dict:
    """Classify a candidate. Fail-closed: any error → demote, except a Burp error
    which means 'verifier down' → fall back to accepting the self-report."""
    def out(verdict, source, reason):
        return {"verdict": verdict, "evidence_source": source, "reason": reason}

    if not has_probe_evidence(cand):
        return out("hypothesis", "none", "no_probe")
    host = request_host(cand)
    if not host or not in_scope_host(host):
        return out("hypothesis", "none", "out_of_scope_probe")
    if burp_verify is not None:
        try:
            verdict = burp_verify(str(cand.get("request", "")))
        except Exception:
            verdict = None      # verifier down/error → not a hunt failure
        if verdict is True:
            return out("candidate", "burp", "")
        if verdict is False:
            return out("hypothesis", "self", "unverified_vs_burp")
        # verdict is None → verifier unavailable; accept self-report
    return out("candidate", "self", "")
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_evidence.py -v`
Expected: PASS (10 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/evidence.py agent/tests/test_evidence.py
git commit -m "feat(evidence): in-scope probe gate, demote evidence-less candidates"
```

---

### Task 3: Blackboard hypotheses + probe memory

**Files:**
- Modify: `agent/blackboard.py` (`Subdomain.__init__` state defaults ~line 28-34; add methods after `add_candidate` ~line 66)
- Test: `agent/tests/test_blackboard_probe.py`

**Interfaces:**
- Consumes: `config.PROBE_MEMORY_CAP` (Task 1).
- Produces, on `Subdomain`:
  - `add_hypothesis(cand: dict, gate_result: dict) -> None` → appends `{**cand, "_gate": gate_result}` to `state["hypotheses"]`.
  - `add_probe_memory(entry: dict) -> None` → appends to `state["probe_memory"]`, ring-capped to `PROBE_MEMORY_CAP`.
  - `state["hypotheses"]` and `state["probe_memory"]` always present (default `[]`).

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_blackboard_probe.py`:

```python
from amaterasu.agent import config
from amaterasu.agent.blackboard import Apex


def _sub(tmp_path):
    apex = Apex(tmp_path / "t")
    apex.add_subdomain("h.example.com", live=True, tech=[])
    return apex.subdomain("h.example.com")


def test_defaults_present(tmp_path):
    sd = _sub(tmp_path)
    assert sd.state["hypotheses"] == []
    assert sd.state["probe_memory"] == []


def test_add_hypothesis_persists(tmp_path):
    sd = _sub(tmp_path)
    sd.add_hypothesis({"vuln_class": "ssrf"}, {"verdict": "hypothesis", "reason": "no_probe"})
    assert sd.state["hypotheses"][0]["vuln_class"] == "ssrf"
    assert sd.state["hypotheses"][0]["_gate"]["reason"] == "no_probe"
    # reloaded from disk
    from amaterasu.agent.blackboard import Subdomain
    again = Subdomain(sd.dir.parent, "h.example.com")
    assert len(again.state["hypotheses"]) == 1


def test_probe_memory_ring_capped(tmp_path):
    sd = _sub(tmp_path)
    for i in range(config.PROBE_MEMORY_CAP + 5):
        sd.add_probe_memory({"param": f"p{i}", "observed": "x"})
    assert len(sd.state["probe_memory"]) == config.PROBE_MEMORY_CAP
    # oldest dropped, newest kept
    assert sd.state["probe_memory"][-1]["param"] == f"p{config.PROBE_MEMORY_CAP + 4}"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_blackboard_probe.py -v`
Expected: FAIL — `KeyError: 'hypotheses'` (defaults not set yet).

- [ ] **Step 3: Add defaults + methods**

In `agent/blackboard.py`, extend the `setdefault` loop in `Subdomain.__init__` (currently line 32-33) to cover the new keys:

```python
        for k, default in (("fingerprint", {}), ("suspected", []),
                           ("hypotheses", []), ("probe_memory", [])):
            self.state.setdefault(k, default)
```

Add the import at the top of `blackboard.py` (after the existing imports, ~line 7):

```python
from amaterasu.agent.config import PROBE_MEMORY_CAP
```

Add these methods to `Subdomain` after `add_candidate` (after line 66):

```python
    def add_hypothesis(self, cand: dict, gate_result: dict) -> None:
        """Record a candidate the evidence gate demoted. Logged for observability;
        never validated or reported."""
        self.state["hypotheses"].append({**cand, "_gate": gate_result})
        self.save()

    def add_probe_memory(self, entry: dict) -> None:
        """Append a compact probe record, ring-capped so the per-host body the hunt
        consumes stays small."""
        mem = self.state["probe_memory"]
        mem.append(entry)
        if len(mem) > PROBE_MEMORY_CAP:
            del mem[:len(mem) - PROBE_MEMORY_CAP]
        self.save()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_blackboard_probe.py -v`
Expected: PASS (3 passed). Also run the existing blackboard suite to confirm no regression:
Run: `python3 -m pytest agent/tests -k blackboard -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/blackboard.py agent/tests/test_blackboard_probe.py
git commit -m "feat(blackboard): hypotheses log + ring-capped probe memory"
```

---

### Task 4: Pivots — `Lead` + `Worklist` priority queue

**Files:**
- Create: `agent/pivots.py`
- Test: `agent/tests/test_pivots.py`

**Interfaces:**
- Consumes: `config.impact_weight`, `config.PIVOT_DEPTH_CAP` (Task 1).
- Produces:
  - `Lead` dataclass: fields `priority: float`, `url`, `host`, `param`, `vuln_class`, `seed`, `case`, `depth=0`. Only `priority` participates in ordering.
  - `make_lead(*, url, host, param="", vuln_class="", seed=None, case="ranked", depth=0, signal=False) -> Lead` — computes `priority` from `impact_weight + confidence (+ signal bonus)`.
  - `Worklist(seeds, *, is_tested, in_scope)` with `pop() -> Lead | None`, `push(lead) -> bool`, `key(lead) -> str`, `__len__`.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_pivots.py`:

```python
from amaterasu.agent import pivots


def _wl(seeds=(), tested=(), scope=("t.example.com",)):
    return pivots.Worklist(
        list(seeds),
        is_tested=lambda k: k in set(tested),
        in_scope=lambda h: h in set(scope))


def test_pop_order_impact_before_low_value():
    lo = pivots.make_lead(url="https://t.example.com/a", host="t.example.com",
                          vuln_class="open-redirect", case="ranked")
    hi = pivots.make_lead(url="https://t.example.com/b", host="t.example.com",
                          vuln_class="rce", case="ranked")
    wl = _wl([lo, hi])
    assert wl.pop().vuln_class == "rce"
    assert wl.pop().vuln_class == "open-redirect"
    assert wl.pop() is None


def test_push_rejects_over_depth_cap():
    wl = _wl()
    deep = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                            vuln_class="xss", case="pivot",
                            depth=pivots.config.PIVOT_DEPTH_CAP + 1)
    assert wl.push(deep) is False
    assert len(wl) == 0


def test_push_rejects_out_of_scope():
    wl = _wl()
    bad = pivots.make_lead(url="https://evil.org/x", host="evil.org",
                           vuln_class="xss", case="pivot")
    assert wl.push(bad) is False


def test_push_rejects_already_tested_or_queued():
    seed = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                            param="q", vuln_class="xss", case="pivot")
    wl = _wl(tested=[seed_key := f"https://t.example.com/x|q|xss"])
    assert wl.push(seed) is False               # already tested
    wl2 = _wl()
    assert wl2.push(seed) is True               # first time
    assert wl2.push(seed) is False              # already queued


def test_key_format_matches_orchestrator():
    lead = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                            param="q", vuln_class="xss")
    assert _wl().key(lead) == "https://t.example.com/x|q|xss"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_pivots.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.pivots'`.

- [ ] **Step 3: Write `Lead` + `Worklist`**

Create `agent/pivots.py`:

```python
"""Dynamic hunt worklist: a priority queue of leads the orchestrator pops best-first,
plus pivot extraction that turns probe observations into new leads. Deterministic —
the LLM may *propose* pivots, but every lead is scope-gated, deduped and depth-capped
here before it can be hunted."""
from __future__ import annotations

import heapq
from dataclasses import dataclass, field
from typing import Callable

from amaterasu.agent import config


@dataclass(order=True)
class Lead:
    priority: float
    url: str = field(compare=False)
    host: str = field(compare=False)
    param: str = field(default="", compare=False)
    vuln_class: str = field(default="", compare=False)
    seed: dict | None = field(default=None, compare=False)
    case: str = field(default="ranked", compare=False)
    depth: int = field(default=0, compare=False)


def make_lead(*, url: str, host: str, param: str = "", vuln_class: str = "",
              seed: dict | None = None, case: str = "ranked", depth: int = 0,
              signal: bool = False) -> Lead:
    """Build a Lead with its priority precomputed. Lower `priority` pops first
    (heapq is a min-heap), so we negate the score: impact weight + seed confidence
    + a small bonus when the spawning probe showed a positive signal."""
    conf = float((seed or {}).get("confidence", 0) or 0)
    score = config.impact_weight(vuln_class) + conf + (0.25 if signal else 0.0)
    return Lead(priority=-score, url=url, host=host, param=param,
                vuln_class=vuln_class, seed=seed, case=case, depth=depth)


class Worklist:
    """Min-heap of Leads. `push` is the only enqueue path and enforces depth cap,
    scope and dedup (vs already-tested and already-queued keys)."""

    def __init__(self, seeds: list[Lead], *, is_tested: Callable[[str], bool],
                 in_scope: Callable[[str], bool]):
        self._is_tested = is_tested
        self._in_scope = in_scope
        self._queued: set[str] = set()
        self._heap: list[Lead] = []
        for lead in seeds:
            self.push(lead)

    def key(self, lead: Lead) -> str:
        return f"{lead.url}|{lead.param}|{lead.vuln_class}"

    def push(self, lead: Lead) -> bool:
        if lead is None or not lead.url or not lead.host:
            return False
        if lead.depth > config.PIVOT_DEPTH_CAP:
            return False
        if not self._in_scope(lead.host):
            return False
        k = self.key(lead)
        if k in self._queued or self._is_tested(k):
            return False
        self._queued.add(k)
        heapq.heappush(self._heap, lead)
        return True

    def pop(self) -> Lead | None:
        if not self._heap:
            return None
        return heapq.heappop(self._heap)

    def __len__(self) -> int:
        return len(self._heap)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_pivots.py -v`
Expected: PASS (5 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/pivots.py agent/tests/test_pivots.py
git commit -m "feat(pivots): Lead + scope/depth/dedup-gated Worklist priority queue"
```

---

### Task 5: Pivots — extraction & merge

**Files:**
- Modify: `agent/pivots.py` (append functions)
- Test: `agent/tests/test_pivots_extract.py`

**Interfaces:**
- Consumes: `Lead`, `make_lead` (Task 4).
- Produces:
  - `from_agent(reply_data: dict, parent: Lead) -> list[Lead]` — turns `reply_data["pivots"]` (`[{"url","param","vuln_class","why"}]`) into Leads at `parent.depth + 1`.
  - `extract_pivots(responses: list[str], parent: Lead) -> list[Lead]` — deterministic regex scan of probe response text for new high-signal surface.
  - `merge(agent_leads: list[Lead], extracted: list[Lead]) -> list[Lead]` — dedup by `(url, param, vuln_class)`, agent-proposed wins on tie.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_pivots_extract.py`:

```python
from amaterasu.agent import pivots


PARENT = pivots.make_lead(url="https://t.example.com/p", host="t.example.com",
                          param="q", vuln_class="", case="ranked", depth=0)


def test_from_agent_builds_child_leads():
    data = {"pivots": [{"url": "https://t.example.com/x", "param": "id",
                        "vuln_class": "idor", "why": "numeric id"}]}
    leads = pivots.from_agent(data, PARENT)
    assert len(leads) == 1
    assert leads[0].vuln_class == "idor"
    assert leads[0].depth == 1
    assert leads[0].case == "pivot"


def test_from_agent_ignores_off_host_and_garbage():
    data = {"pivots": [{"url": "https://evil.org/x", "vuln_class": "xss"},
                       {"why": "no url"}, "notadict"]}
    # off-host kept as a Lead but will be rejected at push-time; garbage dropped here
    leads = pivots.from_agent(data, PARENT)
    assert all(isinstance(l, pivots.Lead) for l in leads)
    assert len(leads) == 1   # only the dict with a url survives


def test_extract_reflected_param_to_xss():
    resp = ("HTTP/1.1 200 OK\n\n<html>echo zzqmarker123 here</html>")
    p = pivots.make_lead(url="https://t.example.com/s?in=zzqmarker123",
                         host="t.example.com", param="in", vuln_class="")
    leads = pivots.extract_pivots([resp], p)
    assert any(l.vuln_class == "xss" for l in leads)


def test_extract_stack_trace_to_sqli():
    resp = "HTTP/1.1 500\n\njava.sql.SQLException: SQLSTATE[42000] near WHERE"
    leads = pivots.extract_pivots([resp], PARENT)
    assert any(l.vuln_class == "sqli" for l in leads)


def test_extract_location_to_recon_lead():
    resp = "HTTP/1.1 302 Found\nLocation: https://t.example.com/admin/panel\n\n"
    leads = pivots.extract_pivots([resp], PARENT)
    assert any(l.url.endswith("/admin/panel") and l.vuln_class == "" for l in leads)


def test_merge_dedups_agent_wins():
    a = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                         param="id", vuln_class="idor", case="pivot", depth=1)
    e = pivots.make_lead(url="https://t.example.com/x", host="t.example.com",
                         param="id", vuln_class="idor", case="pivot", depth=1)
    merged = pivots.merge([a], [e])
    assert len(merged) == 1
    assert merged[0] is a
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_pivots_extract.py -v`
Expected: FAIL — `AttributeError: module 'amaterasu.agent.pivots' has no attribute 'from_agent'`.

- [ ] **Step 3: Append extraction + merge to `agent/pivots.py`**

```python
import re as _re
from urllib.parse import urlparse as _urlparse, parse_qs as _parse_qs

# High-signal response markers → derived vuln class on the SAME input.
_STACK_RE = _re.compile(r"SQLSTATE|java\.sql\.|ORA-\d{5}|SQLException", _re.I)
_TRACE_RE = _re.compile(r"Traceback \(most recent call last\)|at java\.|\.rb:\d+:in", _re.I)
_LOCATION_RE = _re.compile(r"^location:\s*(\S+)", _re.I | _re.M)


def _host(url: str) -> str:
    try:
        return _urlparse(url).netloc.split("@")[-1].split(":")[0]
    except Exception:
        return ""


def from_agent(reply_data: dict, parent: Lead) -> list[Lead]:
    """Build child Leads from an agent-proposed `pivots` array. Off-host leads are
    kept (push-time scope gate rejects them); only non-dict / url-less entries drop."""
    out: list[Lead] = []
    for p in (reply_data or {}).get("pivots", []) or []:
        if not isinstance(p, dict):
            continue
        url = str(p.get("url", "")).strip()
        if not url:
            continue
        out.append(make_lead(url=url, host=_host(url),
                             param=str(p.get("param", "")), vuln_class=str(p.get("vuln_class", "")),
                             case="pivot", depth=parent.depth + 1, signal=True))
    return out


def _reflected_params(parent: Lead, body: str) -> list[Lead]:
    """If a query-param value of the parent URL is echoed verbatim in the body,
    that param is a reflection lead (xss/ssti)."""
    leads: list[Lead] = []
    qs = _parse_qs(_urlparse(parent.url).query)
    for name, vals in qs.items():
        for v in vals:
            if len(v) >= 6 and v in body:
                leads.append(make_lead(url=parent.url, host=parent.host, param=name,
                                       vuln_class="xss", case="pivot",
                                       depth=parent.depth + 1, signal=True))
                break
    return leads


def extract_pivots(responses: list[str], parent: Lead) -> list[Lead]:
    """Deterministic scan of probe response text for new high-signal surface.
    Wrapped so a malformed response never aborts the host."""
    leads: list[Lead] = []
    for resp in responses or []:
        try:
            body = str(resp or "")
            leads += _reflected_params(parent, body)
            if _STACK_RE.search(body):
                leads.append(make_lead(url=parent.url, host=parent.host, param=parent.param,
                                       vuln_class="sqli", case="pivot",
                                       depth=parent.depth + 1, signal=True))
            if _TRACE_RE.search(body):
                leads.append(make_lead(url=parent.url, host=parent.host, param=parent.param,
                                       vuln_class="rce", case="pivot",
                                       depth=parent.depth + 1, signal=True))
            for m in _LOCATION_RE.finditer(body):
                loc = m.group(1).strip()
                if loc.startswith("http") and _host(loc) == parent.host:
                    leads.append(make_lead(url=loc, host=parent.host, vuln_class="",
                                           case="pivot", depth=parent.depth + 1))
        except Exception:
            continue
    return leads


def merge(agent_leads: list[Lead], extracted: list[Lead]) -> list[Lead]:
    """Combine agent + extracted leads, dedup by (url, param, vuln_class).
    Agent-proposed leads win ties (richer intent)."""
    out: dict[tuple, Lead] = {}
    for lead in list(extracted) + list(agent_leads):   # agent applied last → wins
        out[(lead.url, lead.param, lead.vuln_class)] = lead
    return list(out.values())
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_pivots_extract.py agent/tests/test_pivots.py -v`
Expected: PASS (all).

- [ ] **Step 5: Commit**

```bash
git add agent/pivots.py agent/tests/test_pivots_extract.py
git commit -m "feat(pivots): agent + deterministic pivot extraction with merge/dedup"
```

---

### Task 6: Senior executable `next_probe` directive

**Files:**
- Modify: `agent/roles/senior.md` (Output section)
- Modify: `agent/orchestrator.py` `_hunt_body_with_advice` (~line 82-84)
- Test: `agent/tests/test_senior_directive.py`

**Interfaces:**
- Consumes: nothing new.
- Produces: `_hunt_body_with_advice(item, intel, advice)` now surfaces `advice["next_probe"]` as a mandatory action with an explicit "do NOT consult again on this lead" instruction. The per-lead consult cap (`CONSULT_PER_LEAD = 1`, already enforced by `ConsultLedger.admit`) guarantees no second consult is spent on the same lead — this task adds a regression test pinning that, plus makes the senior emit the directive.

- [ ] **Step 1: Write the failing test**

Create `agent/tests/test_senior_directive.py`:

```python
from amaterasu.agent import orchestrator as orch
from amaterasu.agent.consult import ConsultLedger


def test_hunt_body_surfaces_next_probe_as_mandatory():
    item = {"url": "https://t.example.com/r", "vuln_class": "ssrf", "param": "u"}
    advice = {"next_probe": {"request": "GET /r?u=http://169.254.169.254/ HTTP/1.1",
                             "expect": "metadata body"}, "advice": "chain to SSRF"}
    body = orch._hunt_body_with_advice(item, [], advice)
    assert "169.254.169.254" in body
    assert "do not consult again" in body.lower()


def test_second_consult_on_same_lead_denied():
    # CONSULT_PER_LEAD = 1: after one recorded consult, the same lead is inadmissible.
    led = ConsultLedger(live_hosts=5)
    req = {"reason": "blocked", "signal": "x", "tried": ["a"]}
    key = "lead-1"
    assert led.admit(key, req) is True
    led.record(key)
    assert led.admit(key, req) is False
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_senior_directive.py -v`
Expected: FAIL — `assert "do not consult again" in ...` (current `_hunt_body_with_advice` lacks the directive text). The second test passes already (documents existing behavior).

- [ ] **Step 3: Update `_hunt_body_with_advice` + senior persona**

Replace `_hunt_body_with_advice` in `agent/orchestrator.py` (lines 82-84) with:

```python
def _hunt_body_with_advice(item: dict, intel: list[dict], advice: dict) -> str:
    np = (advice or {}).get("next_probe") if isinstance(advice, dict) else None
    if isinstance(np, dict) and str(np.get("request", "")).strip():
        directive = (f"SENIOR DIRECTIVE — execute this EXACT probe now, then report "
                     f"request + response:\n{np.get('request')}\n"
                     f"Expected proof: {np.get('expect', '')}. "
                     "Do NOT consult again on this lead — run it or return your candidate. ")
    else:
        directive = f"SENIOR ADVICE (follow this): {advice}. "
    return directive + _hunt_body(item, intel)
```

In `agent/roles/senior.md`, extend the Output JSON (after the `next_steps` block) so the senior also emits a single executable probe. Add to the JSON object:

```
  "next_probe": {"request": "the EXACT raw HTTP request the hunter must send next",
                 "expect": "the response that proves or kills it",
                 "vuln_class": "the class this tests"},
```

And add a line under Output:

```
- `next_probe` is mandatory and must be a single concrete request the hunter can
  send verbatim. It is how the hunter acts on your advice without coming back.
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_senior_directive.py -v`
Expected: PASS (2 passed).

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/roles/senior.md agent/tests/test_senior_directive.py
git commit -m "feat(senior): emit executable next_probe; hunt must run it, not re-consult"
```

---

### Task 7: Orchestrator wiring — queue, gate, pivots, probe memory

**Files:**
- Modify: `agent/orchestrator.py` (hunt loop ~line 471-574; imports ~line 14-33)
- Test: `agent/tests/test_smoke_pipeline.py` (extend)

**Interfaces:**
- Consumes: `evidence.gate` (Task 2); `pivots.Worklist`, `make_lead`, `from_agent`, `extract_pivots`, `merge` (Tasks 4-5); `sd.add_hypothesis`, `sd.add_probe_memory` (Task 3).
- Produces: hunt loop that pops from a `Worklist`, gates every candidate, enqueues pivots, records probe memory, and emits `evidence` / `pivot` / `hypothesis` events.

The current loop (`for item in worklist:`) is converted to `while (item := worklist.pop()) and hunts < max_hunts:`. The flat `worklist` list (lines 459-469) becomes seed `Lead`s fed to a `Worklist`. Pivot enqueue and probe-memory recording happen after the candidate loop.

- [ ] **Step 1: Add imports**

In `agent/orchestrator.py`, add to the import block (near line 14-33):

```python
from amaterasu.agent import evidence as evidence_mod
from amaterasu.agent import pivots as pivots_mod
```

- [ ] **Step 2: Write the failing integration tests**

Append to `agent/tests/test_smoke_pipeline.py` (reuse the file's existing `FakeProvider` / pipeline-run helpers — match how other tests in this file drive `run`; the snippet below shows the assertions, adapt the harness call to the file's existing helper):

```python
def test_candidate_without_probe_is_demoted(run_pipeline):
    # hunt returns a candidate with NO request/response → must NOT be confirmed,
    # must land in hypotheses, validate must not run on it.
    apex = run_pipeline(hunt_reply='```json\n[{"vuln_class":"ssrf","poc":"x"}]\n```')
    sd = apex.subdomain(apex.state["subdomains"][0]["host"])
    assert sd.state["candidates"] == []          # gate blocked promotion
    assert sd.state["hypotheses"]                # logged instead
    assert apex.state["confirmed"] == []


def test_candidate_with_probe_is_promoted(run_pipeline):
    cand = ('[{"vuln_class":"ssrf","poc":"x",'
            '"request":"GET / HTTP/1.1\\nHost: HOST\\n\\n","response":"HTTP/1.1 200"}]')
    apex = run_pipeline(hunt_reply=f'```json\n{cand}\n```',
                        validate_reply='```json\n{"confirmed":true,"severity":"high","poc":"x"}\n```')
    sd = apex.subdomain(apex.state["subdomains"][0]["host"])
    assert sd.state["candidates"]                # gate passed
    assert sd.state["confirmed"]


def test_agent_pivot_is_enqueued_and_hunted(run_pipeline):
    # first hunt emits a pivot; the pivot must be hunted (FakeProvider receives a
    # second hunt prompt referencing the pivot url), bounded by depth cap.
    apex = run_pipeline(hunt_replies=[
        '```json\n{"pivots":[{"url":"https://HOST/x","param":"id","vuln_class":"idor","why":"n"}]}\n```',
        '```json\n[]\n```'])
    prompts = apex._provider_calls           # helper exposes FakeProvider.calls
    assert any("/x" in p for p in prompts)
```

If `test_smoke_pipeline.py` has no reusable `run_pipeline` fixture, add a thin one that builds an `Apex` with one in-scope subdomain + fingerprint, a `FakeProvider` scripted with the given replies, and calls the orchestrator `run` with `phases=["hunt","validate"]`, `--mock`-style injected deps, then returns the `apex` (exposing `apex._provider_calls = provider.calls`). Keep it deterministic.

- [ ] **Step 3: Run tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_smoke_pipeline.py -k "demoted or promoted or pivot" -v`
Expected: FAIL — candidates still promoted blindly; no hypotheses; no pivot hunt.

- [ ] **Step 4: Rewire the hunt loop**

Replace the worklist construction (lines 459-469) so seeds become `Lead`s and a `Worklist` is built:

```python
        if seeded:
            seeded = rank_surface(seeded)
            raw_items = cve_seeds + [{**s, "seed": None, "case": "seed"} for s in seeded]
        elif suspected:
            raw_items = cve_seeds + [{"url": f"https://{sub['host']}/", "host": sub["host"],
                         "param": "", "vuln_class": s["vuln_class"], "seed": s,
                         "case": "suspected"} for s in suspected]
        elif cve_seeds:
            raw_items = cve_seeds
        else:
            raw_items = [{"url": f"https://{sub['host']}/", "host": sub["host"],
                          "param": "", "vuln_class": "", "seed": None, "case": "root"}]

        seed_leads = [pivots_mod.make_lead(
            url=it.get("url", ""), host=it.get("host", sub["host"]),
            param=it.get("param", ""), vuln_class=it.get("vuln_class", ""),
            seed=it.get("seed"), case=it.get("case", "ranked")) for it in raw_items]
        worklist = pivots_mod.Worklist(
            seed_leads, is_tested=sd.is_tested, in_scope=gate.allows)

        no_progress = 0
        while hunts < max_hunts:
            lead = worklist.pop()
            if lead is None:
                break
            item = {"url": lead.url, "host": lead.host, "param": lead.param,
                    "vuln_class": lead.vuln_class, "seed": lead.seed, "case": lead.case}
            key = worklist.key(lead)
            if item["case"] == "cve":
                key += "|" + (item.get("seed") or {}).get("cve_id", "")
            if sd.is_tested(key) or "hunt" not in phases:
                continue
```

Keep the existing analyst sub-step + `run_hunt` dispatch (lines 480-501) unchanged inside the loop. Then replace the candidate-handling block (the `for cand in cands:` body, lines 509-512) so promotion goes through the gate:

```python
            responses = []
            for cand in cands:
                if not isinstance(cand, dict):
                    continue
                responses.append(str(cand.get("response", "")))
                g = evidence_mod.gate(cand, gate.allows, burp_verify=None)
                elog.emit("evidence", host=sub["host"], phase="hunt",
                          detail={"verdict": g["verdict"], "source": g["evidence_source"],
                                  "reason": g["reason"], "vuln_class": cand.get("vuln_class")})
                sd.add_probe_memory({
                    "url": item["url"], "param": item.get("param", ""),
                    "vuln_class": cand.get("vuln_class", ""),
                    "observed": (cand.get("proof_note") or str(cand.get("response", "")))[:120],
                    "verdict": g["verdict"]})
                if g["verdict"] == "hypothesis":
                    sd.add_hypothesis(cand, g)
                    elog.emit("hypothesis", host=sub["host"], phase="hunt",
                              detail={"vuln_class": cand.get("vuln_class"), "reason": g["reason"]})
                    continue
                cand["evidence_source"] = g["evidence_source"]
                sd.add_candidate(cand)
                # ... existing reasoning/finding emit + validate block stays here ...
```

Keep the entire existing validate / forced-consult block (lines 513-574) as the continuation of the `g["verdict"] == "candidate"` path (i.e. after `sd.add_candidate(cand)`). After the `for cand` loop and before the no-progress guard, enqueue pivots:

```python
            new_leads = pivots_mod.merge(
                pivots_mod.from_agent(data if isinstance(data, dict) else {}, lead),
                pivots_mod.extract_pivots(responses + [hres.get("raw", "")], lead))
            accepted = sum(worklist.push(nl) for nl in new_leads)
            elog.emit("pivot", host=sub["host"], phase="hunt",
                      detail={"found": len(new_leads), "accepted": accepted,
                              "depth": lead.depth + 1})
```

Note: `data` here is the post-consult reply (a list of candidates) OR the original dict; `from_agent` reads `pivots` only from a dict, so a list reply yields zero agent pivots — correct (a finalized candidate list carries pivots per-candidate via `response`, picked up by `extract_pivots`).

- [ ] **Step 5: Run the new tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_smoke_pipeline.py -k "demoted or promoted or pivot" -v`
Expected: PASS.

- [ ] **Step 6: Run the full agent suite for regressions**

Run: `python3 -m pytest agent/tests -v`
Expected: PASS. Existing tests that asserted promotion of an evidence-less candidate now need req/resp fields — update those fixtures (they test promotion, not catalog) so their hunt reply carries `"request"`/`"response"`. Fix any such failures by adding the fields, not by weakening the gate.

- [ ] **Step 7: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_smoke_pipeline.py
git commit -m "feat(orchestrator): gate candidates, enqueue pivots, record probe memory"
```

---

### Task 8: Per-host probe-memory injection + analyst dedup

**Files:**
- Modify: `agent/orchestrator.py` `_hunt_body` (~line 36-63) + the analyst sub-step (~line 483-486)
- Test: `agent/tests/test_smoke_pipeline.py` (extend)

**Interfaces:**
- Consumes: `sd.state["probe_memory"]` (Task 3).
- Produces: `_hunt_body(item, intel, *, carry=None, allow_continue=False, probe_memory=None)` — when `probe_memory` is non-empty, prepends an "ALREADY PROBED ON THIS HOST" block. Analyst results cached per `(host, vuln_class)` within a run.

- [ ] **Step 1: Write the failing test**

Append to `agent/tests/test_smoke_pipeline.py`:

```python
def test_probe_memory_block_rendered():
    from amaterasu.agent import orchestrator as orch
    mem = [{"param": "u", "vuln_class": "ssrf", "observed": "302 to localhost", "verdict": "hypothesis"}]
    body = orch._hunt_body({"url": "https://h/x", "vuln_class": "ssrf", "param": "u"},
                           [], probe_memory=mem)
    assert "ALREADY PROBED ON THIS HOST" in body
    assert "302 to localhost" in body


def test_probe_memory_empty_no_block():
    from amaterasu.agent import orchestrator as orch
    body = orch._hunt_body({"url": "https://h/x", "vuln_class": "ssrf"}, [], probe_memory=[])
    assert "ALREADY PROBED" not in body
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_smoke_pipeline.py -k probe_memory -v`
Expected: FAIL — `_hunt_body() got an unexpected keyword argument 'probe_memory'`.

- [ ] **Step 3: Add the probe-memory param + render block**

Update `_hunt_body` signature and body in `agent/orchestrator.py`:

```python
def _hunt_body(item: dict, intel: list[dict], *, carry: str | None = None,
               allow_continue: bool = False, probe_memory: list[dict] | None = None) -> str:
    mem_line = ""
    if probe_memory:
        rows = "\n".join(
            f"- {m.get('param','')}={m.get('vuln_class','')}: "
            f"{str(m.get('observed',''))[:120]} [{m.get('verdict','')}]"
            for m in probe_memory[-10:])
        mem_line = ("# ALREADY PROBED ON THIS HOST (don't repeat — build on these):\n"
                    f"{rows}\n")
    seed = item.get("seed")
    # ... keep the rest of the existing function body, but prepend mem_line to the
    # final returned string ...
```

Prepend `mem_line` to the function's return value (i.e. `return mem_line + (f"Hunt ...`).

Then pass probe memory at the call site. In the hunt dispatch (the `run_hunt(lambda carry: _hunt_body(...))` call, ~line 492-494), thread it:

```python
            host_mem = sd.state.get("probe_memory", [])
            hres = run_hunt(
                lambda carry: _hunt_body(item, fresh_intel, carry=carry,
                                         allow_continue=compaction, probe_memory=host_mem),
                ...
```

For analyst dedup, add a per-run cache dict above the subdomain loop (near `hunts = 0`, ~line 435):

```python
    analyst_cache: dict[tuple, list] = {}
```

and replace the analyst sub-step (lines 484-486) with a cache lookup:

```python
            _set_phase("analyst")
            tech = " ".join(sub.get("tech", []))
            ac_key = (sub["host"], item.get("vuln_class", ""))
            fresh_intel = analyst_cache.get(ac_key)
            if fresh_intel is None:
                fresh_intel = analyst_mod.analyze(
                    f"{item.get('vuln_class','')} {tech}".strip(), query_fn=query_fn)
                analyst_cache[ac_key] = fresh_intel
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_smoke_pipeline.py -k probe_memory -v`
Expected: PASS (2 passed).

- [ ] **Step 5: Run the full agent suite**

Run: `python3 -m pytest agent/tests -v`
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_smoke_pipeline.py
git commit -m "feat(orchestrator): inject per-host probe memory + cache analyst per (host,class)"
```

---

### Task 9: Final verification

**Files:** none (verification only).

- [ ] **Step 1: Run the full suite the project documents**

Run: `python3 -m pytest agent/tests`
Expected: all pass.

- [ ] **Step 2: Mock end-to-end smoke**

Run a mock hunt to confirm the wired loop runs end to end without error:
Run: `cd .. && python3 -m amaterasu.agent.orchestrator example.com --scope amaterasu/agent/tests/fixtures --phases hunt,validate --mock` (adapt `--scope` to an existing fixtures dir; the point is `--mock` exercising the loop). 
Expected: exits 0; the run's `events.jsonl` contains `evidence` and (if any pivots) `pivot` events.

- [ ] **Step 3: Confirm no stray debug / TODO**

Run: `git diff main --stat` and skim `agent/evidence.py`, `agent/pivots.py`, the orchestrator hunt loop for leftover prints or TODOs. None expected.

- [ ] **Step 4: Final commit (if any cleanup)**

```bash
git add -A && git commit -m "chore: hunt act-loop cleanup" || echo "nothing to clean"
```

---

## Self-Review

**Spec coverage:**
- Evidence gate (fix 1) → Tasks 2, 3 (hypotheses store), 7 (wiring). ✓
- Dynamic worklist / pivots (fix 2) → Tasks 1 (constants/weight), 4 (Worklist), 5 (extraction), 7 (enqueue). ✓
- Senior executable directive (fix 3) → Task 6. ✓
- Per-host probe memory + analyst dedup (fix 4) → Tasks 3 (storage), 8 (injection + cache). ✓
- Error handling / fail-closed → encoded in evidence.gate (Task 2), Worklist.push (Task 4), extract_pivots try/except (Task 5). ✓
- Telemetry events `evidence`/`pivot`/`hypothesis` → Task 7; senior `had_directive` is implicit via the directive text (consult event already emitted). ✓
- Testing section → every task is TDD with explicit failing-first steps; integration in Tasks 7-8. ✓

**Deviation from spec, noted:** Burp verification is delivered as a fixed injectable interface (`burp_verify`) wired to `None` (self-report accepted, tagged `self`); the live Burp-history adapter is a follow-up because the orchestrator has no in-process Burp API today. The hybrid gate logic and `evidence_source` tagging are fully implemented and tested — only the real adapter is deferred. This keeps the task bounded and honest.

**Placeholder scan:** No TBD/TODO; every code step shows complete code. The Task 7 integration-test harness references the file's existing helper pattern — flagged explicitly with a fallback fixture description because the exact helper name in `test_smoke_pipeline.py` must be read at implementation time.

**Type consistency:** `gate` returns `{verdict, evidence_source, reason}` consumed identically in Task 7. `make_lead`/`Lead`/`Worklist.push`/`pop`/`key` signatures match across Tasks 4, 5, 7. `add_hypothesis(cand, gate_result)` and `add_probe_memory(entry)` match their callers in Task 7. `_hunt_body(..., probe_memory=...)` matches its Task 8 call site.
