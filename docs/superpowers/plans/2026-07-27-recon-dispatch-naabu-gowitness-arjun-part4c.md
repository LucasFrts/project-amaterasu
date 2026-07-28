# Port-Scan / Screenshot / Param-Discovery Stage Dispatch (Part 4 Plan C) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire the last three recon-checklist tools a `ReconTheory` can name — `naabu` (port scan), `gowitness` (screenshot), `arjun` (param discovery) — each of which needed its own design decision (deferred from Part 3B-ii/Part 4 Plans A/B) about what a "successful" dispatch actually produces, since none of them fit the host-enum (`(host, tier)`) or content-discovery (ranked surface) output shapes.

**Architecture:** Three new, independent dispatch functions in `agent/recon_dispatch.py`, all reusing the existing `_dispatch_targets` parallel-wave helper (Part 4 Plan B) and the same fail-closed target scope-gate pattern every prior dispatch function uses. Each has a genuinely different result shape:
- `dispatch_port_scan_stages` (naabu) → `list[dict]` of `{"host", "port"}` pairs, stored on `sd.state["open_ports"]` — new state key, no existing consumer yet (this is real information capture with no hunt-loop integration; that's a later increment, not this plan).
- `dispatch_screenshot_stages` (gowitness) → `list[str]` of hosts successfully screenshotted (for telemetry only) — gowitness saves its own screenshot file directly; there is no stdout-derived surface/host/port data to merge, unlike every other tool this pipeline has dispatched so far.
- `dispatch_param_discovery_stages` (arjun) → `list[dict]` surface entries (same shape `dispatch_content_discovery_stages` already produces), attaching discovered parameter names to the host's root URL as new generic hunt leads.

**Tech Stack:** Python 3.10, pytest.

## Global Constraints

- Reuse `_dispatch_targets` (Part 4 Plan B, already in `agent/recon_dispatch.py`) for all three new functions — do not write a fourth parallel-wave wrapper.
- The fail-closed target scope-gate check (`_valid_host` + `gate.allows` on the theory's LLM-chosen `host`, BEFORE any tool call) is mandatory for all three, identical pattern to every existing dispatch function. This is now the fourth time this exact check is required — do not skip it because "surely it's covered by now."
- `naabu` and `arjun` take a bare host / a target respectively per their registry `invoke` templates — `naabu -host {target} -silent` takes a bare host; `arjun -u {target}` (after Task 1's fix) takes a full URL. `gowitness scan single --url {target} ...` takes a full URL. Apply `agent.targeturl.target_url(host)` for `gowitness` and `arjun`, NOT for `naabu` (mirrors the existing `waybackurls`-vs-`gobuster`/`dirsearch` distinction already established in `dispatch_content_discovery_stages`).
- `agent/orchestrator.py`'s triage dispatch block (inside `if theory and theory.stages:`) gets three more calls, alongside the existing host-enum and content-discovery calls — none of the existing calls are modified or replaced.
- This plan does NOT implement any hunt-loop consumption of `sd.state["open_ports"]` — that state is captured and persisted, not yet acted on. Flag this explicitly rather than silently building dead functionality that looks wired but isn't.

---

### Task 1: Fix `arjun`'s registry invoke for reliable structured output

**Files:**
- Modify: `arsenal/tools.yaml` (the `arjun` entry, currently `invoke: "arjun -u {target}"`)
- Test: `arsenal/tests/test_registry.py`

**Interfaces:**
- Produces: `arjun`'s registry entry gains `-oJ /dev/stdout` so its JSON-formatted findings are captured on stdout (arjun's own `-oJ` flag writes JSON to a file path; `/dev/stdout` is a valid path on the Linux container this runs in, redirecting that file write to the captured stdout stream) instead of arjun's default noisy human-readable text, which has no stable line-per-param format to parse.

**Context:** arjun's default output (no `-oJ`) is free-form text like `Arjun v2.x\n[+] Parameters found: id, name, page` with no reliable per-line structure — Task 4's parser can't robustly extract param names from that. `-oJ` gives real JSON. Since arjun's file-output flags don't have a native "print to stdout" mode, `/dev/stdout` as the file argument is the standard trick to get file-formatted output into a capturable stdout stream on Linux.

- [ ] **Step 1: Write the failing test**

Append to `arsenal/tests/test_registry.py`:

```python
def test_arjun_invoke_requests_structured_json_output():
    from amaterasu.arsenal.registry import load_registry
    tools = load_registry()
    idx = index_by_name(tools)
    assert "-oJ" in idx["arjun"]["invoke"]
    assert "/dev/stdout" in idx["arjun"]["invoke"]
    assert validate_registry(tools) == []
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `python3 -m pytest arsenal/tests/test_registry.py -k arjun_invoke_requests_structured -v`
Expected: FAIL — `assert "-oJ" in idx["arjun"]["invoke"]` fails, current invoke is `"arjun -u {target}"`.

- [ ] **Step 3: Update the registry entry**

In `arsenal/tools.yaml`, change the `arjun` entry's `invoke` line from:

```yaml
    invoke: "arjun -u {target}"
```

to:

```yaml
    invoke: "arjun -u {target} -oJ /dev/stdout"
```

Leave every other field of the entry unchanged.

- [ ] **Step 4: Run the test to verify it passes**

Run: `python3 -m pytest arsenal/tests/test_registry.py -k arjun_invoke_requests_structured -v`
Expected: PASS

- [ ] **Step 5: Run the full registry test file**

Run: `python3 -m pytest arsenal/tests/test_registry.py -v`
Expected: all PASS

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml arsenal/tests/test_registry.py
git commit -m "fix(arsenal): arjun invoke requests structured JSON via -oJ /dev/stdout

Default arjun output (no -oJ) is free-form text with no stable per-line
format to parse reliably. -oJ writes JSON but only to a file argument --
/dev/stdout redirects that file write into the capturable stdout stream,
the standard trick for Linux CLI tools with no native stdout JSON mode.
Prerequisite for Part 4 Plan C's dispatch_param_discovery_stages, which
needs to parse arjun's findings robustly."
```

---

### Task 2: `dispatch_port_scan_stages` (naabu) — parallel port scan, stored as new state

**Files:**
- Modify: `agent/recon_dispatch.py`
- Modify: `agent/orchestrator.py` (triage dispatch block)
- Test: `agent/tests/test_recon_dispatch.py`, `agent/tests/test_orchestrator.py`

**Interfaces:**
- Produces: `PORT_SCAN_TOOLS = frozenset({"naabu"})` and
  `dispatch_port_scan_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]`
  — returns `{"host": str, "port": int}` dicts, deduplicated by `(host, port)`. `naabu -silent` output is one `host:port` pair per line (e.g. `a.example.com:8080`).
- Consumes: `_dispatch_targets` (Part 4 Plan B).
- Orchestrator: results are merged via a new `Subdomain` accumulation — `sd.state.setdefault("open_ports", [])`, deduplicated by `(host, port)` against what's already there, then `sd.save()`. This state key has NO hunt-loop consumer yet — it is captured and persisted only. Say so explicitly in the commit message; do not claim this "feeds the hunter."

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_port_scan_tools_set_is_exactly_naabu():
    assert PORT_SCAN_TOOLS == frozenset({"naabu"})


def test_port_scan_dispatch_parses_host_port_lines():
    stages = [{"tool": "naabu", "host": "a.example.com", "reason": "no WAF"}]

    def runner_fn(tool, target):
        assert target == "a.example.com"   # naabu takes a bare host, not a URL
        return _Res("a.example.com:22\na.example.com:8080\n")

    result = dispatch_port_scan_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert {"host": "a.example.com", "port": 22} in result
    assert {"host": "a.example.com", "port": 8080} in result


def test_port_scan_dispatch_ignores_malformed_lines():
    stages = [{"tool": "naabu", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("not-a-port-line\na.example.com:not-a-number\na.example.com:443\n")

    result = dispatch_port_scan_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [{"host": "a.example.com", "port": 443}]


def test_port_scan_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "naabu", "host": "evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res("evil.com:22\n")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_port_scan_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_port_scan_dispatch_dedupes_host_port_pairs():
    stages = [{"tool": "naabu", "host": "a.example.com", "reason": "r1"}]

    def runner_fn(tool, target):
        return _Res("a.example.com:443\na.example.com:443\n")

    result = dispatch_port_scan_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [{"host": "a.example.com", "port": 443}]
```

Also add `PORT_SCAN_TOOLS` and `dispatch_port_scan_stages` to the file's top import line.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k port_scan -v`
Expected: FAIL — `ImportError: cannot import name 'PORT_SCAN_TOOLS'`

- [ ] **Step 3: Add `dispatch_port_scan_stages` to `agent/recon_dispatch.py`**

Add after `CONTENT_DISCOVERY_TOOLS`:

```python
PORT_SCAN_TOOLS = frozenset({"naabu"})
```

Append the function (after `dispatch_content_discovery_stages`):

```python
def dispatch_port_scan_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in PORT_SCAN_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        # Same fail-closed target gate every dispatch function in this module uses.
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        pairs.append((stage, h))   # naabu takes a bare host, not a URL

    out: list[dict] = []
    seen: set[tuple] = set()
    for _pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stdout = getattr(res, "stdout", "") or ""
        for line in stdout.splitlines():
            line = line.strip()
            if ":" not in line:
                continue
            host_part, _, port_part = line.rpartition(":")
            if not host_part or not port_part.isdigit():
                continue
            key = (host_part, int(port_part))
            if key in seen:
                continue
            seen.add(key)
            out.append({"host": host_part, "port": int(port_part)})
    return out
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k port_scan -v`
Expected: PASS

- [ ] **Step 5: Wire into the orchestrator's triage dispatch block**

Read the current dispatch block first: `grep -n "dispatch_content_discovery_stages\|recon_strategist is not None" agent/orchestrator.py` — confirm the exact current structure (it should be the `if theory and theory.stages:` block containing the host-enum and content-discovery dispatch calls from prior slices). If it doesn't match, STOP and report NEEDS_CONTEXT.

Add, right after the existing content-discovery dispatch's `elog.emit("recon_dispatch", ...)` call, still inside `if theory and theory.stages:`:

```python
                        from amaterasu.agent.recon_dispatch import dispatch_port_scan_stages
                        new_ports = dispatch_port_scan_stages(
                            theory.stages, gate=gate, runner_fn=runner_fn)
                        if new_ports:
                            existing_ports = {(p["host"], p["port"])
                                              for p in sd.state.get("open_ports", [])}
                            added = [p for p in new_ports
                                    if (p["host"], p["port"]) not in existing_ports]
                            if added:
                                sd.state.setdefault("open_ports", []).extend(added)
                                sd.save()
                                elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                          detail={"new_open_ports": len(added)})
```

- [ ] **Step 6: Write the failing orchestrator test**

Add to `agent/tests/test_orchestrator.py`, following the exact same `run()`/`FakeProvider`/`Apex` pattern as `test_triage_phase_dispatches_content_discovery_stages_and_adds_surface` (same file — read it for the pattern, including host names that genuinely match `in_scope`):

```python
def test_triage_phase_dispatches_port_scan_stages_and_records_open_ports(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "naabu", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "naabu":
            return _Res("h0.t.com:8080\n")
        return _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    open_ports = apex.subdomain("h0.t.com").state.get("open_ports", [])
    assert {"host": "h0.t.com", "port": 8080} in open_ports
```

- [ ] **Step 7: Run the test to verify it passes, then the full recon_dispatch + orchestrator dispatch tests**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_port_scan -v`
Expected: PASS

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py agent/tests/test_orchestrator.py -k "dispatch or recon_theory_stages" -v`
Expected: all PASS

- [ ] **Step 8: Commit**

```bash
git add agent/recon_dispatch.py agent/orchestrator.py agent/tests/test_recon_dispatch.py agent/tests/test_orchestrator.py
git commit -m "feat(recon): dispatch ReconTheory port-scan stages, record open ports

naabu findings are parsed and persisted to sd.state[\"open_ports\"] --
real information capture with NO hunt-loop consumer yet (unlike the
host-enum/content-discovery dispatches, nothing currently reads this state
to drive further hunting). That integration is a later increment. Same
fail-closed target gate and parallel _dispatch_targets reuse as every
other dispatch function in this module."
```

---

### Task 3: `dispatch_screenshot_stages` (gowitness) — run + telemetry only

**Files:**
- Modify: `agent/recon_dispatch.py`
- Modify: `agent/orchestrator.py` (triage dispatch block)
- Test: `agent/tests/test_recon_dispatch.py`, `agent/tests/test_orchestrator.py`

**Interfaces:**
- Produces: `SCREENSHOT_TOOLS = frozenset({"gowitness"})` and
  `dispatch_screenshot_stages(stages: list[dict], *, gate, runner_fn) -> list[str]`
  — returns the list of hosts successfully dispatched (tool call didn't raise/timeout). No stdout parsing: gowitness saves its screenshot directly to `/workspace/evidence` (per its registry `invoke`) and `agent/orchestrator.py`'s existing `_instrument_runner` wrapper already captures full command/exit/stdout/stderr evidence for every `runner_fn` call regardless of what this function does with the return value — there is nothing else to extract.
- Orchestrator: the returned host list is telemetry-only (`elog.emit`), no `sd.state` mutation — there is no host/surface/port data to merge.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_screenshot_tools_set_is_exactly_gowitness():
    assert SCREENSHOT_TOOLS == frozenset({"gowitness"})


def test_screenshot_dispatch_uses_target_url_and_returns_dispatched_hosts():
    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r"}]
    seen_targets = []

    def runner_fn(tool, target):
        seen_targets.append(target)
        return _Res("")

    result = dispatch_screenshot_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert seen_targets == ["https://a.example.com"]   # gowitness needs target_url(), not a bare host
    assert result == ["a.example.com"]


def test_screenshot_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "gowitness", "host": "evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res("")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_screenshot_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_screenshot_dispatch_one_stage_error_does_not_abort_others():
    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r1"},
              {"tool": "gowitness", "host": "b.example.com", "reason": "r2"}]

    def runner_fn(tool, target):
        if "a.example.com" in target:
            raise RuntimeError("tool crashed")
        return _Res("")

    result = dispatch_screenshot_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == ["b.example.com"]
```

Add `SCREENSHOT_TOOLS`/`dispatch_screenshot_stages` to the top import line.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k screenshot -v`
Expected: FAIL — `ImportError: cannot import name 'SCREENSHOT_TOOLS'`

- [ ] **Step 3: Add `dispatch_screenshot_stages` to `agent/recon_dispatch.py`**

Add after `PORT_SCAN_TOOLS`:

```python
SCREENSHOT_TOOLS = frozenset({"gowitness"})
```

Append the function:

```python
def dispatch_screenshot_stages(stages: list[dict], *, gate, runner_fn) -> list[str]:
    pairs: list[tuple[dict, str]] = []
    hosts: list[str] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in SCREENSHOT_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        pairs.append((stage, target_url(h)))   # gowitness needs a full target URL
        hosts.append(h)

    out: list[str] = []
    for i, (_pair, res) in enumerate(_dispatch_targets(pairs, runner_fn=runner_fn)):
        if res is None:
            continue
        out.append(hosts[i])
    return out
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k screenshot -v`
Expected: PASS

- [ ] **Step 5: Wire into the orchestrator (telemetry only)**

Add, right after Task 2's port-scan dispatch block, still inside `if theory and theory.stages:`:

```python
                        from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages
                        screenshotted = dispatch_screenshot_stages(
                            theory.stages, gate=gate, runner_fn=runner_fn)
                        if screenshotted:
                            elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                      detail={"screenshotted": screenshotted})
```

- [ ] **Step 6: Write the failing orchestrator test**

Add to `agent/tests/test_orchestrator.py`:

```python
def test_triage_phase_dispatches_screenshot_stages(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "gowitness", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    seen_targets = []

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "gowitness":
            seen_targets.append(target)
        return _Res("")

    run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
        provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
        phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    assert "https://h0.t.com" in seen_targets
```

- [ ] **Step 7: Run the tests, then the full dispatch test surface**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_screenshot -v`
Expected: PASS

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py agent/tests/test_orchestrator.py -k "dispatch or recon_theory_stages" -v`
Expected: all PASS

- [ ] **Step 8: Commit**

```bash
git add agent/recon_dispatch.py agent/orchestrator.py agent/tests/test_recon_dispatch.py agent/tests/test_orchestrator.py
git commit -m "feat(recon): dispatch ReconTheory screenshot stages (telemetry-only)

gowitness saves its own screenshot directly (already durably captured as
evidence by _instrument_runner regardless); there is no stdout-derived
host/surface/port data to merge, unlike every other dispatch function in
this module. dispatch_screenshot_stages exists to apply the same
fail-closed target gate and parallel dispatch before running the tool --
the orchestrator only emits telemetry recording which hosts were
screenshotted."
```

---

### Task 4: `dispatch_param_discovery_stages` (arjun) — parse structured JSON, attach params as surface

**Files:**
- Modify: `agent/recon_dispatch.py`
- Modify: `agent/orchestrator.py` (triage dispatch block)
- Test: `agent/tests/test_recon_dispatch.py`, `agent/tests/test_orchestrator.py`

**Interfaces:**
- Produces: `PARAM_DISCOVERY_TOOLS = frozenset({"arjun"})` and
  `dispatch_param_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]`
  — same surface-dict shape `dispatch_content_discovery_stages` already produces
  (`url/host/param/vuln_class/impact_tier/rank_boost/method/resource/case/source`),
  one entry per discovered param name, attached to the host's root URL
  (`target_url(host)`), `vuln_class: "generic"` (matches the existing
  `_credential_surface` precedent in `agent/orchestrator.py` for a
  not-yet-classified lead), `source: "recon-dispatch"`.
- Consumes: Task 1's `-oJ /dev/stdout` arjun invoke.

**Context:** arjun's real `-oJ` JSON shape is `{"<url>": ["param1", "param2", ...]}` (a dict keyed by the URL it tested, valued by the list of discovered param names) — this is arjun's documented `-oJ` output format. Parse defensively: try `json.loads(stdout)`, and if that succeeds, flatten every list value across all keys into a deduplicated param-name set; if JSON parsing fails for any reason (arjun's real container output doesn't match the assumed shape, banner noise leaked into stdout despite `/dev/stdout`, etc.), fail open — return no params for that stage rather than raising, matching every other per-stage parse in this module.

- [ ] **Step 1: Write the failing tests**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_param_discovery_tools_set_is_exactly_arjun():
    assert PARAM_DISCOVERY_TOOLS == frozenset({"arjun"})


def test_param_discovery_dispatch_parses_arjun_json_output():
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        assert target == "https://a.example.com"   # arjun needs target_url(), not a bare host
        return _Res('{"https://a.example.com": ["id", "redirect_url"]}')

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    params = {r["param"] for r in result}
    assert params == {"id", "redirect_url"}
    for r in result:
        assert r["url"] == "https://a.example.com"
        assert r["vuln_class"] == "generic"
        assert r["source"] == "recon-dispatch"
        assert r["case"] == "recon-endpoint"


def test_param_discovery_dispatch_fails_open_on_unparseable_output():
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("Arjun v2.x\n[+] Parameters found: id, name\n")   # not JSON

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == []


def test_param_discovery_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "arjun", "host": "evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res('{"https://evil.com": ["id"]}')

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_param_discovery_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_param_discovery_dispatch_dedupes_params():
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res('{"https://a.example.com/x": ["id"], "https://a.example.com/y": ["id"]}')

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert len(result) == 1
    assert result[0]["param"] == "id"
```

Add `PARAM_DISCOVERY_TOOLS`/`dispatch_param_discovery_stages` to the top import line, and add `import json` to `agent/recon_dispatch.py`'s imports if not already present.

- [ ] **Step 2: Run the tests to verify they fail**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k param_discovery -v`
Expected: FAIL — `ImportError: cannot import name 'PARAM_DISCOVERY_TOOLS'`

- [ ] **Step 3: Add `dispatch_param_discovery_stages` to `agent/recon_dispatch.py`**

Add `import json` near the top of the file (with the other imports). Add after `SCREENSHOT_TOOLS`:

```python
PARAM_DISCOVERY_TOOLS = frozenset({"arjun"})
```

Append the function:

```python
def dispatch_param_discovery_stages(stages: list[dict], *, gate, runner_fn) -> list[dict]:
    pairs: list[tuple[dict, str]] = []
    for stage in stages or []:
        tool = (stage or {}).get("tool")
        if tool not in PARAM_DISCOVERY_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        pairs.append((stage, target_url(h)))   # arjun needs a full target URL

    out: list[dict] = []
    seen: set[str] = set()
    for pair, res in _dispatch_targets(pairs, runner_fn=runner_fn):
        if res is None:
            continue
        stage, dispatch_target = pair
        stdout = getattr(res, "stdout", "") or ""
        try:
            data = json.loads(stdout)
        except Exception:
            continue   # fail open -- unparseable output yields no params, never raises
        if not isinstance(data, dict):
            continue
        for params in data.values():
            if not isinstance(params, list):
                continue
            for p in params:
                if not isinstance(p, str) or p in seen:
                    continue
                seen.add(p)
                out.append({"url": dispatch_target, "host": stage["host"].strip().lower(),
                            "param": p, "vuln_class": "generic", "impact_tier": 2,
                            "rank_boost": 1, "method": "GET", "resource": "",
                            "case": "recon-endpoint", "source": "recon-dispatch"})
    return out
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py -k param_discovery -v`
Expected: PASS

- [ ] **Step 5: Wire into the orchestrator**

Add, right after Task 3's screenshot dispatch block, still inside `if theory and theory.stages:`:

```python
                        from amaterasu.agent.recon_dispatch import dispatch_param_discovery_stages
                        new_param_surface = dispatch_param_discovery_stages(
                            theory.stages, gate=gate, runner_fn=runner_fn)
                        if new_param_surface:
                            sd.add_surface(new_param_surface)
                            elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                      detail={"new_param_surface_count": len(new_param_surface)})
```

- [ ] **Step 6: Write the failing orchestrator test**

Add to `agent/tests/test_orchestrator.py`:

```python
def test_triage_phase_dispatches_param_discovery_stages_and_adds_surface(tmp_path):
    from amaterasu.agent.blackboard import Apex
    from amaterasu.agent.provider import FakeProvider

    apex = Apex(tmp_path / "t.com")
    apex.add_subdomain("h0.t.com", live=True, tech=[], tier="core")
    apex.subdomain("h0.t.com").set_fingerprint(
        {"server": {"tech": ["none"], "cve": []}, "client": {}, "js": {}})

    triage_batch_reply = '```json\n[{"host": "h0.t.com", "suspected": []}]\n```'
    recon_theory_reply = ('```json\n{"stages": [{"tool": "arjun", '
                          '"host": "h0.t.com", "reason": "r"}]}\n```')
    provider = FakeProvider([triage_batch_reply, recon_theory_reply])

    class _Res:
        def __init__(self, stdout):
            self.stdout = stdout

    def runner_fn(tool, target):
        if tool == "arjun":
            return _Res('{"https://h0.t.com": ["debug"]}')
        return _Res("")

    apex = run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
               provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
               phases=["triage"], max_hunts=0, recon_strategist_enabled=True)

    surface = apex.subdomain("h0.t.com").state.get("surface", [])
    assert any(s.get("param") == "debug" for s in surface)
```

- [ ] **Step 7: Run all tests**

Run: `python3 -m pytest agent/tests/test_orchestrator.py -k dispatches_param_discovery -v`
Expected: PASS

Run: `python3 -m pytest agent/tests/test_recon_dispatch.py agent/tests/test_orchestrator.py -v`
Expected: all PASS

- [ ] **Step 8: Commit**

```bash
git add agent/recon_dispatch.py agent/orchestrator.py agent/tests/test_recon_dispatch.py agent/tests/test_orchestrator.py
git commit -m "feat(recon): dispatch ReconTheory param-discovery stages into hunt surface

Final tool category (Part 4 Plan C complete): arjun's -oJ JSON output
(Task 1's registry fix) is parsed defensively -- any parse failure fails
open to zero params rather than raising, since real-world CLI output
noise is a genuine risk this format wasn't validated against live. Each
discovered param becomes a generic (unclassified) surface lead on the
host's root URL, same shape/precedent as _credential_surface's
not-yet-classified leads. All 6 ReconTheory tool categories from the
recon-checklist redesign are now dispatched end-to-end."
```

---

## Final verification (run once, after Task 4)

- [ ] Run the full agent + arsenal suites:

Run: `python3 -m pytest agent/tests arsenal/tests -q`
Expected: all PASS except the one already-known pre-existing unrelated failure
(`test_specialized_dispatch_uses_suspected_topn_and_seed` in
`agent/tests/test_orchestrator_phases.py` — verify this is STILL the only
failure by checking whether it fails at this plan's base commit too before
treating it as caused by this plan; a prior slice found it non-flaky and
occasionally already-fixed on main, so don't assume without checking).
