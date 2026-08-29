# Group A — Recon Data Quality Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close the gowitness/nmap/google-dorking/policy-gate gaps in Group A
so each new capability has a real consumer, not just a tool that runs and is
discarded.

**Architecture:** Four additions wired into the existing triage-phase
recon-dispatch flow (`agent/recon_dispatch.py`, called from
`agent/orchestrator.py` around the `recon_strategist` theory-dispatch block):
(1) gowitness output structured into `state["screenshots"]` + fed into
triage's prompt and the report phase; (2) nmap service/version scan merged
into the SAME fingerprint dict `cve_match.py` reads, with `cve_match`
re-invoked immediately so new CVE leads land in the same run; (3) an
executable Google-dork tool (Custom Search API) feeding the existing surface
pipeline; (4) a policy gate reading a program's Rules-of-Engagement prose
once and denying specific tools, visible to telemetry and to the recon
Strategist so it stops re-suggesting a denied tool.

**Tech Stack:** Python 3, existing `amaterasu.arsenal.runner` tool-exec
layer, DeepSeek (via existing `provider.py`) for the one-shot policy-gate
extraction, Google Custom Search JSON API for dorking, gowitness's
`--write-jsonl` and `scan nmap --xml` subcommands (upstream-confirmed,
`sensepost/gowitness`), nmap `-sV`.

**Spec:** `docs/superpowers/specs/2026-08-29-groupA-recon-data-quality-design.md`

## Global Constraints

- Deterministic code wherever possible — the policy gate's LLM call is a
  single one-shot structured extraction per program, cached; nothing else in
  this plan adds an LLM call (per CLAUDE.md "Design Philosophy").
- No blind `-p 0-65535` nmap sweep and no `-A`/NSE scripts by default —
  `nmap -Pn -n -sV -T4` only, `requires_confirmation` gates anything heavier
  (spec Non-goals).
- No Google scraping fallback — Custom Search API only, budget-capped,
  fails closed (skip, never crash) when keys are absent.
- Every new dispatch function must follow the existing
  `agent/recon_dispatch.py` pattern: a tool-call exception or wall overrun
  yields `None` for that slot via `wave.run_wave`/`_dispatch_targets`, never
  aborts the batch.
- `policy_gate.allows_tool` is fail-open: silence in the ROE means allowed.
  This is a denylist layered on the existing fail-closed `scope_gate`, never
  a replacement for it.
- No new orchestrator phase — everything plugs into the existing triage-time
  recon-dispatch block (`agent/orchestrator.py:860-906`).

---

## File Structure

```
agent/
  runner_bridge.py          # NEW — extends the 2-arg runner_fn contract with
                             #   optional extra_args, backward compatible.
  evidence_paths.py         # NEW — host<->container path mapping for tools
                             #   that write files instead of stdout.
  fingerprint.py            # MODIFY — merge_service_scan()
  recon_dispatch.py         # MODIFY — dispatch_service_scan_stages,
                             #   dispatch_dork_stages, rewritten
                             #   dispatch_screenshot_stages, status_buckets()
  policy_gate.py            # NEW — PolicyGate class
  triage.py                 # MODIFY — visual_signal field threaded through
  recon_strategist.py       # MODIFY — policy denials appended to the digest
  orchestrator.py           # MODIFY — wiring: call new dispatchers, merge
                             #   state, re-run cve_match, build policy gate
  cve_match.py               # unchanged (already reads fp["server"]) — no edit
  roles/report.md           # MODIFY — mention screenshot_path as evidence
arsenal/
  tools.yaml                 # MODIFY — nmap + google-dork entries
  skills/recon-playbook/SKILL.md  # MODIFY — nmap/gowitness/dork checklist sections
dependencies/
  google_dork.py             # NEW — Custom Search API caller
agent/tests/
  test_runner_bridge.py      # NEW
  test_evidence_paths.py     # NEW
  test_fingerprint_merge_service_scan.py  # NEW
  test_recon_dispatch.py     # MODIFY — new dispatcher tests
  test_policy_gate.py        # NEW
  test_triage_visual_signal.py  # NEW
dependencies/tests/
  test_google_dork.py        # NEW
.env.example                 # MODIFY — GOOGLE_CSE_API_KEY / GOOGLE_CSE_ID
```

---

### Task 1: Extend the runner_fn contract with optional extra_args

**Files:**
- Modify: `agent/orchestrator.py:1585-1596` (`_build_runner_fn`)
- Create: `agent/tests/test_runner_bridge.py`

**Interfaces:**
- Produces: `runner_fn(tool: str, target: str, extra_args: list[str] = ())
  -> ToolResult` — every existing 2-arg call site keeps working unchanged;
  new dispatchers (Task 4, Task 6, Task 7) pass a third argument.

`arsenal.runner.run_tool` already accepts `extra_args=()` (confirmed at
`arsenal/runner.py:218`) and threads it into `build_command` (line 34-42,
appended after the templated tokens). The only gap is the lambda
`_build_runner_fn` returns, which drops any argument beyond `(tool,
target)`.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_runner_bridge.py
from amaterasu.agent.orchestrator import _build_runner_fn


def test_runner_fn_forwards_extra_args_to_run_tool_fn():
    calls = []

    def fake_run_tool_fn(tool, target, *, scope_check, exec_fn, egress,
                          allow_bare, auth, extra_args=()):
        calls.append((tool, target, tuple(extra_args)))
        return "ok"

    runner_fn = _build_runner_fn(
        fake_run_tool_fn, scope_check=lambda t: True, exec_fn=None, egress="off")

    result = runner_fn("nmap", "example.com", extra_args=["-p", "80,443"])
    assert result == "ok"
    assert calls == [("nmap", "example.com", ("-p", "80,443"))]


def test_runner_fn_still_works_with_two_positional_args():
    """Every existing recon_dispatch call site uses runner_fn(tool, target) —
    this must keep working unchanged."""
    calls = []

    def fake_run_tool_fn(tool, target, *, scope_check, exec_fn, egress,
                          allow_bare, auth, extra_args=()):
        calls.append((tool, target, tuple(extra_args)))
        return "ok"

    runner_fn = _build_runner_fn(
        fake_run_tool_fn, scope_check=lambda t: True, exec_fn=None, egress="off")

    runner_fn("subfinder", "example.com")
    assert calls == [("subfinder", "example.com", ())]
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_runner_bridge.py -v`
Expected: FAIL — `_build_runner_fn`'s lambda raises `TypeError` on the
`extra_args=` keyword (unexpected keyword argument).

- [ ] **Step 3: Implement**

In `agent/orchestrator.py`, replace `_build_runner_fn`:

```python
def _build_runner_fn(run_tool_fn, *, scope_check, exec_fn, egress: str,
                     allow_bare: bool = False, auth: dict | None = None):
    """The `(tool, target, extra_args=()) -> ToolResult` callable the
    deterministic phases (recon/fingerprint) use. Threads the operator-chosen
    egress tier into every tool call — without it run_tool defaults to
    --egress off and refuses every in-scope target (bare-IP guard), so no
    external tool ever fires. Also threads the (optional) authenticated
    session into every tool call so deterministic phases can hunt as a
    logged-in user. extra_args is optional and backward compatible — every
    existing 2-arg call site (runner_fn(tool, target)) is unaffected; new
    dispatchers (nmap service-scan, gowitness jsonl/xml output paths,
    google-dork) pass it explicitly."""
    def runner_fn(tool, target, extra_args=()):
        return run_tool_fn(
            tool, target, scope_check=scope_check, exec_fn=exec_fn,
            egress=egress, allow_bare=allow_bare, auth=auth,
            extra_args=extra_args)
    return runner_fn
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_runner_bridge.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/orchestrator.py agent/tests/test_runner_bridge.py
git commit -m "feat(agent): thread optional extra_args through runner_fn"
```

---

### Task 2: Host<->container evidence path helper

**Files:**
- Create: `agent/evidence_paths.py`
- Create: `agent/tests/test_evidence_paths.py`

**Interfaces:**
- Produces: `evidence_dir(apex_dir: Path) -> Path` (host-side path, creates
  it), `container_path(host_path: Path) -> str` (the `/workspace/...` path
  the same file is visible at inside the arsenal container).

The compose mount is `${AMATERASU_DIR:-../../..}:/workspace`
(`arsenal/docker/docker-compose.yml:111`) — the parent of the `amaterasu`
checkout is `/workspace` inside the container, matching the same
parent-relative resolution `agent/cve_match.py` already uses for
`CVE_INDEX` (`Path(__file__).resolve().parent.parent`, i.e. this file's
`parent.parent.parent` since `evidence_paths.py` lives one level deeper than
`cve_match.py`... actually both live in `agent/`, so `parent.parent` is the
`amaterasu` package dir; one more `.parent` reaches its parent, the mount
root).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_evidence_paths.py
from pathlib import Path
from amaterasu.agent.evidence_paths import evidence_dir, container_path


def test_evidence_dir_creates_and_returns_apex_evidence_subdir(tmp_path):
    apex_dir = tmp_path / "targets" / "example.com"
    apex_dir.mkdir(parents=True)
    out = evidence_dir(apex_dir)
    assert out == apex_dir / "evidence"
    assert out.is_dir()


def test_container_path_maps_repo_relative_file_under_workspace():
    from amaterasu.agent import evidence_paths as ep
    host_path = ep._REPO_PARENT / "amaterasu" / "targets" / "x" / "evidence" / "h.jsonl"
    assert container_path(host_path) == "/workspace/amaterasu/targets/x/evidence/h.jsonl"
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_evidence_paths.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named
'amaterasu.agent.evidence_paths'`

- [ ] **Step 3: Implement**

```python
# agent/evidence_paths.py
"""Host<->container path mapping for tools that write output files instead
of returning it on stdout (gowitness --write-jsonl, nmap -oX). The arsenal
container mounts the amaterasu checkout's PARENT at /workspace
(arsenal/docker/docker-compose.yml: `${AMATERASU_DIR:-../../..}:/workspace`)
-- the same parent-relative root agent/cve_match.py already resolves for
CVE_INDEX. A file the runner writes under that mount is visible to both the
container (which wrote it) and this host-side Python process (which reads
it back) at the corresponding path, no extra copy step needed."""
from __future__ import annotations

from pathlib import Path

_REPO_PARENT = Path(__file__).resolve().parent.parent.parent


def evidence_dir(apex_dir: Path) -> Path:
    """Host-side per-program evidence directory, created if absent."""
    d = Path(apex_dir) / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    return d


def container_path(host_path: Path) -> str:
    """The /workspace/... path `host_path` (anywhere under the amaterasu
    checkout's parent) is visible at inside the arsenal container."""
    rel = Path(host_path).resolve().relative_to(_REPO_PARENT)
    return "/workspace/" + str(rel)
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_evidence_paths.py -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add agent/evidence_paths.py agent/tests/test_evidence_paths.py
git commit -m "feat(agent): host<->container evidence path helper"
```

---

### Task 3: tools.yaml — nmap + google-dork catalog entries

**Files:**
- Modify: `arsenal/tools.yaml`
- Modify: `agent/tool_playbook.py:69` (remove `"nmap"` from `_KNOWN_ABSENT`)

**Interfaces:**
- Produces: two new catalog entries the dispatch functions in Task 4/6
  reference by name (`"nmap"`, `"google-dork"`).

- [ ] **Step 1: Add the nmap entry** (after the `naabu` entry, same "Probe"
  section, `arsenal/tools.yaml`):

```yaml
  - name: nmap
    category: probe
    engine: kali
    invoke: "nmap -Pn -n -sV -T4 {target}"
    target_arg: target
    scope_required: true
    safety: active
    output: file
    requires_confirmation: false
    when_to_use: "naabu already found open ports beyond 80/443 on this host — nmap adds service name/product/version on top of naabu's bare port list."
    what_for: "Service/product/version strings that feed CVE matching (agent/cve_match.py) and let gowitness auto-detect which discovered ports are HTTP(S) instead of guessing."
    avoid_when: "No naabu results yet, or the port list is empty — this is not a discovery scanner here, naabu already did that. Never run a blind full-range sweep (-p 0-65535) or -A/NSE scripts here — too noisy/ToS-risky for bug-bounty scope; that tier is confirm-gated separately in agent/tool_playbook.py."
```

- [ ] **Step 2: Add the google-dork entry** (new "OSINT / dorking" section,
  after the JS-analysis section):

```yaml
  # ── OSINT / dorking ─────────────────────────────────────────────────────────
  - name: google-dork
    category: osint
    engine: cbb-script
    invoke: "python3 /workspace/amaterasu/dependencies/google_dork.py {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: lines
    requires_confirmation: false
    when_to_use: "Early recon, once the apex is known — run once per program, not per subdomain."
    what_for: "Publicly indexed candidate URLs (exposed panels, docs, backup files, login pages) a live crawl won't surface, via Google Custom Search over a curated dork-query catalog."
    avoid_when: "GOOGLE_CSE_API_KEY/GOOGLE_CSE_ID absent in .env (the script skips itself, logs once, never crashes), or the daily Custom Search free-tier budget (100 queries) for this run is already spent."
```

- [ ] **Step 3: Un-deadify the nmap tables in tool_playbook.py**

In `agent/tool_playbook.py`, change:

```python
_KNOWN_ABSENT = {"gobuster", "wpscan", "x8", "jaeles", "nmap", "chrome"}
```

to:

```python
_KNOWN_ABSENT = {"gobuster", "wpscan", "x8", "jaeles", "chrome"}
```

- [ ] **Step 4: Run the existing drift-guard test**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_tool_playbook.py -v`
Expected: PASS — nmap is now in `arsenal/tools.yaml`, so removing it from
`_KNOWN_ABSENT` doesn't break the "every effectiveness-table tool is either
shipped or in `_KNOWN_ABSENT`" drift guard. If the test file has a different
name, find it first: `grep -rl "_KNOWN_ABSENT" agent/tests/`.

- [ ] **Step 5: Commit**

```bash
git add arsenal/tools.yaml agent/tool_playbook.py
git commit -m "feat(arsenal): add nmap service-scan + google-dork catalog entries"
```

---

### Task 4: nmap service/version enrichment — dispatch + fingerprint merge

**Files:**
- Modify: `agent/recon_dispatch.py`
- Modify: `agent/fingerprint.py`
- Test: `agent/tests/test_recon_dispatch.py`, `agent/tests/test_fingerprint_merge_service_scan.py`

**Interfaces:**
- Consumes: `evidence_paths.evidence_dir`/`container_path` (Task 2),
  extended `runner_fn(tool, target, extra_args=())` (Task 1), `open_ports`
  entries `{"host": str, "port": int}` (existing, from
  `dispatch_port_scan_stages`).
- Produces: `dispatch_service_scan_stages(open_ports: list[dict], *, apex_dir: Path, gate, runner_fn) -> list[dict]`
  returning enriched `{"host", "port", "service", "product", "version"}`
  entries; `fingerprint.merge_service_scan(fp: dict, service_scans: list[dict], host: str) -> dict`
  (pure, returns a new dict — later tasks call both).

- [ ] **Step 1: Write the failing fingerprint-merge test**

```python
# agent/tests/test_fingerprint_merge_service_scan.py
from amaterasu.agent.fingerprint import merge_service_scan


def test_merge_service_scan_adds_versions_and_tech_for_matching_host():
    fp = {"server": {"tech": ["nginx/1.18"], "versions": {"nginx": "1.18"}}}
    scans = [
        {"host": "a.example.com", "port": 8080, "service": "http",
         "product": "jetty", "version": "9.4.31"},
        {"host": "other.example.com", "port": 22, "service": "ssh",
         "product": "openssh", "version": "8.2"},
    ]
    out = merge_service_scan(fp, scans, "a.example.com")
    assert out["server"]["versions"]["jetty"] == "9.4.31"
    assert "jetty" in out["server"]["tech"]
    assert "openssh" not in out["server"]["versions"]  # different host, not merged


def test_merge_service_scan_skips_entries_without_product():
    fp = {"server": {"tech": [], "versions": {}}}
    scans = [{"host": "a.example.com", "port": 21, "service": "ftp",
              "product": "", "version": ""}]
    out = merge_service_scan(fp, scans, "a.example.com")
    assert out["server"]["versions"] == {}


def test_merge_service_scan_never_mutates_input_fp():
    fp = {"server": {"tech": ["x"], "versions": {}}}
    scans = [{"host": "a.example.com", "port": 8080, "service": "http",
              "product": "jetty", "version": "9.4"}]
    merge_service_scan(fp, scans, "a.example.com")
    assert fp["server"]["tech"] == ["x"]   # unchanged
    assert fp["server"]["versions"] == {}  # unchanged
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_fingerprint_merge_service_scan.py -v`
Expected: FAIL — `ImportError: cannot import name 'merge_service_scan'`

- [ ] **Step 3: Implement `merge_service_scan` in `agent/fingerprint.py`**

Add near `_versions` (this is the same dict shape `cve_match._fp_products`
and `flat_tech` already read — merging here, not into a separate structure,
is what makes nmap's output reach the CVE matcher without a new consumer):

```python
def merge_service_scan(fp: dict, service_scans: list[dict], host: str) -> dict:
    """Merge nmap service/product/version entries for `host` into a COPY of
    `fp` — the same server.versions/server.tech shape cve_match._fp_products
    and flat_tech already read, so nmap-discovered non-HTTP services reach
    CVE matching without a separate consumer. Entries with no product are
    skipped (nothing to key a CVE lookup on). Never mutates the input."""
    import copy
    out = copy.deepcopy(fp) if fp else {"server": {"tech": [], "versions": {}}}
    server = out.setdefault("server", {})
    versions = server.setdefault("versions", {})
    tech = server.setdefault("tech", [])
    for entry in service_scans or []:
        if entry.get("host") != host:
            continue
        product = str(entry.get("product") or "").strip().lower()
        if not product:
            continue
        version = str(entry.get("version") or "").strip()
        if version:
            versions[product] = version
        if product not in tech:
            tech.append(product)
    return out
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_fingerprint_merge_service_scan.py -v`
Expected: PASS

- [ ] **Step 5: Write the failing dispatch test**

Add to `agent/tests/test_recon_dispatch.py` (append; reuse the existing
`_Res`/`_AllowAll` fakes already in the file):

```python
def test_dispatch_service_scan_runs_nmap_scoped_to_open_ports(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    open_ports = [{"host": "a.example.com", "port": 8080},
                  {"host": "a.example.com", "port": 22}]
    calls = []
    nmap_xml = (
        '<?xml version="1.0"?><nmaprun>'
        '<host><address addr="1.2.3.4"/>'
        '<ports><port portid="8080"><state state="open"/>'
        '<service name="http" product="Jetty" version="9.4.31"/></port>'
        '<port portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="8.2"/></port>'
        '</ports></host></nmaprun>')

    def runner_fn(tool, target, extra_args=()):
        calls.append((tool, target, tuple(extra_args)))
        return _Res(stdout=nmap_xml)

    result = dispatch_service_scan_stages(
        open_ports, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)

    assert calls[0][0] == "nmap"
    assert "-p" in calls[0][2] and "8080,22" in calls[0][2]
    by_port = {r["port"]: r for r in result}
    assert by_port[8080] == {"host": "a.example.com", "port": 8080,
                             "service": "http", "product": "jetty",
                             "version": "9.4.31"}
    assert by_port[22]["product"] == "openssh"


def test_dispatch_service_scan_ignores_out_of_scope_host(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    class _DenyAll:
        def allows(self, url):
            return False

    open_ports = [{"host": "evil.example.com", "port": 80}]

    def runner_fn(tool, target, extra_args=()):
        raise AssertionError("must never be called for an out-of-scope host")

    result = dispatch_service_scan_stages(
        open_ports, apex_dir=tmp_path, gate=_DenyAll(), runner_fn=runner_fn)
    assert result == []


def test_dispatch_service_scan_handles_malformed_xml(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    open_ports = [{"host": "a.example.com", "port": 80}]

    def runner_fn(tool, target, extra_args=()):
        return _Res(stdout="not xml at all")

    result = dispatch_service_scan_stages(
        open_ports, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == []   # never raises
```

- [ ] **Step 6: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_dispatch.py -k service_scan -v`
Expected: FAIL — `ImportError: cannot import name 'dispatch_service_scan_stages'`

- [ ] **Step 7: Implement `dispatch_service_scan_stages`**

Add to `agent/recon_dispatch.py` (near `dispatch_port_scan_stages`; needs a
new import at the top of the file: `import xml.etree.ElementTree as ET`,
and `from amaterasu.agent.evidence_paths import evidence_dir, container_path`,
and `from pathlib import Path`):

```python
def dispatch_service_scan_stages(open_ports: list[dict], *, apex_dir: Path,
                                 gate, runner_fn) -> list[dict]:
    """Run nmap -sV once per host, scoped to exactly the ports naabu already
    found for that host (never a blind sweep) -oX'd to a shared evidence
    file, parsed into {host, port, service, product, version} entries.
    Fail-soft throughout: an out-of-scope host, a runner exception, or
    unparseable XML yields nothing for that host, never raises."""
    by_host: dict[str, list[int]] = {}
    for p in open_ports or []:
        h = str(p.get("host", "")).strip().lower()
        port = p.get("port")
        if not h or not isinstance(port, int) or not _valid_host(h) or \
                not gate.allows("https://" + h):
            continue
        by_host.setdefault(h, []).append(port)

    ev_dir = evidence_dir(apex_dir)
    out: list[dict] = []
    for host, ports in by_host.items():
        xml_path = ev_dir / f"{host}-nmap.xml"
        ports_csv = ",".join(str(p) for p in sorted(set(ports)))
        try:
            res = runner_fn("nmap", host,
                            extra_args=["-p", ports_csv, "-oX",
                                        container_path(xml_path)])
        except Exception:
            continue
        # The fake runner in tests writes XML straight to stdout; the real
        # arsenal runner writes the file inside the container (visible here
        # via the same mount, see evidence_paths.py) and returns no stdout —
        # prefer the file if it exists, else fall back to stdout so unit
        # tests don't need a real container.
        xml_text = xml_path.read_text(encoding="utf-8") if xml_path.exists() \
            else getattr(res, "stdout", "") or ""
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError:
            continue
        for port_el in root.findall(".//port"):
            state = port_el.find("state")
            if state is None or state.get("state") != "open":
                continue
            portid = port_el.get("portid")
            svc = port_el.find("service")
            if not portid or svc is None:
                continue
            out.append({
                "host": host, "port": int(portid),
                "service": svc.get("name", ""),
                "product": svc.get("product", "").lower(),
                "version": svc.get("version", ""),
            })
    return out
```

- [ ] **Step 8: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_dispatch.py -k service_scan -v`
Expected: PASS

- [ ] **Step 9: Commit**

```bash
git add agent/recon_dispatch.py agent/fingerprint.py \
       agent/tests/test_recon_dispatch.py \
       agent/tests/test_fingerprint_merge_service_scan.py
git commit -m "feat(agent): nmap service/version enrichment scoped to naabu ports"
```

---

### Task 5: Structured gowitness capture — status buckets + screenshot path

**Files:**
- Modify: `arsenal/tools.yaml` (gowitness entry)
- Modify: `agent/recon_dispatch.py` (rewrite `dispatch_screenshot_stages`,
  add `status_buckets`)
- Test: `agent/tests/test_recon_dispatch.py`

**Interfaces:**
- Consumes: `evidence_paths.evidence_dir`/`container_path` (Task 2),
  extended `runner_fn` (Task 1).
- Produces: `dispatch_screenshot_stages(stages, *, apex_dir: Path, gate, runner_fn) -> list[dict]`
  returning `{"host", "status_code", "title", "screenshot_path", "tech"}`
  (breaking change from the old `list[str]` — Task 8 updates the one
  caller); `status_buckets(screenshots: list[dict]) -> dict[str, list[dict]]`
  keyed by `"2xx"/"3xx"/"4xx"/"5xx"/"failed"`.

- [ ] **Step 1: Update the gowitness tools.yaml entry**

Change the existing entry (drop the fixed `--screenshot-path`, the
dispatcher now supplies a per-host jsonl path via `extra_args`):

```yaml
  - name: gowitness
    category: recon
    engine: kali
    invoke: "gowitness scan single --url {target}"
    target_arg: target
    scope_required: true
    safety: passive
    output: file
    requires_confirmation: false
    when_to_use: "On a validated live host to capture a visual snapshot AND structured status/title/tech data — fast triage of what an app actually looks like across dozens of hosts without opening each one."
    what_for: "A JSON-lines record (response_code, title, screenshot path, technologies) per host, bucketed by status class for triage, plus the screenshot file itself as report evidence."
    avoid_when: "Headless browser navigation still resolves DNS/sends a real request to the target — respect the same scope/egress rules as any other live probe."
```

- [ ] **Step 2: Write the failing test**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_dispatch_screenshot_parses_jsonl_into_structured_records(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages

    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target, extra_args=()):
        # simulate gowitness writing its --write-jsonl file
        for tok in extra_args:
            pass
        jsonl_idx = list(extra_args).index("--write-jsonl") + 1
        path = extra_args[jsonl_idx]
        # strip the /workspace/... prefix back to a real tmp path is the
        # dispatcher's job in production; the test writes straight to the
        # host-visible path the dispatcher itself computed and passed in
        # (container_path is deterministic, so re-derive the host path here
        # is unnecessary — the dispatcher re-reads its own ev_dir file).
        return _Res(stdout="")

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    # No file was actually written by the fake runner above (no container) —
    # confirms the "file never appears" path degrades to [] rather than
    # raising.
    assert result == []


def test_dispatch_screenshot_reads_jsonl_file_gowitness_wrote(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages
    import json

    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r"}]
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()

    def runner_fn(tool, target, extra_args=()):
        jsonl_path = tmp_path / "evidence" / "a.example.com.jsonl"
        jsonl_path.write_text(json.dumps({
            "url": "https://a.example.com", "response_code": 200,
            "title": "Welcome", "screenshot": "a.example.com.png",
            "technologies": [{"value": "nginx"}],
        }) + "\n", encoding="utf-8")
        return _Res(stdout="")

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [{
        "host": "a.example.com", "status_code": 200, "title": "Welcome",
        "screenshot_path": str(ev_dir / "a.example.com.png"),
        "tech": ["nginx"],
    }]


def test_status_buckets_groups_by_status_class():
    from amaterasu.agent.recon_dispatch import status_buckets

    screenshots = [
        {"host": "a", "status_code": 200, "title": "", "screenshot_path": "", "tech": []},
        {"host": "b", "status_code": 403, "title": "", "screenshot_path": "", "tech": []},
        {"host": "c", "status_code": 502, "title": "", "screenshot_path": "", "tech": []},
        {"host": "d", "status_code": 0, "title": "", "screenshot_path": "", "tech": []},
    ]
    buckets = status_buckets(screenshots)
    assert [r["host"] for r in buckets["2xx"]] == ["a"]
    assert [r["host"] for r in buckets["4xx"]] == ["b"]
    assert [r["host"] for r in buckets["5xx"]] == ["c"]
    assert [r["host"] for r in buckets["failed"]] == ["d"]
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_dispatch.py -k "screenshot or status_buckets" -v`
Expected: FAIL — old `dispatch_screenshot_stages` signature has no
`apex_dir` kwarg, and `status_buckets` doesn't exist.

- [ ] **Step 4: Implement**

Replace `dispatch_screenshot_stages` in `agent/recon_dispatch.py` (needs
`import json` at the top of the file, already imported for
`dispatch_param_discovery_stages`):

```python
def dispatch_screenshot_stages(stages: list[dict], *, apex_dir: Path, gate,
                               runner_fn) -> list[dict]:
    """Run gowitness per host, --write-jsonl'd to a shared evidence file
    (evidence_paths.py) so the structured record (status/title/screenshot
    path/tech) survives instead of being discarded — the file gowitness's
    own JsonWriter produces (response_code/title/screenshot/technologies,
    upstream pkg/models/models.go), not stdout."""
    ev_dir = evidence_dir(apex_dir)
    out: list[dict] = []
    for stage in stages or []:
        if (stage or {}).get("tool") not in SCREENSHOT_TOOLS:
            continue
        target = stage.get("host")
        if not target:
            continue
        h = target.strip().lower()
        if not _valid_host(h) or not gate.allows("https://" + h):
            continue
        jsonl_path = ev_dir / f"{h}.jsonl"
        try:
            runner_fn("gowitness", target_url(h),
                      extra_args=["--write-jsonl", container_path(jsonl_path)])
        except Exception:
            continue
        if not jsonl_path.exists():
            continue
        for line in jsonl_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            screenshot_name = rec.get("screenshot") or ""
            out.append({
                "host": h,
                "status_code": rec.get("response_code", 0) or 0,
                "title": rec.get("title", "") or "",
                "screenshot_path": str(ev_dir / screenshot_name) if screenshot_name else "",
                "tech": [t.get("value", "") for t in (rec.get("technologies") or [])
                        if isinstance(t, dict) and t.get("value")],
            })
    return out


def status_buckets(screenshots: list[dict]) -> dict[str, list[dict]]:
    """Group screenshot records by HTTP status class — the "categorized
    picture" downstream triage reads instead of re-deriving per host."""
    buckets: dict[str, list[dict]] = {"2xx": [], "3xx": [], "4xx": [], "5xx": [], "failed": []}
    for rec in screenshots or []:
        code = rec.get("status_code", 0) or 0
        if 200 <= code < 300:
            buckets["2xx"].append(rec)
        elif 300 <= code < 400:
            buckets["3xx"].append(rec)
        elif 400 <= code < 500:
            buckets["4xx"].append(rec)
        elif 500 <= code < 600:
            buckets["5xx"].append(rec)
        else:
            buckets["failed"].append(rec)
    return buckets
```

Add the two new imports at the top of `agent/recon_dispatch.py`:

```python
from amaterasu.agent.evidence_paths import evidence_dir, container_path
```

(`from pathlib import Path` and `import json` are needed too — add if not
already present.)

- [ ] **Step 5: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_dispatch.py -k "screenshot or status_buckets" -v`
Expected: PASS

- [ ] **Step 6: Commit**

```bash
git add arsenal/tools.yaml agent/recon_dispatch.py agent/tests/test_recon_dispatch.py
git commit -m "feat(agent): structure gowitness output into status-bucketed screenshots"
```

---

### Task 6: Executable Google dorking

**Files:**
- Create: `dependencies/google_dork.py`
- Create: `dependencies/tests/test_google_dork.py`
- Modify: `agent/recon_dispatch.py` (`dispatch_dork_stages`)
- Modify: `.env.example`

**Interfaces:**
- Produces: `dependencies/google_dork.py` CLI — `python3 google_dork.py
  <apex>` prints one URL per line to stdout (same `output: lines` contract
  every other arsenal tool uses), reads `GOOGLE_CSE_API_KEY`/
  `GOOGLE_CSE_ID` from the environment, budget-capped at 10 queries/run
  (configurable via `GOOGLE_DORK_QUERY_BUDGET` env var, default 10 — well
  under the 100/day free tier so a handful of runs/day never exhausts it).
- `dispatch_dork_stages(apex_host: str, *, gate, runner_fn) -> list[dict]`
  returns surface entries in the exact shape
  `dispatch_content_discovery_stages` already produces (`{"url", "host",
  "param", "vuln_class", "impact_tier", "rank_boost", "method", "resource",
  "case", "source"}`) so `sd.add_surface(...)` (Task 8) needs no new code
  path.

- [ ] **Step 1: Merge the query catalog**

Create `dependencies/dork_queries.txt` (one templated query per line, `{}`
is replaced with the apex) by combining
`arsenal/skills/google-dorks-catalog/SKILL.md`'s queries with the
`chr3st5an/Google-Dorking` cheat sheet's, deduplicated. A minimal
starter set (extend from both sources, keep each line a valid Google query
template):

```
site:{} filetype:pdf
site:{} filetype:sql
site:{} filetype:log
site:{} inurl:admin
site:{} inurl:login
site:{} inurl:backup
site:{} intitle:"index of"
site:{} ext:env
site:{} inurl:wp-admin
site:{} inurl:api/v1
```

- [ ] **Step 2: Write the failing test**

```python
# dependencies/tests/test_google_dork.py
import json
from unittest.mock import patch, MagicMock

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import google_dork


def test_run_dork_skips_when_keys_absent(monkeypatch, capsys):
    monkeypatch.delenv("GOOGLE_CSE_API_KEY", raising=False)
    monkeypatch.delenv("GOOGLE_CSE_ID", raising=False)
    google_dork.main(["example.com"])
    out = capsys.readouterr().out
    assert out == ""   # skip, never crash


def test_run_dork_caps_query_budget(monkeypatch):
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cx")
    monkeypatch.setenv("GOOGLE_DORK_QUERY_BUDGET", "2")
    queries_run = []

    def fake_search(query, api_key, cx):
        queries_run.append(query)
        return []

    with patch.object(google_dork, "_cse_search", side_effect=fake_search):
        google_dork.main(["example.com"])
    assert len(queries_run) == 2


def test_run_dork_prints_result_urls(monkeypatch, capsys):
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cx")
    monkeypatch.setenv("GOOGLE_DORK_QUERY_BUDGET", "1")

    def fake_search(query, api_key, cx):
        return ["https://example.com/backup.sql"]

    with patch.object(google_dork, "_cse_search", side_effect=fake_search):
        google_dork.main(["example.com"])
    out = capsys.readouterr().out
    assert "https://example.com/backup.sql" in out


def test_run_dork_dedupes_urls_across_queries(monkeypatch, capsys):
    monkeypatch.setenv("GOOGLE_CSE_API_KEY", "k")
    monkeypatch.setenv("GOOGLE_CSE_ID", "cx")
    monkeypatch.setenv("GOOGLE_DORK_QUERY_BUDGET", "2")

    def fake_search(query, api_key, cx):
        return ["https://example.com/dup"]

    with patch.object(google_dork, "_cse_search", side_effect=fake_search):
        google_dork.main(["example.com"])
    out = capsys.readouterr().out.splitlines()
    assert out == ["https://example.com/dup"]   # printed once, not twice
```

- [ ] **Step 3: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest dependencies/tests/test_google_dork.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'google_dork'`

- [ ] **Step 4: Implement `dependencies/google_dork.py`**

```python
#!/usr/bin/env python3
"""Executable Google dorking over the Custom Search JSON API. Replaces the
arsenal/skills/google-dorks-catalog skill's text-only queries with a real,
budget-capped, scope-templated search — never scrapes Google directly (ToS-
fragile, CAPTCHA-prone through the rotating egress proxy)."""
from __future__ import annotations

import os
import sys
import urllib.parse
import urllib.request
import json
from pathlib import Path

_QUERIES_FILE = Path(__file__).resolve().parent / "dork_queries.txt"
_CSE_ENDPOINT = "https://www.googleapis.com/customsearch/v1"
_DEFAULT_BUDGET = 10


def _load_queries(apex: str) -> list[str]:
    if not _QUERIES_FILE.exists():
        return []
    templates = [ln.strip() for ln in _QUERIES_FILE.read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.startswith("#")]
    return [t.format(apex) for t in templates]


def _cse_search(query: str, api_key: str, cx: str) -> list[str]:
    """One Custom Search call -> result URLs. Any HTTP/parse failure yields
    [] (fail-soft — one bad query never aborts the run)."""
    params = urllib.parse.urlencode({"key": api_key, "cx": cx, "q": query})
    url = f"{_CSE_ENDPOINT}?{params}"
    try:
        with urllib.request.urlopen(url, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception:
        return []
    items = data.get("items") or []
    return [it["link"] for it in items if isinstance(it, dict) and it.get("link")]


def main(argv: list[str]) -> None:
    if not argv:
        return
    apex = argv[0]
    api_key = os.environ.get("GOOGLE_CSE_API_KEY", "")
    cx = os.environ.get("GOOGLE_CSE_ID", "")
    if not api_key or not cx:
        return   # fail closed, silent — .env-optional pattern (see DEEPSEEK_API_KEY)
    budget = int(os.environ.get("GOOGLE_DORK_QUERY_BUDGET", _DEFAULT_BUDGET))
    queries = _load_queries(apex)[:budget]

    seen: set[str] = set()
    for q in queries:
        for url in _cse_search(q, api_key, cx):
            if url not in seen:
                seen.add(url)
                print(url)


if __name__ == "__main__":
    main(sys.argv[1:])
```

- [ ] **Step 5: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest dependencies/tests/test_google_dork.py -v`
Expected: PASS

- [ ] **Step 6: Write the failing dispatch test**

Append to `agent/tests/test_recon_dispatch.py`:

```python
def test_dispatch_dork_stages_wraps_urls_as_surface_entries():
    from amaterasu.agent.recon_dispatch import dispatch_dork_stages

    def runner_fn(tool, target, extra_args=()):
        assert tool == "google-dork"
        return _Res(stdout="https://example.com/backup.sql\nhttps://example.com/admin\n")

    result = dispatch_dork_stages("example.com", gate=_AllowAll(), runner_fn=runner_fn)
    urls = {e["url"] for e in result}
    assert urls == {"https://example.com/backup.sql", "https://example.com/admin"}
    assert all(e["source"] == "google-dork" for e in result)


def test_dispatch_dork_stages_scope_filters_results():
    from amaterasu.agent.recon_dispatch import dispatch_dork_stages

    class _OnlyExample:
        def allows(self, url):
            return "example.com" in url

    def runner_fn(tool, target, extra_args=()):
        return _Res(stdout="https://example.com/ok\nhttps://evil.com/no\n")

    result = dispatch_dork_stages("example.com", gate=_OnlyExample(), runner_fn=runner_fn)
    assert [e["url"] for e in result] == ["https://example.com/ok"]
```

- [ ] **Step 7: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_dispatch.py -k dork -v`
Expected: FAIL — `ImportError: cannot import name 'dispatch_dork_stages'`

- [ ] **Step 8: Implement `dispatch_dork_stages`**

Add to `agent/recon_dispatch.py` (reuses `url_to_endpoint`/
`endpoint_vuln_classes`, already imported at the top of the file for
`dispatch_content_discovery_stages`):

```python
def dispatch_dork_stages(apex_host: str, *, gate, runner_fn) -> list[dict]:
    """Run google-dork once for the apex, scope-filter and wrap results into
    the exact surface-entry shape dispatch_content_discovery_stages already
    produces — reuses the existing surface -> endpoint_matrix -> suspected
    consumer chain, no new consumer needed."""
    try:
        res = runner_fn("google-dork", apex_host)
    except Exception:
        return []
    stdout = getattr(res, "stdout", "") or ""
    out: list[dict] = []
    seen: set[str] = set()
    for u in _scope_lines(stdout, gate.allows):
        if u in seen:
            continue
        seen.add(u)
        try:
            ep = url_to_endpoint(u)
            for cls, param, tier, rank in endpoint_vuln_classes(ep):
                out.append({"url": u, "host": apex_host, "param": param,
                            "vuln_class": cls, "impact_tier": tier,
                            "rank_boost": rank, "method": "GET",
                            "resource": ep.get("path", ""),
                            "case": "recon-endpoint", "source": "google-dork"})
        except Exception:
            continue
    return out
```

This needs `_scope_lines` imported — it's already imported at the top of
`agent/recon_dispatch.py` (`from amaterasu.agent.fingerprint import
_ffuf_urls, _scope_lines`).

- [ ] **Step 9: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_recon_dispatch.py -k dork -v`
Expected: PASS

- [ ] **Step 10: Add `.env.example` entries**

```bash
# Google Custom Search API (powers the google-dork arsenal tool). Free tier:
# 100 queries/day. Console: https://developers.google.com/custom-search/v1/overview
# GOOGLE_CSE_API_KEY=your-api-key
# GOOGLE_CSE_ID=your-search-engine-id
# GOOGLE_DORK_QUERY_BUDGET=10
```

- [ ] **Step 11: Commit**

```bash
git add dependencies/google_dork.py dependencies/dork_queries.txt \
       dependencies/tests/test_google_dork.py agent/recon_dispatch.py \
       agent/tests/test_recon_dispatch.py .env.example
git commit -m "feat(dependencies): executable Google dorking via Custom Search API"
```

---

### Task 7: Policy gate — Rules-of-Engagement enforcement

**Files:**
- Create: `agent/policy_gate.py`
- Create: `agent/tests/test_policy_gate.py`

**Interfaces:**
- Produces: `PolicyGate.from_roe_text(roe_text: str, *, provider, model=MODEL_CHEAP) -> PolicyGate`
  (one LLM call, cacheable by the caller), `PolicyGate(deny_tools: set[str], deny_categories: set[str])`,
  `.allows_tool(tool_name: str, category: str = "") -> bool` (fail-open).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_policy_gate.py
from amaterasu.agent.policy_gate import PolicyGate


def test_allows_tool_is_fail_open_when_nothing_denied():
    gate = PolicyGate(deny_tools=set(), deny_categories=set())
    assert gate.allows_tool("nmap", "probe") is True


def test_allows_tool_denies_explicit_tool_name():
    gate = PolicyGate(deny_tools={"nmap"}, deny_categories=set())
    assert gate.allows_tool("nmap", "probe") is False
    assert gate.allows_tool("naabu", "probe") is True


def test_allows_tool_denies_by_category():
    gate = PolicyGate(deny_tools=set(), deny_categories={"probe"})
    assert gate.allows_tool("nmap", "probe") is False
    assert gate.allows_tool("nmap", "osint") is True


def test_from_reply_parses_structured_extraction():
    reply = {"deny_tools": ["nmap"], "deny_categories": ["osint"]}
    gate = PolicyGate.from_reply(reply)
    assert gate.deny_tools == {"nmap"}
    assert gate.deny_categories == {"osint"}


def test_from_reply_fails_open_on_malformed_reply():
    gate = PolicyGate.from_reply("not a dict")
    assert gate.deny_tools == set()
    assert gate.deny_categories == set()
    assert gate.allows_tool("nmap", "probe") is True


def test_from_reply_fails_open_on_none():
    gate = PolicyGate.from_reply(None)
    assert gate.allows_tool("anything", "any") is True
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_policy_gate.py -v`
Expected: FAIL — `ModuleNotFoundError: No module named 'amaterasu.agent.policy_gate'`

- [ ] **Step 3: Implement**

```python
# agent/policy_gate.py
"""Program Rules-of-Engagement enforcement, layered on top of (never a
replacement for) the fail-closed host scope_gate.py. A program's ROE
(00-scope.md "Regras de Engajamento" table, free text) can explicitly ban a
technique amaterasu would otherwise happily run — this gate makes that
denial machine-enforced instead of relying on a human reading the file.

Fail-OPEN by design: silence in the ROE means allowed. This is a denylist,
not a permission system — a program that says nothing about port scanning
is not thereby forbidding it."""
from __future__ import annotations

from dataclasses import dataclass, field

from amaterasu.agent.config import MODEL_CHEAP
from amaterasu.agent.dispatch import run_agent as _default_run_agent


@dataclass
class PolicyGate:
    deny_tools: set[str] = field(default_factory=set)
    deny_categories: set[str] = field(default_factory=set)

    def allows_tool(self, tool_name: str, category: str = "") -> bool:
        if tool_name in self.deny_tools:
            return False
        if category and category in self.deny_categories:
            return False
        return True

    @classmethod
    def from_reply(cls, data) -> "PolicyGate":
        """Fail-open on any malformed shape — never let a parse failure
        block otherwise-allowed tools."""
        if not isinstance(data, dict):
            return cls()
        deny_tools = data.get("deny_tools")
        deny_categories = data.get("deny_categories")
        return cls(
            deny_tools=set(deny_tools) if isinstance(deny_tools, list) else set(),
            deny_categories=set(deny_categories) if isinstance(deny_categories, list) else set(),
        )

    @classmethod
    def from_roe_text(cls, roe_text: str, *, provider, in_scope: list[str],
                      model: str = MODEL_CHEAP,
                      run_agent_fn=_default_run_agent) -> "PolicyGate":
        """One cheap structured-extraction LLM call turning ROE prose into a
        deny-list. Any provider/parse failure degrades to an empty (fully
        permissive) gate — the caller (orchestrator) is expected to cache the
        result so this runs once per program, not once per tool call."""
        if not (roe_text or "").strip():
            return cls()
        body = (
            "Extract tool/technique restrictions from this bug-bounty "
            "program's Rules of Engagement. Return ONLY a JSON object "
            '{"deny_tools": [str], "deny_categories": [str]} — tool names '
            "and categories from the arsenal catalog "
            "(e.g. tool 'nmap'/'naabu'/'google-dork'; category "
            "'probe'/'osint'/'fuzz'/'vuln-scan'). List a tool/category ONLY "
            "if the ROE text explicitly forbids it (e.g. 'no port "
            "scanning', 'no automated dorking'). If nothing is explicitly "
            "forbidden, return empty lists.\n\n"
            f"ROE TEXT:\n{roe_text}"
        )
        try:
            res = run_agent_fn("policy_gate", body, in_scope, provider=provider,
                               model=model, tools_on=False)
            return cls.from_reply(res.get("data") if isinstance(res, dict) else None)
        except Exception as exc:
            print(f"policy_gate: ROE extraction failed ({exc}) — fail-open, no tools denied")
            return cls()
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cd amaterasu && python3 -m pytest agent/tests/test_policy_gate.py -v`
Expected: PASS

- [ ] **Step 5: Add the `policy_gate` role persona**

Create `agent/roles/policy_gate.md` (a short, structured-output-only
persona, same minimal shape as other one-shot extraction roles):

```markdown
# Policy Gate — ROE Restriction Extraction

You read a bug-bounty program's Rules-of-Engagement text and extract
explicit tool/technique restrictions as structured JSON. You make NO
judgment calls beyond what the text explicitly says — silence about a
technique means it is allowed, not forbidden.

Return ONLY a JSON object: `{"deny_tools": [str], "deny_categories": [str]}`.

- `deny_tools`: exact arsenal tool names explicitly forbidden (e.g. the ROE
  says "no nmap" or "no port scanning tools" -> `["nmap", "naabu"]`).
- `deny_categories`: arsenal categories explicitly forbidden (e.g. "no
  automated OSINT/dorking" -> `["osint"]`).
- Empty lists if the ROE text says nothing about tool/technique
  restrictions (the common case — most programs only restrict scope/hosts,
  which is handled elsewhere, not by you).
```

- [ ] **Step 6: Commit**

```bash
git add agent/policy_gate.py agent/tests/test_policy_gate.py agent/roles/policy_gate.md
git commit -m "feat(agent): policy gate — ROE-driven tool denylist, fail-open"
```

---

### Task 8: Orchestrator wiring — the part that makes all of the above real

**Files:**
- Modify: `agent/orchestrator.py:860-906` (recon-dispatch block)
- Modify: `agent/triage.py`
- Modify: `agent/recon_strategist.py`
- Modify: `agent/roles/report.md`
- Modify: `arsenal/skills/recon-playbook/SKILL.md`

**Interfaces:**
- Consumes: everything from Tasks 1-7.
- Produces: `sd.state["screenshots"]`, `sd.state["open_ports"][].service/product/version`,
  `sd.state["context_cves"]` (re-computed), `apex.state["policy"]`
  (`{"deny_tools": [...], "deny_categories": [...], "roe_hash": str}`),
  `visual_signal` field on triage batch items.

This task has no isolated unit test of its own beyond what Tasks 1-7
already cover — it's wiring existing, individually-tested pieces together.
Verification is the manual smoke test in Step 6 (per the spec's Testing
section: recon-quality isn't scored by the eval harness).

- [ ] **Step 1: Build the PolicyGate once per apex, before the triage loop**

In `agent/orchestrator.py`, near where `recon_strategist` is constructed
(around line 790-798), add:

```python
        policy_gate = None
        roe_text = apex.state.get("roe_text", "")   # populated by the scope-load step; see note below
        if roe_text and not mock:
            from amaterasu.agent.policy_gate import PolicyGate
            cached = apex.state.get("policy")
            import hashlib
            roe_hash = hashlib.sha256(roe_text.encode("utf-8")).hexdigest()
            if cached and cached.get("roe_hash") == roe_hash:
                policy_gate = PolicyGate(deny_tools=set(cached.get("deny_tools", [])),
                                         deny_categories=set(cached.get("deny_categories", [])))
            else:
                policy_gate = PolicyGate.from_roe_text(
                    roe_text, provider=provider, in_scope=in_scope)
                apex.state["policy"] = {
                    "deny_tools": sorted(policy_gate.deny_tools),
                    "deny_categories": sorted(policy_gate.deny_categories),
                    "roe_hash": roe_hash}
                apex.save()
        if policy_gate is None:
            from amaterasu.agent.policy_gate import PolicyGate as _PG
            policy_gate = _PG()   # fail-open default when no ROE text is available
```

Note: `apex.state["roe_text"]` does not exist yet — find where `00-scope.md`
is currently read into the run (grep `context_text\b.*=.*read_text\|scope.md`
in `agent/orchestrator.py`) and extract the "Regras de Engajamento" section's
raw text alongside whatever's already loaded there. If no such extraction
point exists, add a small `_extract_roe_section(scope_md_text: str) -> str`
helper (split on the `## Regras de Engajamento` heading, return that
section's text, `""` if the heading is absent) next to wherever
`context_text` is built, and set `apex.state["roe_text"]` from it once at
run start.

- [ ] **Step 2: Wire `dispatch_service_scan_stages` + re-run `cve_match`**

In the recon-dispatch block (`agent/orchestrator.py:881-893`), after the
existing `dispatch_port_scan_stages` call and its `state["open_ports"]`
update, add (still inside the `if theory and theory.stages:` block, same
indentation as the surrounding calls):

```python
                        if added and policy_gate.allows_tool("nmap", "probe"):
                            from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages
                            from amaterasu.agent.fingerprint import merge_service_scan
                            service_scans = dispatch_service_scan_stages(
                                sd.state.get("open_ports", []),
                                apex_dir=apex.dir, gate=gate, runner_fn=runner_fn)
                            if service_scans:
                                by_key = {(p["host"], p["port"]): p for p in service_scans}
                                for p in sd.state.get("open_ports", []):
                                    enriched = by_key.get((p["host"], p["port"]))
                                    if enriched:
                                        p.update({k: v for k, v in enriched.items()
                                                 if k not in ("host", "port")})
                                fp = sd.state.get("fingerprint", {})
                                fp = merge_service_scan(fp, service_scans, sub["host"])
                                sd.state["fingerprint"] = fp
                                sd.state["context_cves"] = cve_match_mod.match_cves(fp)
                                sd.save()
                                elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                          detail={"service_scans": len(service_scans)})
                        elif added:
                            elog.emit("policy_deny", host=sub["host"], phase="triage",
                                      detail={"tool": "nmap", "category": "probe"})
```

- [ ] **Step 3: Wire structured screenshots + status buckets**

Replace the existing screenshot block
(`agent/orchestrator.py:894-899`):

```python
                        if policy_gate.allows_tool("gowitness", "recon"):
                            from amaterasu.agent.recon_dispatch import (
                                dispatch_screenshot_stages, status_buckets)
                            screenshots = dispatch_screenshot_stages(
                                theory.stages, apex_dir=apex.dir, gate=gate,
                                runner_fn=runner_fn)
                            if screenshots:
                                sd.state.setdefault("screenshots", []).extend(screenshots)
                                sd.save()
                                elog.emit("recon_dispatch", host=sub["host"], phase="triage",
                                          detail={"screenshots": len(screenshots),
                                                  "buckets": {k: len(v) for k, v in
                                                             status_buckets(screenshots).items()}})
                        else:
                            elog.emit("policy_deny", host=sub["host"], phase="triage",
                                      detail={"tool": "gowitness", "category": "recon"})
```

- [ ] **Step 4: Wire google-dork (apex-level, run once, not per-subdomain)**

Near the top of the triage loop, outside the per-subdomain loop (run once
for `apex.host`, guard with a run-scoped flag so a resumed run doesn't
re-spend the query budget):

```python
        if not apex.state.get("dork_ran") and policy_gate.allows_tool("google-dork", "osint"):
            from amaterasu.agent.recon_dispatch import dispatch_dork_stages
            dork_surface = dispatch_dork_stages(apex.host, gate=gate, runner_fn=runner_fn)
            if dork_surface:
                apex.subdomain(apex.host).add_surface(dork_surface)
            apex.state["dork_ran"] = True
            apex.save()
            elog.emit("recon_dispatch", host=apex.host, phase="triage",
                      detail={"dork_surface": len(dork_surface)})
        elif not apex.state.get("dork_ran"):
            elog.emit("policy_deny", host=apex.host, phase="triage",
                      detail={"tool": "google-dork", "category": "osint"})
            apex.state["dork_ran"] = True
            apex.save()
```

(Exact placement: find the `for sub in apex.state["subdomains"]:` loop that
contains the `recon_strategist`/`dispatch_*_stages` block and insert this
just before that loop starts, using `apex.host`/`apex.state`/`apex.subdomain`
— match whatever accessor names `Apex` actually exposes in
`agent/blackboard.py`, e.g. it may be `apex.apex_host` rather than
`apex.host`; check before writing.)

- [ ] **Step 5: Thread `visual_signal` into triage batch items + policy denials into the Strategist digest**

In `agent/triage.py`:
- Add `visual_signal: str = ""` handling to `_host_block` (mirror the
  existing `cve_leads` pattern at lines 115-119):

```python
    if visual_signal:
        lines.append(
            "VISUAL/STATUS SIGNAL (gowitness — status class, title, tech; "
            "a 5xx/403-heavy host suggests WAF/erroring, a clean 2xx "
            "suggests fully live app surface):\n" + visual_signal
        )
```

  Update `_host_block`'s signature to accept `visual_signal: str = ""` as
  its last parameter, update the one call site in `_batch_body` to pass
  `item.get("visual_signal", "")`, and update `_batch_body`'s own
  docstring/type comment for `hosts` to mention the new optional key.
- In `agent/orchestrator.py`, where `batch_items.append({...})` is built
  (line 826), add a `visual_signal` key summarizing `sd.state.get("screenshots", [])`
  for that host — a small helper in `agent/recon_dispatch.py`:

```python
def visual_signal_summary(screenshots: list[dict], host: str) -> str:
    """One-line-per-record summary of a host's gowitness captures, for the
    triage prompt (status_buckets() is for programmatic grouping; this is
    for the LLM to read)."""
    hits = [s for s in (screenshots or []) if s.get("host") == host]
    if not hits:
        return ""
    return "\n".join(f"- status {s['status_code']}, title \"{s['title']}\", "
                     f"tech: {', '.join(s['tech']) or 'n/a'}" for s in hits)
```

  and in `orchestrator.py`:
  `"visual_signal": visual_signal_summary(sd.state.get("screenshots", []), sub["host"])`.

In `agent/recon_strategist.py`, thread policy denials into the digest so
the Strategist stops re-suggesting a denied tool — `recon_strategist_body`
gains a `policy_denials: list[str]` parameter, rendered as one more line
before "Ground your choice...":

```python
        f"POLICY-DENIED (never suggest these — this program's ROE forbids "
        f"them): {', '.join(policy_denials) if policy_denials else '(none)'}\n\n"
```

`ReconStrategist.suggest` gains a `policy_denials: list[str] = None`
parameter, passed through to `recon_strategist_body`; the orchestrator's
`recon_strategist.suggest(...)` call passes
`policy_denials=sorted(policy_gate.deny_tools | policy_gate.deny_categories)`.

- [ ] **Step 6: Wire screenshot_path into the report phase**

In `agent/roles/report.md`, add a short paragraph (matching the file's
existing structure — read it first to match tone/section placement):

```markdown
## Visual Evidence

Each host's `screenshots` state (if present) lists gowitness captures —
`screenshot_path` points to a PNG on disk. When writing up a confirmed
finding on a host that has a screenshot, reference it as supporting visual
evidence (e.g. "see attached screenshot showing the exposed admin panel at
the time of testing") — don't re-describe what a screenshot already shows
in prose.
```

Find where the report phase assembles the context it hands the LLM
(`grep -n "report" agent/orchestrator.py` for the phase block) and confirm
`sd.state.get("screenshots", [])` is reachable from whatever dict/string is
already passed in; if the report phase currently only receives confirmed
findings + fingerprint, add `screenshots` to that payload the same way
`fingerprint` is already included.

- [ ] **Step 7: Extend the recon-playbook skill (what the Strategist is grounded in)**

In `arsenal/skills/recon-playbook/SKILL.md`, extend the existing "### Port
& Service Scan" section (after the `naabu -host TARGET -silent` block) with:

```markdown
Once naabu has open ports, get service/version detail on exactly those
ports (never a blind full-range sweep — noisy, ToS-risky):

```bash
nmap -Pn -n -sV -T4 -p PORT1,PORT2,... TARGET
```

Non-HTTP service versions (databases, admin services) feed the CVE
matcher directly — this is often how a forgotten internal service's known
CVE gets found instead of missed.
```

Add a new section after "### Content Discovery (beyond JS mining)":

```markdown
### Screenshot Triage

Once a batch of hosts is live, capture a structured visual snapshot of
each — cheaper than opening every host by hand, and status/title/tech
data from the same pass tells triage which hosts are actually worth
attention before any manual look:

```bash
gowitness scan single --url TARGET --write-jsonl OUTPUT.jsonl
```

A host bucketed 5xx/403 across a whole subdomain sweep is a strong WAF/
dev-environment signal; a clean 2xx sweep with distinct titles means real,
differentiated app surface worth triaging host-by-host.
```

Add a new section after "### Vulnerability Baseline":

```markdown
### Google Dorking (once per program, not per host)

Publicly indexed content a live crawl never touches — exposed backups,
admin panels, leaked docs:

```bash
google-dork APEX_DOMAIN
```

Run this once against the apex early in recon, not per-subdomain — it's
budget-capped (Custom Search free tier) and scoped by `site:APEX_DOMAIN`
in every query, so results are in-scope by construction.
```

- [ ] **Step 8: Manual smoke test (acceptance bar per the spec)**

Run against a real, already-configured program (`--mock` skips all real
tool calls, so this step needs a live target):

```bash
cd /home/lucas/projects/bug-bounty
python3 -m amaterasu.agent.orchestrator <a-configured-apex> \
    --scope <program-dir> --phases recon,fingerprint,triage
```

Check afterward (`targets/<apex>/<subdomain>/state.json` for a host with
open non-web ports, and `targets/<apex>/events.jsonl`):
1. `open_ports[].service`/`product`/`version` populated for at least one
   host with a non-80/443 port.
2. `context_cves` for that host reflects the nmap-derived product (grew or
   changed versus a run before this plan, if comparable).
3. `screenshots[]` non-empty, `status_code`/`title`/`screenshot_path`
   populated (check the PNG file exists at `screenshot_path`).
4. `targets/<apex>/evidence/` contains the `.jsonl`/`-nmap.xml` files.
5. If the program's `00-scope.md` ROE mentions a restriction (or
   temporarily edit one to test), `events.jsonl` contains a `policy_deny`
   event and the corresponding tool's data is absent for that run.

- [ ] **Step 9: Run the full test suite**

Run: `cd amaterasu && python3 -m pytest agent/tests dependencies/tests -v`
Expected: PASS (all tests from Tasks 1-8)

- [ ] **Step 10: Commit**

```bash
git add agent/orchestrator.py agent/triage.py agent/recon_strategist.py \
       agent/recon_dispatch.py agent/roles/report.md \
       arsenal/skills/recon-playbook/SKILL.md
git commit -m "feat(agent): wire nmap/gowitness/dork/policy-gate into the triage recon-dispatch flow"
```

---

## Self-Review Notes (spec coverage)

- Component 1 (screenshots) — Task 5 (capture) + Task 8 Step 3/5/6
  (triage `visual_signal` + report evidence). Covered.
- Component 2 (nmap) — Task 3 (catalog) + Task 4 (dispatch/merge) + Task 8
  Step 2 (wiring + `cve_match` re-run). Covered.
- Component 3 (google-dork) — Task 6 (tool + dispatch) + Task 8 Step 4
  (wiring, reuses existing surface consumer). Covered.
- Component 4 (policy gate) — Task 7 (gate) + Task 8 Step 1 (build/cache)
  + Steps 2-4 (checked before every new dispatch) + Step 5 (Strategist
  digest visibility). Covered.
- "Definition of done" checklist from the spec maps 1:1 onto Task 8 Step 8's
  manual smoke-test checklist.
- Agent-facing documentation (spec's dedicated section) — Task 3 Steps 1-2
  (`when_to_use`/`what_for`/`avoid_when`) + Task 8 Step 7 (recon-playbook
  skill, what the Strategist is actually grounded in).
