# Plan — fix MCP import rooting (python MCP servers unreachable when cwd ≠ import root)

## The bug, observed

Every python MCP server in `agent/mcp/amaterasu-mcp.json` is spawned as
`python3 -m amaterasu.<...>`. That resolves only when the process' cwd is the
**import root** — the PARENT of this repo (package rooting, CLAUDE.md). Claude Code
launches MCP servers with cwd = the workspace (the repo itself, or an arbitrary
directory for an installed plugin), so all seven python servers die at startup:

```
$ cd amaterasu && python3 -m amaterasu.agent.mcp.arsenal_mcp_server
ModuleNotFoundError: No module named 'amaterasu'
$ PYTHONPATH=<parent> python3 -c "import amaterasu.agent.mcp.arsenal_mcp_server as m; print(len(m.EXPOSED))"
18
```

Observed live in an interactive Claude Code session rooted at the repo, 2026-10-24:
`arsenal`, `rag`, `memory`, `replay`, `burp`, `hackerone`, `capabilities` all
reported `CONNECTION_CLOSED`. `mcp__arsenal__*` is therefore unreachable from any
Claude Code session whose cwd is not the import root — the entire curated 18-tool
`EXPOSED` table, every one of which `_tool_allowed()` says is REACHABLE. This is the
reachability-vs-registration failure class from CLAUDE.md's wiring checklist, one
layer lower: the tool is allowlisted AND registered, and the *server* never starts.

**Second, independent defect found while diagnosing it:** `mcp_bridge._build()`
builds `argv` from `cfg["command"] + cfg["args"]` and resolves `${VAR}` in those
tokens only. It never reads `cfg["env"]`. So the registry's existing `env` blocks —
`cve`'s `NVD_API_KEY` and `chrome`'s `CHROME_DEVTOOLS_MCP_NO_UPDATE_CHECKS` — are
silently dead on the DeepSeek bridge path (the default provider's path). Any fix
that expresses rooting as a registry `env` entry must fix this too, or it works
under Claude Code and silently does nothing under the bridge.

## Constraint that shapes the whole fix

CLAUDE.md: the import root "is resolved **relatively** — never via a hardcoded
path — so a clone works anywhere." So the tracked registry may NOT carry an absolute
path. The approach: the registry references `${AMATERASU_IMPORT_ROOT}`, which every
spawn site computes **from `__file__`** and exports; the one place an absolute path
may be materialized is `plugin/assemble.py`'s generated `.mcp.json`, because an
installed plugin is launched by Claude Code from an unknown cwd with no chance to
export anything first.

## Non-goals

- Do not change which tools are in `EXPOSED` or in `provider.DEFAULT_ALLOWED`.
- Do not change any server's own module code.
- Do not make the repo importable by installing it (no `pip install -e`); the
  relative-parent rooting is the project's stated design.

---

## Task 1 — `agent/mcp/rooting.py`: compute and export the import root, relatively

**Files:** `agent/mcp/rooting.py`, `agent/tests/test_mcp_rooting.py`

**Interfaces: Produces**
- `import_root() -> pathlib.Path` — the directory that must be on `sys.path` for
  `import amaterasu` to work, derived **only** from `Path(__file__).resolve()`
  (this file is `<root>/amaterasu/agent/mcp/rooting.py`, so the root is
  `parents[3]`). No cwd, no env, no hardcoded path.
- `ensure_import_root_env(environ) -> dict` — returns a NEW dict (does not mutate
  the argument) equal to `environ` plus:
  - `AMATERASU_IMPORT_ROOT` = `str(import_root())`
  - `PYTHONPATH` = import root **prepended** to any existing `PYTHONPATH`, joined
    with `os.pathsep`, with no duplicate entry if it is already first.
  Idempotent: applying it twice yields the same dict.

**Steps**
1. Write the test first. Required cases, each of which must FAIL without the module:
   - `import_root() / "amaterasu" / "agent" / "mcp" / "rooting.py"` exists — i.e.
     the computed root really does contain this package.
   - `import_root()` is unchanged after `os.chdir(tempdir)` — the whole point.
   - `ensure_import_root_env({})` sets both keys; `PYTHONPATH` == the root.
   - `ensure_import_root_env({"PYTHONPATH": "/x"})` == `"<root>:/x"` (root first,
     existing entry preserved, `os.pathsep` not a literal `:`).
   - applying it to its own output is a no-op (no doubled root, no doubled sep).
   - the input mapping is NOT mutated.
2. Implement. Keep it dependency-free — it is imported by spawn paths that run
   before anything else is wired.

**Verify:** `python3 -m pytest agent/tests/test_mcp_rooting.py -q`, then the wider
suite for no regression.

---

## Task 2 — `mcp_bridge`: honor the registry's `env` block, and root every spawn

**Files:** `agent/deepseek/mcp_bridge.py`, `agent/tests/test_mcp_bridge_env.py`

**Interfaces: Consumes** `agent.mcp.rooting.ensure_import_root_env` (Task 1).
**needs: [1]**

**Steps**
1. Test first, with an injected `spawn` (the existing seam — `McpBridge(registry,
   env=…, spawn=…)`; do NOT spawn real processes):
   - a server whose registry entry has `env: {"FOO": "bar"}` is spawned with `FOO=bar`
     in the env the spawn seam receives. This test fails today — `cfg["env"]` is
     ignored outright.
   - `${VAR}` inside an `env` VALUE is resolved from the bridge's own env, with the
     same `${VAR:-default}` semantics `_resolve` already gives argv.
   - an `env` value with an unresolved `${VAR}` (no default) skips that server with
     a warning — identical fail-closed behavior to an unresolved argv token, rather
     than exporting a literal `${VAR}` string.
   - every spawned server's env contains `AMATERASU_IMPORT_ROOT` and a `PYTHONPATH`
     starting with the import root, even when the registry entry has no `env` block.
   - a registry `env` key wins over the inherited value of the same name, EXCEPT
     that rooting is applied so the import root is still on `PYTHONPATH`.
2. Implement in `_build()`: resolve `cfg.get("env", {})` values through `_resolve`,
   merge over `self._env`, pass the result through `ensure_import_root_env`, and
   hand it to the spawn seam → `Popen(..., env=…)`.
3. `_SessionPool`/`McpStdioSession` must carry the env through to `Popen`. Keep the
   signature change additive and defaulted so existing callers and tests still work.

**Review note for the red-team lens:** an env dict reaching `Popen` is a new
injection surface. The values come from a tracked registry file and the operator's
own environment, never from a model or a target response — confirm that is still
true after the change, and that a hostile `env` value cannot become argv.

**Verify:** `python3 -m pytest agent/tests/test_mcp_bridge_env.py agent/tests -q`.

---

## Task 3 — registry + ClaudeCodeProvider: express rooting, and pass it to `claude`

**Files:** `agent/mcp/amaterasu-mcp.json`, `agent/provider.py`,
`agent/tests/test_mcp_registry_rooting.py`

**Interfaces: Consumes** `agent.mcp.rooting.ensure_import_root_env` (Task 1).
**needs: [1]**

**Steps**
1. Test first:
   - every server in the registry whose `command` is `python3` has
     `env.PYTHONPATH == "${AMATERASU_IMPORT_ROOT}"`. Derive the server list from the
     file — do not hardcode seven names, or the test stops covering a server added
     later.
   - `hackerone`'s script path is cwd-independent: it resolves through
     `${AMATERASU_IMPORT_ROOT}` rather than the current repo-relative
     `amaterasu/dependencies/mcp/hackerone-mcp/server.py`, and the resolved path
     exists on disk.
   - the registry contains NO absolute filesystem path (CLAUDE.md: resolved
     relatively, never hardcoded). Assert this over the whole file text.
   - `ClaudeCodeProvider.complete_ex`, with an injected subprocess seam, passes an
     env containing `AMATERASU_IMPORT_ROOT` to the `claude` child whenever
     `mcp_config` is set — the child is what actually launches these servers, and it
     can only inherit.
2. Implement. Keep `${BURP_MCP_PROXY_JAR}` / `${BURP_MCP_URL:-…}` semantics intact;
   `cve`'s `NVD_API_KEY` and `chrome`'s existing env entries must survive the edit
   unchanged (Task 2 makes them live for the first time).

**Verify:** `python3 -m pytest agent/tests/test_mcp_registry_rooting.py agent/tests -q`,
plus `python3 -m amaterasu.arsenal.runner doctor` still runs from the parent dir.

---

## Task 4 — `plugin/assemble.py`: materialize the root in the generated `.mcp.json`

**Files:** `plugin/assemble.py`, `plugin/tests/test_assemble_mcp_rooting.py`

**Interfaces: Consumes** `agent.mcp.rooting.import_root` (Task 1) and the registry
shape from Task 3. **needs: [1, 3]**

**Why this task exists:** `assemble()` currently `shutil.copy`s the registry to the
plugin root's `.mcp.json`. An installed plugin is launched by Claude Code from an
arbitrary cwd with nobody to export `AMATERASU_IMPORT_ROOT` first, so a copied
`${AMATERASU_IMPORT_ROOT}` would expand to nothing and the servers would stay dead.
This is the one place an absolute path is correct: `.mcp.json` is a generated,
gitignored artifact of a specific checkout, not tracked source.

**Steps**
1. Test first:
   - after `assemble(root)`, the written `.mcp.json` has, for every python server, a
     `PYTHONPATH` equal to the absolute import root — no unexpanded `${…}` anywhere
     in the file.
   - the TRACKED `agent/mcp/amaterasu-mcp.json` is byte-identical before and after
     `assemble()` (it must not be rewritten in place).
   - `mcp_servers` in the returned counts still equals the number of servers.
2. Implement: replace the blind `shutil.copy` with a read → substitute
   `${AMATERASU_IMPORT_ROOT}` for `str(import_root())` → write. Substitute only that
   one variable; leave `${BURP_MCP_PROXY_JAR}` and friends for the runtime to resolve.
3. Update the comment above the copy so it states why the generated file differs
   from the tracked one.

**Verify:** `python3 -m pytest plugin/tests -q`, then `./install.sh --dry-run`.

---

## Task 5 — the repo-root `.mcp.json`: make it derived, ignored, and guarded

**Why this task exists.** The whole-branch review found, with three independent lenses
agreeing and all three verifying by execution, that this branch does not fix the bug it
exists to fix, and that Task 4 shipped a new one:

1. The path that was actually broken — an interactive Claude Code session rooted at the
   repo — reads the **repo-root `.mcp.json`**, not `agent/mcp/amaterasu-mcp.json`. Task 3
   rooted the latter. The former is still a stale pre-fix dump: `grep AMATERASU_IMPORT_ROOT
   .mcp.json` finds nothing, its `rag`/`arsenal`/`replay`/`memory`/`capabilities` entries
   carry no `env` block, and `hackerone` still points at the cwd-relative
   `amaterasu/dependencies/mcp/hackerone-mcp/server.py`. Live corroboration: the review
   session, cwd = the repo, reported `arsenal, burp, capabilities, hackerone, memory, rag,
   replay` all `CONNECTION_CLOSED`, while `cve` (a site-packages `-m` form needing no
   rooting) connected.
2. Task 4's stated premise — "`.mcp.json` is a generated, gitignored artifact ... not
   tracked source" — is false. `git ls-files .mcp.json` returns it (tracked since
   `a94a1e8`); `git check-ignore .mcp.json` exits 1; `.gitignore` has no mcp entry. So the
   documented install step `./install.sh` now rewrites **tracked source** with 8
   machine-specific absolute paths (`"PYTHONPATH": "/home/<user>/projects/bug-bounty"`),
   breaking this plan's own acceptance criterion 3 and CLAUDE.md's clone-anywhere rule. If
   that ever gets committed — and this repo has a recorded history of implementer
   subagents doing `git add -A` — every other clone pulls a PYTHONPATH pointing at a
   directory that does not exist, and because the registry `env` block REPLACES PYTHONPATH
   rather than appending, all seven python servers die again.

Neither existing test can catch either one: `plugin/tests/test_assemble_mcp_rooting.py`
only ever calls `assemble(tmp_path)`, and `agent/tests/test_mcp_registry_rooting.py`
asserts no-absolute-path for `agent/mcp/amaterasu-mcp.json` alone, never the second
tracked registry copy.

**Files:**
- Modify: `.gitignore`, `plugin/assemble.py`
- Remove from the index (keep on disk as a generated artifact): `.mcp.json`
- Test: `plugin/tests/test_assemble_mcp_rooting.py`, `plugin/tests/test_assemble.py`, `agent/tests/test_mcp_registry_rooting.py`

**Interfaces: Consumes** `agent/mcp/rooting.py:import_root` (Task 1) and the registry at
`agent/mcp/amaterasu-mcp.json` (Task 3). **needs: []** (Tasks 1-4 have already landed)

**Steps**
- [ ] **Step 1: Write the failing tests first.**
  - `assemble()` run against the **real repo root** (not a tmp fixture) produces a
    `.mcp.json` whose path `git check-ignore` reports as ignored. Red today.
  - No **tracked** file contains `str(import_root())`: iterate `git ls-files -z` and assert.
    This replaces the single-file spot check with the acceptance criterion itself. Red today
    if you first run `assemble()` against the real root.
  - The generated `.mcp.json`'s `mcpServers` equals the tracked registry's with only
    `${AMATERASU_IMPORT_ROOT}` substituted — so the two copies cannot drift silently again.
    Point the fixture at the **real** registry, as `test_assemble_mcp_rooting.py` already
    does, not at a synthetic one with no `${AMATERASU_IMPORT_ROOT}` token.
  - `assemble(root)` honors its own `root` argument: the substituted value must be
    `str(root.parent)` — the import root of the checkout being assembled — not the
    module-global `import_root()`. Assert `root.parent`; red today, and the current test
    cannot tell correct from cross-checkout-wrong because it asserts the same global.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.** Add `/.mcp.json` to `.gitignore`; `git rm --cached .mcp.json`
  (the tracked copy is a stale pre-fix dump, so nothing of value leaves the index); make
  `assemble()` the single generator of the repo-root `.mcp.json` and have it substitute
  `str(root.parent)`. Rewrite `plugin/tests/test_assemble.py`'s stale `generated == source`
  assertion to compare against the source registry **with** the token substituted, so it
  goes red on a `shutil.copy` revert.
- [ ] **Step 4: Run the tests, then** `python3 -m pytest agent/battery/tests agent/tests plugin/tests -q`
  (baseline 2502; the branch stood at 2537 before this task — do not reduce it).
- [ ] **Step 5: Re-prove acceptance 3 the hard way** — run `assemble()` against the real
  repo root, then `git status --porcelain` must show no modified tracked file, and
  `git ls-files -z | xargs -0 grep -l "$(python3 -c 'from amaterasu.agent.mcp.rooting import import_root; print(import_root())')"`
  must find nothing.
- [ ] **Step 6: Commit** by explicit path — never `git add -A`.

---

## Task 6 — thread the EventLog into `McpBridge`, and stop badging `filtered` as an alarm

**Why this task exists.** The review verified by probe that every observability path this
branch adds is dead on the production call path. `orchestrator.main()` ->
`_make_provider(...)` (`agent/orchestrator.py:3897-3917`) constructs `DeepSeekProvider`
with **no** `event_log`, which builds `McpBridge(..., event_log=None)`
(`agent/deepseek/provider.py:77`). The orchestrator wires the log only later
(`provider.event_log = elog`, `orchestrator.py:1623`) and that setter reaches
`self._executor` alone (`agent/deepseek/provider.py:93-100`) — never
`self._bridge._event_log`. Both `_emit_skip` and
`_alarm_if_arsenal_required_but_absent` short-circuit on `self._event_log is None`. Probe
result: wired after construction (production ordering) the emitted list is `[]`; passed at
construction (the only shape the new tests use) it is
`['mcp_server_skipped', 'mcp_server_skipped', 'human_needed']`. So in a real run the
arsenal server can fail to spawn, every `mcp__arsenal__*` lead dies at `suspected`, and
`events.jsonl`, `cost_report` and the cockpit Health view say nothing — precisely the
silence this code was written to end. Note the ordering trap: the bridge is built inside
the provider constructor, **before** `run()` creates the per-apex EventLog, so a
propagating setter alone still loses the construction-time records.

Four lenses independently flagged a second, smaller defect: `_emit_skip(name, "filtered")`
fires for intentional `allowed_tools` exclusion and renders in the Health view with the
same `phase_blocked` ⚠ badge as a genuine `spawn-failed`, so every normal run carries a
standing warning. A signal present on every run trains the operator to ignore the one that
matters.

**Files:**
- Modify: `agent/deepseek/mcp_bridge.py`, `agent/deepseek/provider.py`, `agent/tui/views/health.py`, `agent/mcp/amaterasu-mcp.json`
- Test: `agent/tests/test_mcp_bridge_skip_events.py`, `agent/tui/tests/test_view_health.py`

**Interfaces: Consumes** `agent/telemetry.py`'s `EventLog` and the skip-reason vocabulary
Task 2 introduced. **needs: []** (Tasks 1-4 have already landed)

**Steps**
- [ ] **Step 1: Write the failing tests first.**
  - Build the provider exactly the way `_make_provider` does — **no** `event_log` kwarg —
    then attach the log afterwards (`provider.event_log = elog`), and assert the
    `mcp_server_skipped` records and the `human_needed` arsenal alarm appear. Red today;
    this is the test whose absence let the capability ship dead.
  - A skip with `reason == "filtered"` must NOT render with the alarm badge in
    `health.py::_build_mcp`; the failure reasons
    (`unresolved-command`/`malformed-env`/`unresolved-env`/`spawn-failed`) must.
  - A malformed `command` (non-str) or `args` (a bare string, or a list with a non-str
    member) must skip **that one server** with `_emit_skip(name, "malformed-argv")` and
    leave the others spawnable — today `env` is hardened on that loop but `command`/`args`
    are not, so `_resolve` raises out of `__init__` and kills every MCP hand at once, and a
    string `args` is silently expanded character by character.
  - Registry `env.PYTHONPATH` must **prepend** to an inherited `PYTHONPATH` rather than
    replace it (os.pathsep join, dedup, registry value first), so an operator-set
    PYTHONPATH survives for every python MCP child.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.** Buffer the skip/alarm records on the bridge when
  `_event_log is None` and drain them when the log attaches — extend the existing
  `event_log` setter in `agent/deepseek/provider.py:93-100` to also set
  `self._bridge._event_log` and flush the buffer. Bound the buffer (one record per
  registry server is the natural ceiling) so it cannot grow unbounded on a bridge that
  never gets a log. Then the `filtered` badge split, the `command`/`args` hardening, and
  the PYTHONPATH prepend. Also drop the newly-live `NVD_API_KEY: "${NVD_API_KEY:-}"` entry
  from the registry, or export it only when the resolved value is non-empty: as written it
  exports an empty string that **shadows** a dotenv-provided key.
- [ ] **Step 4: Run the tests, then** `python3 -m pytest agent/battery/tests agent/tests plugin/tests agent/tui/tests -q`.
- [ ] **Step 5: Prove it on the real path** — construct the provider as `_make_provider`
  does, attach a real `EventLog` writing to a scratch dir, and show the records in the
  resulting `events.jsonl`. Paste the lines in the report.
- [ ] **Step 6: Commit** by explicit path — never `git add -A`.

---

### Parked by controller ruling (2026-10-24), not in this branch

The red-team lens ran the standing reachability check and found the `capabilities` MCP
server has **zero** `mcp__capabilities__*` patterns in `agent/provider.py:DEFAULT_ALLOWED`,
so rooting it changes nothing — it is never spawned in a real run. That is a real dead
capability, but closing it means either widening what the autonomous loop can reach
(a safety decision belonging to the operator, and `DEFAULT_ALLOWED` is an explicit
non-goal of this plan) or deleting a registry entry. **Ruling: out of scope here, recorded
for a separate decision.** The branch must not add the patterns on its own initiative.


## Acceptance for the whole branch

1. From INSIDE the repo (the cwd that breaks today), each server imports:
   `AMATERASU_IMPORT_ROOT=$(…) PYTHONPATH=$AMATERASU_IMPORT_ROOT python3 -m amaterasu.agent.mcp.arsenal_mcp_server`
   starts instead of raising `ModuleNotFoundError`.
2. `python3 -m pytest agent/battery/tests agent/tests plugin/tests -q` ≥ baseline.
3. No absolute path in any tracked file.
4. State plainly in the final report that the live proof — seven MCP servers
   connecting in a fresh interactive Claude Code session rooted at the repo — needs a
   session restart and is the operator's to confirm. Do not claim it from a passing
   test.
