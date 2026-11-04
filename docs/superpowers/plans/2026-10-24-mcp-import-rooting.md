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


## Task 7 — `.mcp.json` stays TRACKED and token-rooted (controller ruling, supersedes Task 5)

**The controller's Task 5 ruling was wrong, and this task reverses it.** Task 5 said
"`git rm --cached .mcp.json` — the tracked copy is a stale pre-fix dump, so nothing of
value leaves the index". The first half was true only for the five python `-m` servers.
The second half was false, and the review proved it by simulating the merge: cloning the
parent checkout and merging this branch removes `.mcp.json` from the index **and the
working tree**, and nothing regenerates it (only `install.sh` and `plugin/assemble.py`
ever write it). The interactive hunt path then drops from **2 working servers to 0**.

Those two were load-bearing:
- `cve` (`-m cve_mcp.server`, resolved from site-packages — it never needed rooting) is
  the CVE-context lookup behind the `cve_analyst` phase, this project's #2 impact tier.
- `chrome` is the **only** DOM/XSS-confirmation and auth-capture oracle on that path, and
  its entry carries the `--proxyServer` / WebRTC-off flags that exist because of a
  CRITICAL IP-leak fix. Dropping the entry drops the leak protection with it.

So a reflected XSS the hunter would have rendered and confirmed has no oracle, and a
context-CVE chain has no lookup. As the review put it: the hunter is not stopped at
detection, it is stopped *before* detection, silently — the only alarm being a
`pytest.fail` that fires when a human runs `plugin/tests`, which no hunt does.

Three further findings all trace to the one behavior Task 5 introduced — `assemble()`
writing the **real repo root** — so this task removes that behavior rather than patching
around it:

- **The temp file escapes every control.** `assemble()` writes a fixed-name
  `root/.mcp.json.tmp` then renames it. Any failure between the two lines leaves it
  behind; the reviewer triggered it deterministically by making `root/.mcp.json` a
  directory, and the leftover contained
  `"PYTHONPATH": "/home/<user>/projects/bug-bounty/amaterasu/.claude/worktrees/mcproot"`.
  `.gitignore`'s `/.mcp.json` does **not** match `.mcp.json.tmp` (`git check-ignore`
  exits 1; `git status` shows it untracked), and the guard in
  `agent/tests/test_mcp_registry_rooting.py:140` enumerates `git ls-files -z "*.json"`,
  which can never match a `.tmp` suffix — the reviewer ran the guard with the artifact
  sitting at the repo root and got 8 passed. So the exact absolute-path artifact this
  work exists to keep out of the index can be committed with every test green. The fixed
  name also defeats the atomicity claim: under two concurrent `assemble()` runs
  (`install.sh` plus an xdist worker — the very race round 1 cited) process A's
  `replace()` can publish process B's half-written bytes.
- **The freshness test reddens every clean checkout.**
  `plugin/tests/test_assemble_mcp_rooting.py:186` asserts the presence and content of a
  gitignored, per-checkout artifact. Reproduced: a fresh `git archive` export + `git
  init`, then `pytest plugin/tests/test_assemble_mcp_rooting.py -q` → `1 failed, 11
  passed`. Every CI clone and every `.claude/worktrees/<plan>/amaterasu` this project's
  own ship workflow creates therefore starts red for a reason unrelated to the change
  under test, and the "baseline to beat" convention silently becomes machine-state
  dependent. `test_is_real_git_checkout_true_for_this_repo:155` compounds it: run from a
  non-git export — the exact case `_is_real_git_checkout`'s skip branch exists to
  tolerate — it fails outright, so the suite contradicts its own documented escape hatch.

> **Ruled:**
> 1. **Revert the un-tracking.** `.mcp.json` returns to the index; remove `/.mcp.json`
>    from `.gitignore`. The file must always be present, in every clone, with no install
>    step standing between a pull and a working interactive session.
> 2. **Fix the staleness at the source, not by deletion.** Regenerate the tracked
>    `.mcp.json` **in this branch** into the rooted shape, written with the literal
>    `${AMATERASU_IMPORT_ROOT}` token — never an absolute path. Acceptance criterion 3
>    then holds *by construction* instead of by a guard racing an artifact. This
>    mechanism is already proven in this very file: it ships `${BURP_MCP_PROXY_JAR}`,
>    `${BURP_MCP_URL:-http://localhost:9876}` and `${NVD_API_KEY:-}` today, so the
>    interactive path demonstrably expands `${VAR}` and `${VAR:-default}`.
> 3. **`assemble()` must not write the repo root at all.** Delete that behavior, its temp
>    file, and the freshness test. `assemble()` goes back to materializing only the
>    plugin layout. This single removal closes the temp-file leak, the
>    absolute-path-in-tracked-source hazard, the concurrency race and the clean-clone
>    redness together.
> 4. **The absolute value lives in untracked machine-local config.**
>    `.claude/settings.local.json`'s `env` block is the right home — untracked,
>    per-machine — and `install.sh` should write or update it. The implementer must
>    **prove** the variable actually reaches the spawned MCP child in a real session; if
>    it does not, document the one-line shell export as the operator step instead and say
>    so plainly. Do not guess, and do not claim the live result from a passing test.

**Files:**
- Modify: `.gitignore`, `.mcp.json` (restore to the index, rooted with the token), `plugin/assemble.py`, `install.sh`
- Test: `plugin/tests/test_assemble_mcp_rooting.py`, `plugin/tests/test_assemble.py`, `agent/tests/test_mcp_registry_rooting.py`

**Interfaces: Consumes** `agent/mcp/amaterasu-mcp.json` (the tracked registry, rooted by
Task 3). **needs: []** (Tasks 1-4 landed; this supersedes Task 5's commits `2f840b1`,
`f349ef2`, `835ad34` — revert their `.mcp.json`/`.gitignore`/`assemble()`-real-root parts,
keeping any genuinely hermetic test improvement they made)

**Steps**
- [ ] **Step 1: Write the failing tests first — all of them must be hermetic.** None may
  require git, an `install.sh` run, or any file outside the repo's tracked content:
  - **Drift guard:** `.mcp.json`'s `mcpServers` equals `agent/mcp/amaterasu-mcp.json`'s
    with **no substitution at all** (both carry the token). This pins the two copies
    together so they cannot diverge again, and it is green on a bare export. Red today.
  - **Content-keyed absolute-path guard:** replace the `*.json` pathspec with an
    enumeration of **every** tracked file (`git ls-files -z`), attempting `json.loads` on
    each and scanning those with a top-level `mcpServers` key for `str(import_root())`.
    Keying the control on content rather than on a filename suffix is what stops an
    artifact from stepping outside it. (Skip cleanly, do not fail, when git is absent.)
  - **Every python server entry carries the token, and none carries an absolute path.**
  - **`cve` and `chrome` are still present** in the tracked `.mcp.json`, and `chrome`
    still carries its `--proxyServer` and WebRTC-off flags. This is the regression test
    for the finding that caused this task: name that breakage in the docstring.
  - Delete `test_existing_repo_root_mcp_json_matches_the_tracked_registry_if_present` and
    `test_is_real_git_checkout_true_for_this_repo`; the first asserts machine state, the
    second contradicts its own skip branch.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement the four ruled points.**
- [ ] **Step 4: Prove the clean-checkout case, which is the one that was broken** —
  `git archive HEAD | tar -x` into a scratch dir outside the repo, then run
  `python3 -m pytest plugin/tests agent/tests/test_mcp_registry_rooting.py -q` there with
  `PYTEST_XDIST_AUTO_NUM_WORKERS=4`. Zero failures, no `install.sh` run. Paste the count.
- [ ] **Step 5: Prove the merge case** — clone the parent checkout into the scratchpad,
  merge this branch, and show `.mcp.json` still present with `cve` and `chrome` intact.
- [ ] **Step 6: Run the branch suite** —
  `python3 -m pytest agent/battery/tests agent/tests plugin/tests -q` (baseline 2537).
- [ ] **Step 7: Commit** by explicit path — never `git add -A`.

---

## Task 8 — classify every critical `human_needed` reason at the emit site (controller ruling)

**Why this task exists.** All four lenses independently returned the same single finding,
and it is a repeat: Task 6's round-2 fix introduced a new critical `human_needed` reason
`mcp_bridge_unavailable` and did not add it to `NOT_CREDENTIALS_REASONS`
(`agent/tui/widgets/credentials.py:69`), so a critical alarm whose actual remedy is
"check `mcp_config`" **auto-opens the username/password modal** and renders a "press `c`
to respond" hint. That is precisely the defect round 1 had just fixed for
`arsenal_mcp_required_but_absent`. Telling the operator to press a key that does
something unrelated to the stated problem is mistraining, and this is the second
occurrence in one task.

The reason it recurred is structural, and all four lenses said so: the denylist lives in
`agent/tui/widgets/credentials.py` while the emitters live in
`agent/deepseek/{mcp_bridge,provider}.py`, with nothing linking them — so every future
non-credentials critical reason silently **defaults to credentials-answerable**.

> **Ruled:** fix the instance and close the seam, in that order.
> 1. Add `mcp_bridge_unavailable` to `NOT_CREDENTIALS_REASONS` and parameterize the
>    existing regression tests over both reasons.
> 2. Have the **emitter** declare answerability in the record — `detail["remedy"] =
>    "credentials" | "operator"` — and have `app.py`/`health.py` gate the modal and the
>    `c` hint on that field, keeping the denylist only as the back-compat default for
>    records that lack it. An emitter knows what would answer its own alarm; a UI
>    denylist in another package has to be told, and will keep being told late.
> 3. Pin it: a test that enumerates every `human_needed` emit site in `agent/**.py`
>    carrying `severity == "critical"` and asserts each is explicitly classified — either
>    credentials-answerable or in the denylist. A third occurrence is otherwise
>    guaranteed. Derive the set by scanning the source, not from a hand-written list that
>    is itself the thing that goes stale.

**Files:**
- Modify: `agent/tui/widgets/credentials.py`, `agent/deepseek/mcp_bridge.py`, `agent/deepseek/provider.py`, `agent/tui/views/health.py`, `agent/tui/app.py`
- Test: `agent/tui/tests/test_view_health.py`, `agent/tui/tests/test_e2e_render.py`, `agent/tests/test_mcp_bridge_skip_events.py`

**Interfaces: Consumes** the `human_needed` record shape and the skip-reason vocabulary
Tasks 2 and 6 introduced. **needs: []** (Task 6's commits `9022f12`, `c1707c8`, `7bcb35a`
have landed; build on them, do not revert them)

**Steps**
- [ ] **Step 1: Write the failing tests first** — the parameterized no-modal/no-`c`-hint
  assertion over both reasons, and the source-scanning classification pin. Both red today.
- [ ] **Step 2: Run them; confirm they fail for the stated reason.**
- [ ] **Step 3: Implement the three ruled points.** Keep `test_e2e_render.py` additions
  cheap — it already flakes against its 15s timeout under xdist, so do not grow its
  render work; assert through `health.py`'s builder where you can.
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests plugin/tests agent/tui/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 9 — revert the `/amaterasu-hunt` Step 0 guidance; drop the `cve` env block; delete the dead detector

**Why this task exists.** Task 7 spent both fix loops and left six findings. Three of
them concern one addition the fix round made **unasked**, and it is the most serious
defect found anywhere in this effort: agent-facing guidance that routes the hunt agent
around the project's primary safety gate.

**Ruling 9 — revert the Step 0 arsenal guidance in full. It is net-negative.**
The round-2 fix added text to `/amaterasu-hunt` Step 0 (`plugin/assemble.py`'s
`_COMMANDS` body, ~lines 33-40) instructing the hunt agent to "drive the arsenal via
`arsenal/runner.py run <tool> …` over Bash instead of the
`mcp__arsenal__*`/`mcp__replay__*` tools". Four lenses flagged it. In an interactive
session **the model itself holds Bash**, so this is not documentation — it is an
instruction the agent will follow:

- CLAUDE.md states that `agent/mcp/arsenal_mcp_server.py`'s `EXPOSED` dict "is the real
  gate on what the hunt agent can fire, not the `arsenal/tools.yaml` catalog's own
  `requires_confirmation` flag", and that `fuxploider`, `multipart-mutator`, `h1-race`,
  `zero-day-fuzzer` (and `msfconsole`) are "run by a human … **never self-dispatched**".
  `arsenal/runner.py run <tool> --confirm` reaches **every one of them**. A hunter that
  follows Step 0 literally on a file-upload or race lead self-dispatches a write/flood
  tool at a third-party production target — the writes/DoS hole the ROE forbids — and
  the project's own guidance is what authorized it.
- `runner.py` fail-closes on a missing scope file, and the obvious unblocker is in its
  own `--help`. Verified by the controller:
  `scope_check_from_patterns(["*.com"])("https://example.com", None)` returns **True**.
  So one agent-authored `--allow '*.com'` replaces **deterministic safety layer 1** (the
  pre-dispatch scope gate) with LLM judgment, for every tool it then fires.
- The recipe the same text offers **does not work**. Step 0 says to find the root with
  `python3 -c "from amaterasu.agent.mcp.rooting import import_root; print(import_root())"`
  run "from inside this checkout". Verified by the controller, from inside the worktree
  with the env cleared: `ModuleNotFoundError: No module named 'amaterasu'` — the **exact
  error this branch exists to fix**. It only works from the PARENT dir. Round 2 pinned
  only `assert "$(cd .. && pwd)" not in body`, which cannot catch a replacement recipe
  that does not run.
- Net effect on the hunt, per the bug-hunter lens: Step 0 steers the hunter **away** from
  `mcp__arsenal__*`/`mcp__replay__*` and toward a fallback that crashes, so cross-account
  authz/IDOR confirmation and race conditions end this change with **no working
  interactive path at all** — worse than before the branch.

> **Ruled:** revert the Step 0 guidance paragraph entirely, in both `plugin/assemble.py`'s
> `_COMMANDS` body and the `install.sh` copy. Replace it with **nothing but** the two
> exports that are proven to work, and an import-free root recipe. The controller verified
> this one from inside the checkout with the environment cleared:
> `python3 -c "import pathlib; print(pathlib.Path.cwd().resolve().parent)"`.
> Do **not** mention `arsenal/runner.py`, `--confirm` or `--allow` in any agent-facing
> body. A correctly-constrained Bash fallback may be worth having, but it is a separate
> change that needs its own review budget — it is not a side effect of a rooting fix.
> Pin the revert with a test over the rendered body asserting it contains no
> `arsenal/runner.py`, no `--allow`, and no `from amaterasu.` import recipe.

**Ruling 10 — drop the `cve` `env` block; it reverts Task 6's explicit ruling.**
Round 2 restored `"env": {"NVD_API_KEY": "${NVD_API_KEY:-}"}` on the `cve` entry. Task 6's
ruling had ordered it dropped, or exported only when non-empty. Probed live by the
reviewer: with `NVD_API_KEY` absent from the bridge env the `cve` child is spawned with
`NVD_API_KEY=''`; the cve server's own config calls `load_dotenv()` (no override) then
`os.getenv("NVD_API_KEY", "")`, so **a key supplied via `.env` is shadowed by the empty
export** and the rate limit drops from 50/30 to the key-free 5/30. The exposed path is
exactly the one this task is about — an interactive session, where Claude Code expands
`${NVD_API_KEY:-}` from its own environment and amaterasu's `config.load_env()` never
runs — so `cve_analyst`'s lookups are rate-limited for the whole session. Removing
`PYTHONPATH` is what fixed the spawn regression; nothing else in that block was
load-bearing.

> **Ruled:** drop the `env` block from the `cve` entry in **both** `.mcp.json` and
> `agent/mcp/amaterasu-mcp.json`, and extend the registry test to pin that `cve` carries
> no empty-defaulted `NVD_API_KEY`.

**Ruling 11 — delete the dead detector rather than wire it.**
`agent/preflight.py`'s `import_root_env_status` / `warn_if_import_root_unset` /
`import_root_env_set` have **zero callers** outside their own tests, and
`agent/tests/test_preflight.py` additionally **pins that `preflight()` must not call
them**. That is precisely the dead-capability shape CLAUDE.md's wiring checklist exists to
prevent: feature-complete module, own tests, no path from any real entry point. The
operator slip it was written for — a stale `AMATERASU_IMPORT_ROOT` exported from another
checkout — is real, but a detector nothing runs does not mitigate it.

> **Ruled:** delete the three functions and their tests. The honest mitigation for a
> wrong-but-set variable is that the tracked `.mcp.json` carries the token with no
> default, so a wrong value fails loudly at spawn with `ModuleNotFoundError` — which is a
> legible failure, not a silent one. Do not keep tested code that nothing reaches; if the
> detector is wanted later, wiring it is its own task with its own review.

**Files:**
- Modify: `plugin/assemble.py`, `install.sh`, `.mcp.json`, `agent/mcp/amaterasu-mcp.json`, `agent/preflight.py`
- Test: `plugin/tests/test_assemble.py`, `agent/tests/test_mcp_registry_rooting.py`, `agent/tests/test_preflight.py`

**Interfaces: Consumes** nothing new. **needs: []** (Tasks 1-4 and 7's `.mcp.json`
tracking/token work have landed and are kept; this reverts only the Step 0 guidance, the
`cve` env block and the dead detector)

**Steps**
- [ ] **Step 1: Write the failing tests first.**
  - The rendered `/amaterasu-hunt` body contains no `arsenal/runner.py`, no `--allow`, no
    `--confirm`, and no `from amaterasu.` import recipe. Red today.
  - Whatever root recipe the body does contain **executes successfully from inside the
    checkout with `PYTHONPATH` and `AMATERASU_IMPORT_ROOT` unset**, and its stdout equals
    `import_root()`. Run it as a subprocess in the test — do not assert on the string.
    This is the check whose absence let a crashing recipe ship; red today.
  - `cve` carries no `env` block in either registry file. Red today.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement the three rulings.**
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests plugin/tests -q`
  with `PYTEST_XDIST_AUTO_NUM_WORKERS=4` (baseline 2537).
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 10 — replace Task 8's AST pin with a declared remedy registry (controller ruling)

**Why this task exists, and whose fault it is.** Task 8's ruling 3 — the controller's —
said to pin the invariant with "a test that enumerates every `human_needed` emit site in
`agent/**.py` carrying `severity == "critical"` … Derive the set by scanning the source".
That was the wrong mechanism, and all six of Task 8's surviving blocking findings are the
proof: every one of them is a defect in the **AST analyzer**, not in the product code.

Round after round closed one static-analysis shape and left others:
- a `detail` Name resolved across function boundaries, ignoring parameter shadowing, so a
  site's detail resolves to an **unrelated function's** dict literal;
- `severity`/`reason` Name resolution taking the first `Assign` in `ast.walk` order with
  no ambiguity check, so a reassigned value silently drops the site from both `found` and
  `unanalyzable` — the identical silent-drop round 2 had just closed for `detail`;
- the post-creation mutation guard recognising only `ast.Subscript`, so a dict mutated by
  `.update(...)`, `|= {...}` or `.setdefault(...)` resolves to the pre-mutation literal;
- `remedied` tracked per **reason string** rather than per **emit site**, so a second site
  of the same reason that omits the `remedy` line is classified by its sibling and never
  fails — while at runtime that record falls through to the denylist and auto-opens the
  credentials modal.

Statically analysing arbitrary Python to recover a value is unbounded, and doing it inside
a test file means every shape it misses is a **silent pass**. The invariant is right; the
mechanism was wrong.

> **Ruled:** make the invariant **structural instead of inferred**. Declare the reasons in
> one place — a module-level mapping from reason to remedy (`"credentials" | "operator"`),
> next to the `human_needed` emit helper — and have every emit site take its reason
> **from that mapping**, so emitting an unclassified reason is impossible by construction
> (a lookup failure at the call site, not a test that may or may not notice). The UI then
> gates the modal and the `c` hint on the mapping's remedy, with the existing denylist kept
> only as the back-compat default for records that predate it.
>
> Then the test is trivial and total: assert every key in the mapping has a valid remedy,
> and that the `human_needed` helper refuses an unknown reason. **Delete the AST analyzer
> and all of its helpers.** Keep the behavioural tests Task 8 produced (the
> no-modal/no-`c`-hint assertions for `arsenal_mcp_required_but_absent` and
> `mcp_bridge_unavailable`) — those test the product and are worth having.

**Files:**
- Modify: `agent/deepseek/mcp_bridge.py`, `agent/deepseek/provider.py`, `agent/tui/widgets/credentials.py`, `agent/tui/views/health.py`, `agent/tui/app.py`
- Test: `agent/tests/test_mcp_bridge_skip_events.py` (delete the AST pin, keep the behavioural cases), `agent/tui/tests/test_view_health.py`

**Interfaces: Consumes** the `human_needed` record shape. **Produces** the reason→remedy
mapping as the single source of truth. **needs: []** (Tasks 6 and 8 have landed)

**Steps**
- [ ] **Step 1: Write the failing tests first** — the helper refuses an unknown reason;
  every mapping entry has a valid remedy; a record whose reason maps to `"operator"` opens
  no modal and renders no `c` hint. Red today.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement the mapping, route every emit site through it, gate the UI on
  it, and delete the AST analyzer.** Grep for every `human_needed` emit in `agent/` and
  move each one onto the mapping — if a reason has no obvious remedy, classify it
  `"operator"` and say so in the report.
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests plugin/tests agent/tui/tests -q`.
  Keep `test_e2e_render.py` work cheap — it already flakes against its 15s timeout under xdist.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 11 — close the interactive `capabilities` exposure this branch opened (whole-branch review, critical)

**Why this task exists.** The whole-branch security lens found, and the controller
re-verified, that rooting the two tracked MCP registries brings the `capabilities`
server **to life in interactive Claude Code sessions** for the first time. Before this
branch it was `CONNECTION_CLOSED` (the very `ModuleNotFoundError` this plan fixes); the
rooted entry plus this operator's `.claude/settings.local.json`, which already lists
`capabilities` in `enabledMcpjsonServers`, makes it live the moment the documented
`export AMATERASU_IMPORT_ROOT=...` is in place — with no new consent step.

That server is the one MCP surface with **no rails**. `agent/capabilities.py:110-139`:
`invoke_capability(cap_id, target, in_scope, args)` writes the **caller's own**
`in_scope` list to a temp scope file and calls
`run_tool(cap_id, target, scope_file=…, confirm=bool(args.get("confirm")))` — so the
model supplies both the scope and the confirmation. It reaches every
`arsenal/tools.yaml` entry, including the five CLAUDE.md names as human-only
(`fuxploider`, `multipart-mutator`, `h1-race`, `zero-day-fuzzer`, `msfconsole`), plus
the `full_hunt` pipeline. Its own in-code NOTE says exactly this and says not to widen
it "without first building equivalent rails"; the parked ruling honored that for
`provider.DEFAULT_ALLOWED` (the DeepSeek bridge path — correctly still 0 patterns), but
the **interactive** path has no `DEFAULT_ALLOWED`: every server in `.mcp.json` is handed
straight to the model. One
`mcp__capabilities__invoke_capability(cap_id="h1-race", target="https://victim",
in_scope=["*.com"], args={"confirm": true})` replaces deterministic safety layer 1 with
LLM judgment and points a flood tool at a third-party production target.

> **Ruled:** `capabilities` does not ship in a tracked registry. Remove its entry from
> both `.mcp.json` and `agent/mcp/amaterasu-mcp.json`. The module stays on disk for
> deliberate operator use through an explicit `--mcp-config` pointing at an untracked,
> operator-only registry; document that in the same breath so the capability is not
> silently lost. Pin it the way `agent/tests/test_exposed_tools_safety_invariant.py`
> pins the human-only tool set: a test asserting **no tracked MCP registry carries a
> `capabilities` server**, whose failure message names the breakage —
> "`invoke_capability`'s arsenal_tool branch takes `in_scope` and `confirm` from the
> caller, so exposing it to a model bypasses `EXPOSED`, the arg policy and the scope
> gate."
>
> Rails-first is the alternative, not a shortcut: if the entry is ever restored it needs
> `AMATERASU_SCOPE_FILE` instead of the caller's `in_scope`, `cap_id` restricted to the
> `EXPOSED` set, the `pipeline`/`persona` branches dropped, and `confirm` routed through
> `_confirm_allowed()`. Do not build that here.

**Files:**
- Modify: `.mcp.json`, `agent/mcp/amaterasu-mcp.json`, `CLAUDE.md` (the registry list in
  Layout Notes, which names `capabilities` today — replace with the operator-only note),
  `agent/mcp/capabilities_mcp_server.py` (docstring only: state that no tracked registry
  may carry it and why)
- Test: `agent/tests/test_capabilities_not_in_tracked_registries.py` (new)

**Interfaces: Consumes** nothing. **Produces** the registry invariant. **needs: []**

**Steps**
- [ ] **Step 1: Write the failing test first** — walk every tracked `*.mcp.json` /
  `*mcp*.json` registry in the repo (glob, do not hardcode two paths — a third copy is
  how this would come back) and assert none declares a `capabilities` server. Red today.
- [ ] **Step 2: Run it; confirm it fails naming both registries.**
- [ ] **Step 3: Remove both entries**, update `CLAUDE.md`'s registry list and the server
  module docstring, and state the operator-only `--mcp-config` path.
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests plugin/tests -q`
  — and confirm `agent/tests/test_mcp_registry_rooting.py` still passes with one fewer
  server (it may enumerate the registry).
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

## Task 12 — the two remaining blocking findings + the deduped minors (whole-branch review)

**Why this task exists.** Two important findings and four minors survived the
whole-branch review. None is a defect in a reviewer; each is verified against the
branch.

**Blocking:**
- **The Step 0 root recipe is cwd-sensitive** (redteam, verified). The rendered
  `/amaterasu-hunt` body opens with "all commands below run from the PARENT directory",
  and Step 0 then says to compute the root with
  `python3 -c "import pathlib; print(pathlib.Path.cwd().resolve().parent)"` and export
  **exactly** what it prints. Run in the cwd the body itself establishes, that prints the
  **grandparent** — and every python MCP server goes back to `CONNECTION_CLOSED`, i.e.
  the bug this plan exists to fix, now stated as fact by the agent.
  `plugin/tests/test_assemble.py:96` pins only the old literal `$(cd .. && pwd)` string,
  so it stays green while the property is back, and
  `test_amaterasu_hunt_command_root_recipe_actually_runs` (line 166) runs the recipe in
  the single cwd where it happens to be correct.
  > **Ruled:** make the recipe **cwd-independent** (take the checkout path as an
  > argument, or `dirname "$(git -C <checkout> rev-parse --show-toplevel)"`), and convert
  > the line-96 literal pin into the property pin it was meant to be by parameterizing
  > `test_amaterasu_hunt_command_root_recipe_actually_runs` over at least two cwds (the
  > checkout and its parent), asserting `stdout == str(import_root())` in both.
- **The initial MCP child spawn is still missing the run-identity env** (bughunter,
  verified by probe). The live-env fix covers fault **respawns** only; the first spawn —
  the one that serves the whole run — goes out without `AMATERASU_APEX_DIR`,
  `AMATERASU_RUN_ID`, `AMATERASU_EVENTS_FILE`, so `mcp__memory__recall` returns `[]` and
  `mcp__replay__*` refuses every named identity for the entire autonomous run, while the
  new comment asserts the opposite.
  > **Ruled:** fix the initial spawn to build its env from the same source the respawn
  > path uses, and pin it with a test that captures the **first** child's env (not a
  > respawn's) and asserts all three vars are present. Correct the comment to describe
  > what the code does.

**Minors, deduped (raised by more than one lens where noted):**
- **The remedy registry covers 2 of 4 emit sites** (raised 2×). Task 10's registry lives
  in the DeepSeek-specific bridge and classifies only the two reasons that task touched;
  `session_refresh.py`'s `token_dead`/`cf_headless_refresh_disabled` and
  `orchestrator.py::_auth_hunt_recover`'s `no_live_auth_session`/
  `no_auth_session_registered` still emit raw dicts, and the AST pin that would have
  noticed is gone. Route all four through `human_needed_detail()` and declare them in
  `HUMAN_NEEDED_REMEDY`; keep the back-compat denylist default for records that predate
  it. Task 10's write-set deliberately excluded those files — this is the follow-through,
  not a reversal.
- **`import_root()` does not validate its own result** — it never checks that the
  computed root actually contains a directory named `amaterasu`, so a differently-named
  or symlinked checkout yields a root under which `import amaterasu` cannot resolve, and
  the only symptom is seven `CONNECTION_CLOSED`s. Fail loudly at the source instead.
- **The branch's deliverable is gated on an undocumented manual export** (raised 2×).
  `AMATERASU_IMPORT_ROOT` appears in `install.sh` stdout and the agent-facing Step 0
  prose, but not in `CLAUDE.md` or `.env.example`; neither is the new invariant that the
  two tracked registry copies must stay byte-identical. Document both where the next
  reader looks.
- **Do NOT act on the "unlock arsenal/replay for interactive sessions" suggestion.**
  One lens proposed exporting `AMATERASU_SCOPE_FILE`/`AMATERASU_APEX_DIR` to make
  `mcp__arsenal__*`/`mcp__replay__*` usable interactively. That is a safety-envelope
  change, not a rooting fix, and it is out of this plan's scope. Leave Step 0's statement
  that those calls stay scope-denied in an interactive session as-is.

**Files:**
- Modify: `plugin/assemble.py`, `agent/deepseek/mcp_bridge.py`, `agent/mcp/rooting.py`,
  `agent/session_refresh.py`, `agent/orchestrator.py`, `CLAUDE.md`, `.env.example`
- Test: `plugin/tests/test_assemble.py`, `agent/tests/test_mcp_bridge_skip_events.py`,
  `agent/tests/test_mcp_registry_rooting.py`

**Interfaces: Consumes** Task 11's registry invariant (both touch `CLAUDE.md`).
**needs: [11]**

**Steps**
- [ ] **Step 1: Write the failing tests first** — the two-cwd recipe property, the
  first-child env capture, all four `human_needed` reasons routed through the registry,
  and `import_root()` refusing a root with no `amaterasu` directory under it.
- [ ] **Step 2: Run them; confirm each fails for the stated reason.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `python3 -m pytest agent/battery/tests agent/tests plugin/tests agent/tui/tests -q`.
- [ ] **Step 5: Commit** by explicit path — never `git add -A`.

---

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

---

## Implementer note, 2026-10-31 (Finish task 2 — partial, see redesign-mcproot.md)

**What I verified live, and why it was inconclusive.** Task 2's own spec names an
"unverified premise, must be settled first: that Claude Code (a) expands
`${CLAUDE_PLUGIN_ROOT:-default}` in a repo-root `.mcp.json` where the var is unset,
and (b) launches MCP servers with cwd = the project directory... Step 1 of this task
is a 5-minute live check with `claude mcp list`, not an implementation."

I ran that check in an isolated scratch dir (`/tmp/.../scratchpad/mcp_probe`), not this
worktree, with a minimal stdio echo server:
- `claude mcp list` from that dir (plain project `.mcp.json`, no `--mcp-config`) showed
  my new entry as `⏸ Pending approval (run 'claude' to approve)` with the token left
  **unexpanded** in the displayed command string (`${CLAUDE_PLUGIN_ROOT}/echo_mcp.py`,
  no `:-.` default shown either) — Claude Code gates ANY new/changed project-level
  `.mcp.json` server behind an interactive approval step before it will even attempt a
  spawn, independent of whether the token would resolve. That approval gate meant I
  could not observe premise (a) actually being exercised.
- `claude --mcp-config <file> --strict-mcp-config mcp list` does not load the passed
  file at all for the `mcp list` subcommand (`--mcp-config` is a top-level session flag,
  not accepted after `mcp list`, and prefixing it before the subcommand was silently
  ignored — the output showed only the normal globally-registered plugin servers).
- `claude --mcp-config <file> --strict-mcp-config -p "..."` (the form that DOES load an
  explicit config, matching how `ClaudeCodeProvider` actually invokes `claude`) ran but
  reported "No MCP tools available this session" for a bare relative-path entry
  (`./echo_mcp.py`, no token) — inconclusive, because my probe server's own `tools/list`
  stub deliberately returns an empty tool array, so "no tools" does not distinguish
  "server never connected" from "server connected and correctly reported zero tools".
  I designed the probe to test connection via `mcp list`'s per-server status line, not
  via `-p`'s tool-availability framing, and did not have budget left to re-probe with a
  server that advertises ≥1 tool.
- I then hit this session's 5-hour `claude` usage limit before I could run a corrected
  probe (a stub with ≥1 real tool, checked via `mcp list` under `--mcp-config`).

**Decision: the registry-rewiring half of Task 2 is NOT implemented.** I built and
tested `agent/mcp/launch.py` (the self-rooting shim itself — derives the import root
from its own `__file__`, inserts it onto `sys.path`, `runpy.run_module`s the target;
proven via subprocess from repo/parent/`/tmp` cwds with `PYTHONPATH`/
`AMATERASU_IMPORT_ROOT` cleared). I did **not** point either registry's python entries
at it, and did **not** touch `plugin/assemble.py`'s Step 0 recipe body or `install.sh`'s
export-printing path, for two reasons:

1. **The premise is genuinely unverified**, not just undocumented — I could not confirm
   either (a) or (b) live within this session, and guessing wrong silently ships a
   registry that is broken in a DIFFERENT, possibly worse way (a wrong-code success if
   cwd/token assumptions differ between the bridge's spawn path and Claude Code's own,
   per the cwd-asymmetry below), not a loud `CONNECTION_CLOSED`.
2. **The blast radius on already-adjudicated, pinned safety/correctness tests is large.**
   `agent/tests/test_mcp_registry_rooting.py` currently pins, across Tasks 3/7/9/11:
   every amaterasu-importing python3 server must carry
   `env.PYTHONPATH=${AMATERASU_IMPORT_ROOT}`; `cve` must carry **no** `env` block at all
   (a real, live-probed regression if it does — see that test's own docstring);
   `hackerone`'s script path must route through `${AMATERASU_IMPORT_ROOT}` and resolve to
   an existing file; neither registry may bake an absolute path; `.mcp.json` and
   `agent/mcp/amaterasu-mcp.json` must be byte-identical token-for-token; `chrome` must
   keep its `--proxyServer`/WebRTC-off flags. Routing every python entry through
   `launch.py` as specified (`${CLAUDE_PLUGIN_ROOT:-.}/agent/mcp/launch.py`) requires
   rewriting essentially all of these pins, and I found a real design gap the audit did
   not flag: the bridge's own child processes inherit the **import root** (one level
   above the repo) as cwd today (no `cwd=` is passed to `Popen`), while Claude Code's
   own project-`.mcp.json` convention almost certainly uses the **repo root** (where
   `.mcp.json` lives) as cwd — a literal relative path like `agent/mcp/launch.py` cannot
   be correct for both consumers at once without either (i) giving the bridge an
   explicit `cwd=` (new code, new risk, untested here) or (ii) keeping per-consumer
   token forms that break the byte-identical invariant. Resolving that cleanly needs the
   live check this session could not complete, not a guess.

**What IS shipped from Task 2:** `agent/mcp/launch.py` + its own hermetic test
(`agent/tests/test_mcp_launch_shim.py` — see commit). It is currently unreferenced by
either registry, so it changes no runtime behavior and risks none of the pins above; a
follow-up session with a clean `claude` usage window should (1) redo the live
`claude mcp list` probe with a tool-bearing stub server, confirming both premises, then
(2) either wire the registries through the shim (updating the pins named above
deliberately, one at a time, same spirit as Task 7's content-keyed guards) or close this
out as KILLed per the audit's own stated fallback ("if (b) also fails, this task is
KILLed and the export stays — in which case do task 3's CLAUDE.md documentation
properly").

**Tasks 3 and 6 were done on the assumption Task 2 does NOT land** (the export stays
documented, Step 0's recipe gets the cwd-independence fix rather than being deleted).
If a follow-up session completes the registry rewiring, Step 0 and the CLAUDE.md
paragraph should be revisited per the plan's own "if task 2 lands" branches.

---

## Implementer note, 2026-10-31 round 2 (Stage 5 D9/D10, review-pentester
property 8 / F7 / F8, review-hunter F12 / F15)

**The premise is now settled, read-only, no interactive approval gate needed.**
Round 1 could not complete a live `claude mcp list` probe within its session
budget. This round settled both halves of the premise by reading the
installed `claude` 2.1.316 binary itself (`strings`-equivalent search over
its compiled JS, via a small Python byte-scan — hermetic, no spawn, no
approval prompt):

- `(a)` a project-level `.mcp.json`'s stdio servers resolve relative to the
  project directory: the binary's own log line is
  `"stdio MCP server(s) spawned in the launch directory"`, and a `set_cwd`
  (project-root change mid-session) explicitly "re-dial[s]" those same
  servers "under the new project root" — i.e. cwd = the directory `claude`
  was launched from (the repo root, by this file's own convention of `cd`-ing
  into the repo first), not some other directory, and not fixed at
  process-start forever (it tracks project-root changes).
- `(b)` this is NOT the same cwd the DeepSeek bridge's own children were
  getting: `McpStdioSession.__init__` passed no `cwd=` to `Popen` at all
  before this round, so bridge children inherited the orchestrator's own cwd
  — the import root, one level ABOVE the repo (CLAUDE.md: `python3 -m
  amaterasu.…` runs from the parent dir). The cwd asymmetry round 1 found and
  declined to guess past was real.

**End state landed: option (a), full wiring — not (b).** The asymmetry is
resolved by giving `McpStdioSession`/`McpBridge` an explicit cwd
(`import_root() / "amaterasu"`, i.e. the repo root) at every spawn
(`agent/deepseek/mcp_bridge.py`: `McpBridge._spawn_cwd`, threaded through
`_SessionPool`), so both consumers now agree cwd = repo root, and a single
relative-path registry entry resolves identically under either one. Both
registries (`.mcp.json`, `agent/mcp/amaterasu-mcp.json`) now point every
amaterasu-importing python server (`rag`, `arsenal`, `replay`, `memory`) at
`agent/mcp/launch.py` with no `env` block and no `${AMATERASU_IMPORT_ROOT}`
token anywhere; `hackerone` (verified: imports no amaterasu code at all —
`import json/ssl/sys/urllib.*/datetime` only) drops to a bare repo-relative
script path, needing neither the shim nor a token. `AMATERASU_SCOPE_FILE`
(`orchestrator.py` — previously `args.scope` unresolved) is now exported as
`os.path.abspath(args.scope)`, because a relative `--scope` path resolved
against the orchestrator's old cwd would otherwise be wrong once
arsenal/replay spawn with cwd = repo root instead.

This closes F12/F15/property-8/F8 by DELETING the hazard's precondition
(there is no longer any `${AMATERASU_IMPORT_ROOT}` token in either registry
for a stale env var to poison), rather than by validating the var's value —
the "permanent fix" F12's own writeup anticipated. `rooting.import_root()`
already self-validated the checkout directory name (round 1); `launch.py`'s
own independent, dependency-free `import_root()` duplicate did NOT carry
that same check until this round — fixed, so a wrongly-named checkout now
fails loud (`RuntimeError`) from `launch.py` too, not just from `rooting.py`.

**~15 pre-existing pinned registry tests**: satisfied by updating them
deliberately in place (not relaxed) wherever their literal assertion encoded
the now-superseded `env.PYTHONPATH=${AMATERASU_IMPORT_ROOT}` shape — each
updated test keeps its real invariant (no PYTHONPATH env entry; no absolute
path; `.mcp.json` == `agent/mcp/amaterasu-mcp.json` byte-for-byte; `cve`
untouched; `chrome`'s leak-protection flags untouched) and gets a docstring
naming what superseded it. None were deleted outright. A new file,
`agent/tests/test_mcp_registry_launch_wiring.py`, pins the new shape
directly. `plugin/tests/test_assemble.py`'s three root-recipe tests (Task
9/12) and `agent/tests/test_settings_local_json_safety.py`'s export-step
test are superseded the same way: Step 0 of the `/amaterasu-hunt` command
and `install.sh` no longer tell the operator to find or export anything —
there is nothing left to find.

**Stale cross-checkout regression test** (item 3):
`agent/deepseek/tests/test_mcp_bridge_spawn_cwd.py::
test_a_stale_cross_checkout_import_root_env_does_not_change_the_spawn_cwd`
builds `McpBridge` over the REAL tracked registry with a stale
`AMATERASU_IMPORT_ROOT` pointing at a fabricated other-worktree path in the
inherited env, and asserts every spawned child's `cwd` is still THIS
checkout's repo root. Combined with round 1's
`test_shim_a_stale_env_import_root_is_ignored_not_trusted` (the env-var half,
unchanged) and this round's
`test_shim_raises_loud_for_a_wrongly_named_checkout` (the wrong-checkout-name
half, new), both the registry half and the wrong-checkout-rejection half
asked for in Stage 5 item 3 are now covered.

**Mutation-proofing performed:** reverted the `McpStdioSession`/`_SessionPool`
cwd kwarg plumbing and confirmed `test_mcp_bridge_spawn_cwd.py` goes red
(`cwd=None` instead of the repo root); reverted the registry rewrite and
confirmed `test_mcp_registry_launch_wiring.py` goes red (old
`${AMATERASU_IMPORT_ROOT}` shape); reverted `launch.py`'s added
checkout-name check and confirmed `test_shim_raises_loud_for_a_wrongly_named_checkout`
goes red (bare `ModuleNotFoundError`, no named error); reverted the
`AMATERASU_SCOPE_FILE` abspath fix and confirmed
`test_main_exports_scope_file_as_an_absolute_path_even_when_given_relative`
goes red. All four restored afterward.

**D10 cherry-pick**: built as commit `32fa6015` on a detached ref
`d10-capabilities-removal` (not checked out; built via `git read-tree` +
`git update-index --cacheinfo` + `git commit-tree`, parented directly on
`main`'s current tip, so it touches only `.mcp.json` and
`agent/mcp/amaterasu-mcp.json` — 4 deletions each, nothing else). Applies
cleanly to `main` by construction (its parent IS `main`'s current tip);
state this holds only until `main` advances past that tip for an unrelated
reason, at which point a normal `git cherry-pick` re-derivation (not a
guess) should be redone.

**Deferred (D1 — P2/P3/Low, not touched this round):**
- Hunter F17 (P2, mcproot) — a lazy-spawn failure emits no event; a dead
  server is silently absent from telemetry.
- Hunter F18 (P2, mcproot) — `human_needed_detail` raises `KeyError` at an
  emit site on an unmapped reason.
- Pentester F9 (Low, `corpus` branch, not mcproot) — the corpus replays
  real captured query values on the wire; no code change, a docs/ROE note.
- Pentester F10 (Low, `tuihome` branch, not mcproot) — the Home screen's
  egress claim is stronger than its preflight.

**What Stage 6 should re-prove first:** (1) a real `claude mcp list` against
this checkout, now that the registries carry no env var at all, to replace
this round's binary-string inference with a live connection — the shim's own
hermetic tests (`test_mcp_launch_shim.py`) already prove it imports correctly
from any cwd, but a live session is the final word on premise (a)/(b)
together; (2) `test_root_mcp_json_matches_tracked_registry_with_no_substitution`
and the four safety invariants, post-merge-order (D10's cherry-pick landing
before the other three).
