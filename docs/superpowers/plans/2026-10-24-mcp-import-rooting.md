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
