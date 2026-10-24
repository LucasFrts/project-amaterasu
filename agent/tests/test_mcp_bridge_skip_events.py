"""Regression for review finding 1 (Task 3 round 2): a skipped MCP server used
to leave no trace anywhere in events.jsonl/cost_report/the TUI health view --
only a stdlib `_log.warning` the repo configures no handler for. McpBridge now
emits `mcp_server_skipped` (server + reason) from each of `_build`'s skip
paths, and a `human_needed` critical alarm when `allowed_tools` explicitly
lists `mcp__arsenal__*` patterns but no arsenal session got built (a
combination the review called "never a legitimate configuration").

Every test here fails red against the pre-fix `McpBridge` (no `_emit_skip`,
no `_alarm_if_arsenal_required_but_absent`)."""
from __future__ import annotations

import os

from amaterasu.agent.deepseek.mcp_bridge import McpBridge


class _FakeSession:
    def __init__(self, argv, *, timeout, env=None):
        self.argv = argv
        self.env = env or {}

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):
        return "ok"

    def close(self):
        pass


class _ExplodingSession:
    """Spawns fine but list_tools() raises -- exercises the 'spawn-failed'
    skip path (the except Exception branch in McpBridge._build)."""
    def __init__(self, argv, *, timeout, env=None):
        pass

    def list_tools(self):
        raise RuntimeError("boom")

    def close(self):
        pass


class _FakeEventLog:
    def __init__(self):
        self.events: list[tuple[str, dict]] = []

    def emit(self, kind, **kw):
        self.events.append((kind, kw))


def _skipped(elog, server=None):
    rows = [kw.get("detail", {}) for kind, kw in elog.events
            if kind == "mcp_server_skipped"]
    if server is None:
        return rows
    return [d for d in rows if d.get("server") == server]


def test_filtered_server_emits_mcp_server_skipped_with_reason_filtered():
    """allowed_tools excludes 'rag' entirely -> _server_allowed is False ->
    the very first continue in _build must still leave a trace."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__other__*"], event_log=elog)
    hits = _skipped(elog, "rag")
    assert len(hits) == 1
    assert hits[0]["reason"] == "filtered"


def test_unresolved_command_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "cve": {"command": "python3", "args": ["${MISSING_VAR}"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    hits = _skipped(elog, "cve")
    assert len(hits) == 1
    assert hits[0]["reason"] == "unresolved-command"


def test_malformed_env_block_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "cve": {"command": "python3", "args": ["-m", "a"], "env": ["FOO"]},
        "healthy": {"command": "python3", "args": ["-m", "b"],
                    "env": {"FOO": "bar"}},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    assert "healthy" in bridge._sessions
    hits = _skipped(elog, "cve")
    assert len(hits) == 1
    assert hits[0]["reason"] == "malformed-env"


def test_unresolved_env_var_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "cve": {"command": "python3", "args": ["-m", "a"],
                "env": {"KEY": "${MISSING_VAR}"}},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    hits = _skipped(elog, "cve")
    assert len(hits) == 1
    assert hits[0]["reason"] == "unresolved-env"


def test_spawn_failed_emits_mcp_server_skipped():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "arsenal": {"command": "python3", "args": ["-m", "a"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_ExplodingSession, event_log=elog)
    hits = _skipped(elog, "arsenal")
    assert len(hits) == 1
    assert hits[0]["reason"] == "spawn-failed"
    assert "boom" in hits[0]["exc"]


def test_no_event_log_does_not_raise_on_any_skip_path():
    """event_log=None (the default in several non-TUI call sites) must never
    crash __init__ -- every skip site's emit is best-effort."""
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["${MISSING}"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=None)


def test_arsenal_absent_but_required_by_allowed_tools_raises_human_needed_alarm():
    """allowed_tools explicitly lists mcp__arsenal__* patterns, but the
    registry has no 'arsenal' entry at all -> arsenal can never be built ->
    this must raise a critical human_needed alarm, not silently proceed."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__arsenal__sqlmap", "mcp__rag__*"],
              event_log=elog)
    alarms = [kw.get("detail", {}) for kind, kw in elog.events
              if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["severity"] == "critical"
    assert alarms[0]["reason"] == "arsenal_mcp_required_but_absent"


def test_arsenal_absent_but_unrestricted_allowed_tools_raises_no_alarm():
    """allowed_tools=None (unrestricted) + arsenal missing from the registry
    is an ordinary registry shape (e.g. a synthetic test registry), not the
    'explicitly required yet absent' misconfiguration -- must not alarm."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=None, event_log=elog)
    alarms = [kind for kind, kw in elog.events if kind == "human_needed"]
    assert alarms == []


def test_arsenal_present_raises_no_alarm_even_when_required():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "arsenal": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__arsenal__sqlmap"], event_log=elog)
    alarms = [kind for kind, kw in elog.events if kind == "human_needed"]
    assert alarms == []


# -- Task 6: thread the EventLog into McpBridge, the production (post-hoc) way --

class _EnvCapturingSession:
    """Spawns fine, records the `env` kwarg it was given -- exercises the
    PYTHONPATH-prepend path without touching a real process."""
    def __init__(self, argv, *, timeout, env=None):
        self.env = env or {}

    def list_tools(self):
        return [{"name": "noop", "description": "", "inputSchema": {}}]

    def call_tool(self, tool, args):
        return "ok"

    def close(self):
        pass


def test_deepseek_provider_built_like_make_provider_then_wired_still_surfaces_events(tmp_path):
    """The real production ordering, end to end: `orchestrator.py::_make_provider`
    builds `DeepSeekProvider(in_scope, mcp_config=mcp_config, allowed_tools=...)`
    with NO `event_log` kwarg; `orchestrator.py:1623` only sets
    `provider.event_log = elog` afterwards. Probe result (plan): wired this way
    the emitted list was `[]`; passed at construction it was
    `['mcp_server_skipped', 'mcp_server_skipped', 'human_needed']`. This test
    builds the provider exactly the first way and must see the second result."""
    import json as _json

    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    mcp_config = tmp_path / "mcp.json"
    mcp_config.write_text(_json.dumps({"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}))
    provider = DeepSeekProvider(["api.t.com"], mcp_config=str(mcp_config),
                                allowed_tools=["mcp__arsenal__sqlmap"])
    elog = _FakeEventLog()
    provider.event_log = elog           # the real wiring order: after construction
    skipped = _skipped(elog, "rag")
    assert len(skipped) == 1
    assert skipped[0]["reason"] == "filtered"
    alarms = [kw.get("detail", {}) for kind, kw in elog.events if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "arsenal_mcp_required_but_absent"


def test_bridge_built_without_event_log_then_attached_still_surfaces_skip_and_alarm():
    """Mirrors the REAL production ordering (`orchestrator.py::_make_provider`
    builds the bridge with no `event_log`; `provider.event_log = elog` wires it
    in only after construction, `orchestrator.py:1623`). A bridge built this way
    must still surface both the `mcp_server_skipped` records from `_build` and
    the `human_needed` arsenal-required-but-absent alarm once the log attaches --
    today both are buffered during `__init__` (when `_event_log is None`) and
    must be drained by `attach_event_log`, not silently dropped on the floor."""
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession,
                       allowed_tools=["mcp__arsenal__sqlmap"], event_log=None)
    elog = _FakeEventLog()
    bridge.attach_event_log(elog)
    skipped = _skipped(elog, "rag")
    assert len(skipped) == 1
    assert skipped[0]["reason"] == "filtered"
    alarms = [kw.get("detail", {}) for kind, kw in elog.events if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "arsenal_mcp_required_but_absent"


def test_malformed_command_type_skips_only_that_server():
    """A non-str `command` must not raise out of `__init__` and kill every
    sibling server -- today `_resolve` runs a regex `.sub` against it and
    TypeErrors, which propagates straight out of `_build`."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "bad": {"command": 123, "args": ["-m", "x"]},
        "healthy": {"command": "python3", "args": ["-m", "x"]},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    assert "healthy" in bridge._sessions
    assert "bad" not in bridge._sessions
    hits = _skipped(elog, "bad")
    assert len(hits) == 1
    assert hits[0]["reason"] == "malformed-argv"


def test_bare_string_args_skips_only_that_server():
    """A bare string `args` (instead of a list) is silently expanded character
    by character via `list(cfg.get("args", []))` today -- must instead skip
    just this server with reason 'malformed-argv'."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "bad": {"command": "python3", "args": "-m amaterasu.x"},
        "healthy": {"command": "python3", "args": ["-m", "x"]},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    assert "healthy" in bridge._sessions
    assert "bad" not in bridge._sessions
    hits = _skipped(elog, "bad")
    assert len(hits) == 1
    assert hits[0]["reason"] == "malformed-argv"


def test_args_list_with_non_str_member_skips_only_that_server():
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "bad": {"command": "python3", "args": ["-m", 7]},
        "healthy": {"command": "python3", "args": ["-m", "x"]},
    }}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
    assert "healthy" in bridge._sessions
    assert "bad" not in bridge._sessions
    hits = _skipped(elog, "bad")
    assert len(hits) == 1
    assert hits[0]["reason"] == "malformed-argv"


def test_non_dict_registry_entry_skips_only_that_server():
    """Round-1 review finding 2: a registry entry that is a bare str/list/null
    instead of an object used to raise `AttributeError` out of `cfg.get(...)`
    (the FIRST statement touching `cfg` in `_build`), BEFORE the existing
    malformed-argv isinstance check ever ran -- killing every already-resolved
    sibling server, not just the malformed one. Probes the three shapes the
    finding names: str, list, None."""
    for bad_cfg in ("python3 -m amaterasu.rag.mcp_server", ["python3", "-m", "x"], None):
        elog = _FakeEventLog()
        registry = {"mcpServers": {
            "bad": bad_cfg,
            "healthy": {"command": "python3", "args": ["-m", "x"]},
        }}
        bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=elog)
        assert "healthy" in bridge._sessions, f"sibling died for bad_cfg={bad_cfg!r}"
        assert "bad" not in bridge._sessions
        hits = _skipped(elog, "bad")
        assert len(hits) == 1
        assert hits[0]["reason"] == "malformed-argv"


# -- Task 6 round 2: a wrong-shaped `mcpServers` CONTAINER must not raise --

def test_mcp_servers_none_degrades_to_no_servers_and_still_alarms():
    """Round-2 review finding 2/3: {"mcpServers": null} used to raise
    straight out of `__init__` at `len(registry.get("mcpServers", {})) + 1`
    (`len(None)` -> TypeError) BEFORE `_build` or the arsenal alarm ever ran
    -- the caller (`DeepSeekProvider`) then saw the whole bridge construction
    fail, losing every per-server skip AND the arsenal alarm that exists to
    catch exactly this. Must degrade to zero servers instead, same as an
    empty registry, so the alarm still fires."""
    elog = _FakeEventLog()
    registry = {"mcpServers": None}
    bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession,
                       allowed_tools=["mcp__arsenal__sqlmap"], event_log=elog)
    assert bridge._sessions == {}
    alarms = [kw.get("detail", {}) for kind, kw in elog.events if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] == "arsenal_mcp_required_but_absent"


def test_mcp_servers_wrong_type_container_does_not_raise():
    """Same guard, probing the other wrong-shape containers the finding
    names: an int and a list where an object (name -> server-config) was
    expected. Must not raise out of __init__ for any of them."""
    for bad_servers in (7, ["rag"], "python3"):
        registry = {"mcpServers": bad_servers}
        bridge = McpBridge(registry=registry, env={}, spawn=_FakeSession, event_log=None)
        assert bridge._sessions == {}


def test_registry_pythonpath_prepends_to_inherited_pythonpath():
    """Registry `env.PYTHONPATH` must PREPEND to the inherited value, not
    replace it -- an operator-set PYTHONPATH must survive for every python
    MCP child. `env_is_live=False` path (explicit `env=` kwarg, as every test
    here passes) is the one under direct control: self._env already carries
    the caller's PYTHONPATH (plus the import root, prepended by
    `ensure_import_root_env` in `McpBridge.__init__`), and the registry's own
    `${AMATERASU_IMPORT_ROOT}` PYTHONPATH entry must end up IN FRONT of it,
    not instead of it."""
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"],
                "env": {"PYTHONPATH": "${AMATERASU_IMPORT_ROOT}"}},
    }}
    bridge = McpBridge(registry=registry, env={"PYTHONPATH": "/opt/custom"},
                       spawn=_EnvCapturingSession)
    session = bridge._sessions["rag"]._members[0]
    pp = session.env.get("PYTHONPATH", "")
    parts = pp.split(os.pathsep)
    assert "/opt/custom" in parts
    assert parts.index("/opt/custom") > 0        # import root stays first
    assert len(parts) == len(set(parts))          # no duplicate entries


# -- Task 8: pin that every critical human_needed reason is classified --------

import ast
from pathlib import Path

_AGENT_DIR = Path(__file__).resolve().parents[1]  # .../agent

# The pre-existing, documented default: a critical human_needed reason that
# carries no explicit `remedy` field and is not in NOT_CREDENTIALS_REASONS is
# treated as credentials-answerable (app.py's own module docstring: "a
# critical human_needed opens the credentials modal", full stop). These are
# the two REAL emit sites that rely on that default today
# (session_refresh.py:81, orchestrator.py:_auth_hunt_recover) -- Task 8's
# write-set does not touch either file, so this test enumerates them by hand
# rather than inventing a `remedy` field for sites nobody asked to change.
# A reason that is neither here nor in NOT_CREDENTIALS_REASONS is, by
# definition, UNCLASSIFIED, and the test below must fail on it.
_CREDENTIALS_ANSWERABLE_REASONS = frozenset({
    "token_dead",
    "cf_headless_refresh_disabled",
    "no_live_auth_session",
    "no_auth_session_registered",
})


def _literal_strings(node) -> list[str]:
    """Every string literal `node` could evaluate to -- a bare string
    constant, or a ternary (`IfExp`) of two further literal-string
    expressions (the only two shapes any real `reason`/`severity` value
    uses in this repo today)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return _literal_strings(node.body) + _literal_strings(node.orelse)
    return []


def _resolve_name_in_function(func_node, name: str) -> list[str]:
    """`name = <expr>` resolved to its literal string(s) by scanning
    `func_node`'s own body for the assignment (handles the
    `session_refresh.py` shape: `reason = "a" if cond else "b"` assigned one
    statement before the `emit()` call that references the bare name)."""
    for stmt in ast.walk(func_node):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id == name:
                return _literal_strings(stmt.value)
    return []


def _scan_critical_human_needed_reasons() -> dict[str, str]:
    """Every call anywhere under `agent/` (any method name -- `.emit(...)`,
    `_record_or_emit(...)`, …) whose first positional argument is the
    literal string `"human_needed"` and whose `detail` (second positional
    arg, or a `detail=` keyword) is a dict literal carrying a literal
    `"severity": "critical"` -- returns `{reason: "path:lineno"}` for every
    reason string such a call could emit. Scans the SOURCE, not a
    hand-written list of emit sites, so a new critical emit site is caught
    the moment it lands (Task 8 step 3's ruling)."""
    found: dict[str, str] = {}
    for path in sorted(_AGENT_DIR.rglob("*.py")):
        rel_parts = path.relative_to(_AGENT_DIR).parts
        if "tests" in rel_parts or path.stem.startswith("test_"):
            continue
        try:
            tree = ast.parse(path.read_text(), filename=str(path))
        except SyntaxError:
            continue
        rel = path.relative_to(_AGENT_DIR.parent)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            first = node.args[0]
            if not (isinstance(first, ast.Constant) and first.value == "human_needed"):
                continue
            detail_node = node.args[1] if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "detail":
                    detail_node = kw.value
            if not isinstance(detail_node, ast.Dict):
                continue
            severity_literals: list[str] = []
            reason_node = None
            for k, v in zip(detail_node.keys, detail_node.values):
                if isinstance(k, ast.Constant) and k.value == "severity":
                    severity_literals = _literal_strings(v)
                if isinstance(k, ast.Constant) and k.value == "reason":
                    reason_node = v
            if "critical" not in severity_literals:
                continue
            reasons = _literal_strings(reason_node) if reason_node is not None else []
            if not reasons and isinstance(reason_node, ast.Name):
                for fn in ast.walk(tree):
                    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        fn_end = fn.end_lineno or fn.lineno
                        if fn.lineno <= node.lineno <= fn_end:
                            reasons = _resolve_name_in_function(fn, reason_node.id)
            for r in reasons:
                found.setdefault(r, f"{rel}:{node.lineno}")
    return found


def test_every_critical_human_needed_reason_is_explicitly_classified():
    """Task 8 step 3 (controller ruling): every critical `human_needed`
    reason found by SCANNING `agent/**.py` must be explicitly classified --
    either credentials-answerable (`_CREDENTIALS_ANSWERABLE_REASONS` above)
    or in `credentials.NOT_CREDENTIALS_REASONS` (the operator-only
    denylist). An unclassified reason here means a future critical alarm
    will silently default to opening the credentials modal -- the exact
    mistraining this task exists to end, for the second time."""
    from amaterasu.agent.tui.widgets.credentials import NOT_CREDENTIALS_REASONS

    found = _scan_critical_human_needed_reasons()
    assert found, ("scanner found zero critical human_needed emit sites -- "
                   "it no longer matches this repo's emit shape, check it "
                   "before trusting a green run of this test")
    unclassified = {
        reason: loc for reason, loc in found.items()
        if reason not in NOT_CREDENTIALS_REASONS
        and reason not in _CREDENTIALS_ANSWERABLE_REASONS
    }
    assert not unclassified, (
        f"critical human_needed reason(s) not explicitly classified "
        f"(add to NOT_CREDENTIALS_REASONS or to this test's "
        f"_CREDENTIALS_ANSWERABLE_REASONS): {unclassified}")
