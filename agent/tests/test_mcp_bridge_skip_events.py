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
    def __init__(self, argv, *, timeout, env=None, cwd=None):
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
    def __init__(self, argv, *, timeout, env=None, cwd=None):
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
    def __init__(self, argv, *, timeout, env=None, cwd=None):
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
    # Finish task 1 (lazy pool fill): construction's own list_tools() call
    # spawns a disposable PROBE (not added to `_members`); the real pool
    # member fills lazily on the first real call_tool.
    bridge.call("mcp__rag__noop", {})
    session = bridge._sessions["rag"]._members[0]
    pp = session.env.get("PYTHONPATH", "")
    parts = pp.split(os.pathsep)
    assert "/opt/custom" in parts
    assert parts.index("/opt/custom") > 0        # import root stays first
    assert len(parts) == len(set(parts))          # no duplicate entries



# -- Task 10 (controller ruling): replace Task 8's AST pin with a declared
# remedy registry -------------------------------------------------------
#
# Every one of Task 8's six surviving review findings was a defect in the
# AST source-scanner itself (name resolution across function boundaries,
# walk-order ambiguity, a mutation guard that only recognised
# `ast.Subscript`, `remedied` tracked per reason-string instead of per
# emit-site), never in the product. Statically recovering an arbitrary
# Python value is unbounded, and doing it inside a test means every shape
# it misses is a SILENT pass. So the invariant moves from "a test that
# scans the source" to "a lookup the emit site cannot route around":
# `HUMAN_NEEDED_REMEDY` (`agent/deepseek/mcp_bridge.py`) is the single
# declared mapping from reason -> remedy, and `human_needed_detail()`
# raises `KeyError` for any reason not in it -- a reason can only ever
# reach `elog.emit("human_needed", ...)` already classified, by
# construction. `session_refresh.py`/`orchestrator.py`'s two REAL
# emit sites that predate this mapping (`token_dead`,
# `cf_headless_refresh_disabled`, `no_live_auth_session`,
# `no_auth_session_registered`) are untouched -- Task 10's write-set does
# not include either file -- and keep behaving exactly as before via
# `credentials.NOT_CREDENTIALS_REASONS`'s back-compat default.

from amaterasu.agent.deepseek.mcp_bridge import (HUMAN_NEEDED_REMEDY,
                                                  human_needed_detail)


def test_human_needed_remedy_mapping_entries_are_all_valid():
    """Every declared reason maps to exactly one of the two remedies the
    UI (`credentials.is_credentials_actionable`) knows how to act on. A
    third value would silently fail-closed in the UI (treated as NOT
    credentials-answerable) -- catch the typo here instead."""
    assert HUMAN_NEEDED_REMEDY, "mapping must not be empty"
    for reason, remedy in HUMAN_NEEDED_REMEDY.items():
        assert remedy in ("operator", "credentials"), (
            f"reason {reason!r} has an invalid remedy {remedy!r}")


def test_human_needed_detail_refuses_unknown_reason():
    """The whole point of the mapping replacing the AST pin: an
    unclassified reason cannot be emitted at all -- a KeyError at the call
    site, not a test that may or may not notice."""
    import pytest

    with pytest.raises(KeyError):
        human_needed_detail("some_reason_nobody_declared")


def test_human_needed_detail_builds_a_classified_critical_record():
    detail = human_needed_detail("arsenal_mcp_required_but_absent",
                                 action="check arsenal MCP server spawn")
    assert detail["reason"] == "arsenal_mcp_required_but_absent"
    assert detail["severity"] == "critical"
    assert detail["remedy"] == "operator"
    assert detail["action"] == "check arsenal MCP server spawn"


def test_arsenal_absent_alarm_detail_comes_from_the_declared_mapping():
    """The real `_alarm_if_arsenal_required_but_absent` emit site must route
    through the mapping rather than hand-rolling its own `remedy` literal --
    probing the actual record (not just `human_needed_detail` in isolation)
    so a future edit that bypasses the helper is caught here."""
    elog = _FakeEventLog()
    registry = {"mcpServers": {
        "rag": {"command": "python3", "args": ["-m", "x"]},
    }}
    McpBridge(registry=registry, env={}, spawn=_FakeSession,
              allowed_tools=["mcp__arsenal__sqlmap"], event_log=elog)
    alarms = [kw.get("detail", {}) for kind, kw in elog.events
              if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] in HUMAN_NEEDED_REMEDY
    assert alarms[0]["remedy"] == HUMAN_NEEDED_REMEDY[alarms[0]["reason"]]
    assert alarms[0]["remedy"] == "operator"


def test_mcp_bridge_unavailable_alarm_detail_comes_from_the_declared_mapping():
    """`provider.py`'s bridge-construction-failure alarm is the SECOND real
    emit site this mapping must cover -- it imports `human_needed_detail`
    from `mcp_bridge.py` rather than re-declaring its own remedy literal."""
    import json as _json

    from amaterasu.agent.deepseek.provider import DeepSeekProvider

    tmp = __import__("tempfile").mkdtemp()
    mcp_config = os.path.join(tmp, "mcp.json")
    with open(mcp_config, "w") as f:
        f.write("not json at all")
    log = _FakeEventLog()
    DeepSeekProvider(["api.t.com"], mcp_config=str(mcp_config), event_log=log)
    alarms = [kw.get("detail", {}) for kind, kw in log.events
              if kind == "human_needed"]
    assert len(alarms) == 1
    assert alarms[0]["reason"] in HUMAN_NEEDED_REMEDY
    assert alarms[0]["remedy"] == HUMAN_NEEDED_REMEDY[alarms[0]["reason"]]
    assert alarms[0]["remedy"] == "operator"


def test_mapping_reasons_stay_in_sync_with_the_credentials_denylist():
    """Both of this mapping's reasons were, before Task 10, hand-listed in
    `credentials.NOT_CREDENTIALS_REASONS` (Task 8's denylist). That
    denylist is now back-compat-only (for records with no `remedy` field
    at all), but every reason this mapping declares "operator" for must
    still appear there too, so an OLD record emitted before this mapping
    existed (no `remedy` key) is still classified correctly by the
    fallback path."""
    from amaterasu.agent.tui.widgets.credentials import NOT_CREDENTIALS_REASONS

    operator_reasons = {r for r, remedy in HUMAN_NEEDED_REMEDY.items()
                        if remedy == "operator"}
    assert operator_reasons <= NOT_CREDENTIALS_REASONS
