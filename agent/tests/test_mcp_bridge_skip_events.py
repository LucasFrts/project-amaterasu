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


def _resolve_name(tree, func_node, name: str) -> list[str]:
    """`name = <expr>` resolved to literal string(s): first inside the
    enclosing function (a local reassignment), then anywhere else in the
    module (review round-1 finding 6, shape (b): a module-level constant
    such as `SEV = "critical"` referenced by Name from inside a
    function)."""
    if func_node is not None:
        lits = _resolve_name_in_function(func_node, name)
        if lits:
            return lits
    for stmt in ast.walk(tree):
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            tgt = stmt.targets[0]
            if isinstance(tgt, ast.Name) and tgt.id == name:
                lits = _literal_strings(stmt.value)
                if lits:
                    return lits
    return []


class _DictLike:
    """A minimal stand-in for `ast.Dict` (`.keys`/`.values` only) so
    `dict(reason=..., severity=...)` calls can be fed through the same
    key/value scan as a real dict literal (finding 6, shape (c))."""

    def __init__(self, keys, values):
        self.keys = keys
        self.values = values


class _Ambiguous:
    """Sentinel returned by `_resolve_dict_node` when it found *something*
    for a Name-bound `detail` but cannot safely collapse it to one dict
    literal: either the Name is bound to more than one distinct dict
    literal in the same scope (review round-2 finding 1, shape (b): two
    `detail = {...}` assignments in one function -- walk order would
    otherwise pick whichever comes first and silently drop the other), or
    the Name is mutated via item assignment (`d["severity"] = ...`) after
    its initial binding (round-2 finding 3, shape (a): `d = {}` then
    `d["reason"] = ...`; the initial literal is correct but incomplete, so
    trusting it would silently miss a critical severity/reason set later).
    Callers MUST treat this the same as `unanalyzable`, never as "this
    Name is not a dict" -- that would re-open the exact silent-drop this
    sentinel exists to close."""

    def __init__(self, reason: str):
        self.reason = reason


def _dict_signature(d):
    """A comparable fingerprint for a resolved dict-like node, used only to
    tell whether two Name-bound assignments are the SAME literal shape
    (e.g. re-walked via nested scopes) or genuinely DIFFERENT literals."""
    keys = tuple(
        k.value if isinstance(k, ast.Constant) else (ast.dump(k) if k is not None else None)
        for k in d.keys
    )
    values = tuple(ast.dump(v) for v in d.values)
    return (keys, values)


def _resolve_dict_node(value_node, tree, func_node):
    """Resolve `value_node` to something with `.keys`/`.values` like an
    `ast.Dict`: itself if it already is one; `dict(k=v, ...)` unwrapped
    into the same shape (shape (c)); or -- for `detail = {...}` then
    `emit(..., detail)` -- the dict literal assigned to the Name it
    references, searched in the enclosing function first, then the module
    (shape (a)/(b)). Returns `None` when no dict literal can be found at
    all, which the caller must treat as UNANALYZABLE, not "no critical
    human_needed here" (finding 6's whole point). Returns an `_Ambiguous`
    instance (also UNANALYZABLE) when the Name resolves to more than one
    distinct dict literal, or was mutated via item assignment after
    creation (review round-2 findings 1 and 3)."""
    if isinstance(value_node, ast.Dict):
        return value_node
    if (isinstance(value_node, ast.Call) and isinstance(value_node.func, ast.Name)
            and value_node.func.id == "dict" and not value_node.args):
        keys = [ast.Constant(value=kw.arg) if kw.arg else None for kw in value_node.keywords]
        values = [kw.value for kw in value_node.keywords]
        return _DictLike(keys, values)
    if isinstance(value_node, ast.Name):
        for scope in ([func_node] if func_node is not None else []) + [tree]:
            matches = []
            for stmt in ast.walk(scope):
                if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                    tgt = stmt.targets[0]
                    if isinstance(tgt, ast.Name) and tgt.id == value_node.id:
                        resolved = _resolve_dict_node(stmt.value, tree, func_node)
                        if resolved is not None and not isinstance(resolved, _Ambiguous):
                            matches.append(resolved)
            mutated = any(
                isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
                and isinstance(stmt.targets[0], ast.Subscript)
                and isinstance(stmt.targets[0].value, ast.Name)
                and stmt.targets[0].value.id == value_node.id
                for stmt in ast.walk(scope)
            )
            if mutated and matches:
                return _Ambiguous(
                    f"detail Name {value_node.id!r} mutated via item "
                    f"assignment after creation")
            if not matches:
                continue
            if len({_dict_signature(m) for m in matches}) > 1:
                return _Ambiguous(
                    f"detail Name {value_node.id!r} bound to "
                    f"{len(matches)} different dict literals")
            return matches[0]
    return None


def _scan_critical_human_needed_reasons(root: Path | None = None):
    """Every call anywhere under `agent/` (any method name -- `.emit(...)`,
    `_record_or_emit(...)`, …) whose `human_needed` marker is the literal
    first positional arg OR a `type=`/`kind=` keyword (finding 6, shape
    (e)), and whose `detail` resolves (directly, via a Name, or via a bare
    `dict(...)` call) to a dict literal carrying a literal (or
    Name-resolved) `"severity": "critical"`.

    Returns `(found, remedied, unanalyzable)`:
      - `found`: `{reason: "path:lineno"}` for every reason string such a
        call could emit.
      - `remedied`: the subset of those reasons whose OWN emit site
        declares `detail["remedy"]` as `"operator"` or `"credentials"`
        (Task 8 step 2's mechanism) -- classified by the emit site itself,
        independent of either denylist (review round-1 finding 2).
      - `unanalyzable`: locations the scanner found a `human_needed`-typed
        call at but could NOT statically resolve far enough to know
        whether it is a critical reason or not (an unresolvable detail
        Name, a `**` spread, an unresolvable severity/reason value such as
        an f-string) -- these must fail the pin LOUDLY instead of
        silently vanishing from `found` (finding 6).

    Takes an optional `root` so tests can point it at a scratch tree
    instead of the real `agent/` package (review round-1 finding 2's own
    repro); defaults to `_AGENT_DIR`."""
    found: dict[str, str] = {}
    remedied: set[str] = set()
    unanalyzable: list[str] = []

    def _resolve(value_node, tree, fn_node):
        if value_node is None:
            return []
        lits = _literal_strings(value_node)
        if lits:
            return lits
        if isinstance(value_node, ast.Name):
            return _resolve_name(tree, fn_node, value_node.id)
        return []

    root = root or _AGENT_DIR
    for path in sorted(root.rglob("*.py")):
        rel_parts = path.relative_to(root).parts
        if "tests" in rel_parts or path.stem.startswith("test_"):
            continue
        try:
            rel = path.relative_to(root.parent)
        except ValueError:
            rel = path
        try:
            tree = ast.parse(path.read_text(), filename=str(path))
        except SyntaxError:
            # An unparseable file (e.g. live merge-conflict markers) is NOT
            # "no human_needed here" -- it is unknown, and any critical
            # emit site it holds must fail loud, not vanish (review round-2
            # finding 2, leg (1)).
            unanalyzable.append(f"{rel} (unparseable)")
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            kind_node = node.args[0] if node.args else None
            if kind_node is None:
                for kw in node.keywords:
                    if kw.arg in ("type", "kind"):
                        kind_node = kw.value
            if not (isinstance(kind_node, ast.Constant) and kind_node.value == "human_needed"):
                continue
            loc = f"{rel}:{node.lineno}"
            fn_node = None
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn_end = fn.end_lineno or fn.lineno
                    if fn.lineno <= node.lineno <= fn_end:
                        fn_node = fn
            detail_node = node.args[1] if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "detail":
                    detail_node = kw.value
            if detail_node is None:
                # A call-level `**kwargs` spread (`emit('human_needed',
                # **payload)` or `emit(**{'detail': payload})`) can smuggle
                # a `detail=` in without a literal keyword this scanner can
                # see -- that is unknown, not "no detail at all" (review
                # round-2 findings 2 leg (4) and 3 leg (b)).
                if any(kw.arg is None for kw in node.keywords):
                    unanalyzable.append(
                        f"{loc} (call uses a ** kwargs spread with no "
                        f"literal detail keyword visible)")
                continue
            resolved = _resolve_dict_node(detail_node, tree, fn_node)
            if resolved is None:
                unanalyzable.append(
                    f"{loc} (detail could not be resolved to a dict literal)")
                continue
            if isinstance(resolved, _Ambiguous):
                unanalyzable.append(f"{loc} ({resolved.reason})")
                continue
            if any(k is None for k in resolved.keys):
                # `{**base, ...}` -- severity/reason could be hiding inside
                # `base`, which this scanner cannot see into.
                unanalyzable.append(
                    f"{loc} (detail dict contains a ** spread; "
                    f"severity/reason not statically provable)")
                continue
            items = [(k.value, v) for k, v in zip(resolved.keys, resolved.values)
                     if isinstance(k, ast.Constant)]
            severity_node = next((v for k, v in items if k == "severity"), None)
            reason_node = next((v for k, v in items if k == "reason"), None)
            remedy_node = next((v for k, v in items if k == "remedy"), None)

            severity_literals = _resolve(severity_node, tree, fn_node)
            if "critical" not in severity_literals:
                if severity_node is not None and not severity_literals:
                    unanalyzable.append(
                        f"{loc} (severity value not statically resolvable)")
                continue

            remedy_literals = _resolve(remedy_node, tree, fn_node)
            if remedy_node is not None and not remedy_literals:
                unanalyzable.append(
                    f"{loc} (remedy value not statically resolvable)")
                continue

            reasons = _resolve(reason_node, tree, fn_node)
            if reason_node is not None and not reasons:
                unanalyzable.append(
                    f"{loc} (reason value not statically resolvable)")
                continue
            if not reasons:
                if remedy_literals:
                    # No `reason` key at all, but a declared remedy alone is
                    # still a classification signal worth recording.
                    reasons = [f"<no-reason:{loc}>"]
                else:
                    # A critical detail with neither a resolvable `reason`
                    # nor a `remedy` is the defect itself (review round-2
                    # findings 1 leg (a) and 2 leg (3)): at runtime
                    # `is_credentials_actionable({"severity": "critical"})`
                    # is True, so it would auto-open the credentials modal
                    # for an alarm no credential can answer. Fail the pin
                    # loudly instead of silently producing zero reasons.
                    unanalyzable.append(
                        f"{loc} (critical human_needed with no statically "
                        f"resolvable reason and no remedy)")
                    continue

            for r in reasons:
                found.setdefault(r, loc)
                if remedy_literals and remedy_literals[0] in ("operator", "credentials"):
                    remedied.add(r)
    return found, remedied, unanalyzable


def test_every_critical_human_needed_reason_is_explicitly_classified():
    """Task 8 step 3 (controller ruling): every critical `human_needed`
    reason found by SCANNING `agent/**.py` must be explicitly classified --
    either credentials-answerable (`_CREDENTIALS_ANSWERABLE_REASONS` above),
    in `credentials.NOT_CREDENTIALS_REASONS` (the operator-only denylist),
    or carrying its own `remedy` declaration at the emit site (review
    round-1 finding 2 -- the denylist is back-compat only, a new site does
    not have to be told there twice). An unclassified reason here means a
    future critical alarm will silently default to opening the credentials
    modal -- the exact mistraining this task exists to end, for the second
    time. A location the scanner could not statically resolve at all is a
    separate failure (finding 6): it must be fixed loudly, not silently
    dropped from `found`."""
    from amaterasu.agent.tui.widgets.credentials import NOT_CREDENTIALS_REASONS

    found, remedied, unanalyzable = _scan_critical_human_needed_reasons()
    assert found, ("scanner found zero critical human_needed emit sites -- "
                   "it no longer matches this repo's emit shape, check it "
                   "before trusting a green run of this test")
    assert not unanalyzable, (
        f"critical human_needed emit site(s) the scanner could not "
        f"statically classify -- fix the shape (or teach the scanner to "
        f"resolve it) rather than let it go unseen: {unanalyzable}")
    unclassified = {
        reason: loc for reason, loc in found.items()
        if reason not in NOT_CREDENTIALS_REASONS
        and reason not in _CREDENTIALS_ANSWERABLE_REASONS
        and reason not in remedied
    }
    assert not unclassified, (
        f"critical human_needed reason(s) not explicitly classified "
        f"(add to NOT_CREDENTIALS_REASONS, to this test's "
        f"_CREDENTIALS_ANSWERABLE_REASONS, or declare detail['remedy'] at "
        f"the emit site): {unclassified}")


def test_scanner_classifies_via_declared_remedy_without_denylist_entry(tmp_path):
    """Review round-1 finding 2's own repro: a NEW emit site that declares
    `remedy` at the emit site (the canonical shape Task 8 step 2
    introduced) must be accepted as explicitly classified even though its
    reason is in neither `NOT_CREDENTIALS_REASONS` nor this test file's
    `_CREDENTIALS_ANSWERABLE_REASONS`. Fails red (reason shows up as
    unclassified) if the scanner never reads `detail["remedy"]`."""
    (tmp_path / "new_site.py").write_text(
        "def f(elog):\n"
        "    elog.emit('human_needed', detail={'reason': 'brand_new_operator_thing', "
        "'severity': 'critical', 'remedy': 'operator'})\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert unanalyzable == []
    assert "brand_new_operator_thing" in found
    assert "brand_new_operator_thing" in remedied


def test_scanner_flags_unanalyzable_shapes_instead_of_silently_skipping(tmp_path):
    """Review round-1 finding 6's own repro: six emit shapes the original
    scanner silently skipped (so a critical reason hiding behind one of
    them would never be caught by the pin). Each must now either resolve
    correctly or land in `unanalyzable` -- never just vanish from `found`
    with no trace."""
    (tmp_path / "shapes.py").write_text(
        "SEV_MODULE_CONST = 'critical'\n"
        "def a(elog, unresolvable_detail):\n"
        "    elog.emit('human_needed', detail=unresolvable_detail)\n"
        "def b(elog):\n"
        "    detail = {'reason': 'b_reason', 'severity': 'critical'}\n"
        "    elog.emit('human_needed', detail)\n"
        "def c(elog):\n"
        "    elog.emit('human_needed', detail=dict(reason='c_reason', severity='critical'))\n"
        "def d(elog, base):\n"
        "    elog.emit('human_needed', detail={**base, 'reason': 'd_reason', 'severity': 'critical'})\n"
        "def e(elog):\n"
        "    elog.emit(type='human_needed', detail={'reason': 'e_reason', 'severity': 'critical'})\n"
        "def f(elog, who):\n"
        "    elog.emit('human_needed', detail={'reason': f'{who}_reason', 'severity': 'critical'})\n"
        "def g(elog):\n"
        "    elog.emit('human_needed', detail={'reason': 'g_reason', 'severity': SEV_MODULE_CONST})\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    # (b) detail bound to a local Name whose dict IS findable, (c) a bare
    # `dict(...)` call, (e) a `type=` keyword, and a Name severity resolved
    # to a module-level constant: all four must resolve and land in `found`.
    assert "b_reason" in found
    assert "c_reason" in found
    assert "e_reason" in found
    assert "g_reason" in found
    # (a) an unresolvable detail Name and (d) a `**` spread and (f) an
    # f-string reason: none of these may be silently dropped -- each must
    # surface in `unanalyzable` and none of their reasons may appear in
    # `found` (which would mean the scanner guessed instead of failing loud).
    assert "d_reason" not in found
    assert "f_reason" not in found
    assert len(unanalyzable) >= 3


def test_scanner_flags_critical_detail_with_no_reason_and_no_remedy(tmp_path):
    """Review round-2 finding 1 leg (a) / finding 2 leg (3): a critical
    detail with neither a `reason` key nor a `remedy` key used to produce
    `reasons = []` and silently contribute NOTHING to either `found` or
    `unanalyzable` -- at runtime this exact shape is the defect itself
    (`is_credentials_actionable({"severity": "critical"})` is True, so it
    auto-opens the credentials modal for an alarm no credential can
    answer). Fails red (reason is absent from both `found` and
    `unanalyzable`, i.e. invisible) without the fix."""
    (tmp_path / "reasonless.py").write_text(
        "def f(elog):\n"
        "    elog.emit('human_needed', {'severity': 'critical', "
        "'action': 'fix the proxy'})\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert found == {}
    assert len(unanalyzable) == 1
    assert "no statically resolvable reason and no remedy" in unanalyzable[0]


def test_scanner_flags_name_bound_to_two_different_detail_dicts(tmp_path):
    """Review round-2 finding 1 leg (b): one function with two distinct
    `detail = {...}` assignments (one info, one critical) feeding two
    different `emit()` calls used to have `_resolve_dict_node` walk-order
    pick whichever assignment it hit first for BOTH call sites, so the
    critical reason could vanish from `found` with nothing in
    `unanalyzable` either. Fails red (the critical reason is silently
    absent, no unanalyzable entry) without the fix."""
    (tmp_path / "twodicts.py").write_text(
        "def f(elog, cond):\n"
        "    if cond:\n"
        "        detail = {'reason': 'info_thing', 'severity': 'info'}\n"
        "    else:\n"
        "        detail = {'reason': 'critical_unclassified_thing', "
        "'severity': 'critical'}\n"
        "    elog.emit('human_needed', detail)\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert "critical_unclassified_thing" not in found
    assert any("different dict literals" in u for u in unanalyzable)


def test_scanner_flags_unparseable_file_instead_of_skipping_it(tmp_path):
    """Review round-2 finding 2 leg (1): a file with a syntax error (e.g.
    live merge-conflict markers) used to be `continue`d with no trace at
    all, so any critical `human_needed` site it holds contributes nothing
    to `found` OR `unanalyzable`. Fails red (no unanalyzable entry for the
    broken file) without the fix."""
    (tmp_path / "broken.py").write_text(
        "def f(elog):\n"
        "<<<<<<< ours\n"
        "    elog.emit('human_needed', detail={'severity': 'critical'})\n"
        "=======\n"
        "    pass\n"
        ">>>>>>> theirs\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert any("unparseable" in u for u in unanalyzable)


def test_scanner_flags_dict_call_with_kwargs_spread(tmp_path):
    """Review round-2 finding 1 leg (part of the suggested fix) / finding 2
    leg (2): `detail=dict(**base, severity="critical")` -- the `dict(...)`
    unwrapper used to filter `if kw.arg`, silently dropping the `**base`
    keyword and treating the dict as fully resolved (no `reason`, no
    `remedy`, severity critical) even though `base` could be hiding
    anything. Fails red (no unanalyzable entry, nothing in found) without
    the fix."""
    (tmp_path / "dictspread.py").write_text(
        "def f(elog, base):\n"
        "    elog.emit('human_needed', detail=dict(**base, severity='critical'))\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert found == {}
    assert any("** spread" in u for u in unanalyzable)


def test_scanner_flags_call_level_kwargs_spread_with_no_detail_keyword(tmp_path):
    """Review round-2 finding 2 leg (4) / finding 3 leg (b):
    `elog.emit('human_needed', **payload)` has no literal `detail=`
    keyword at all, so `detail_node is None` used to `continue` silently
    even though `payload` could carry a critical `detail`. Covers both the
    plain `**payload` call-kwargs spread and the `**{'detail': payload}`
    variant. Fails red (no unanalyzable entry) without the fix."""
    (tmp_path / "callspread.py").write_text(
        "def f(elog, payload):\n"
        "    elog.emit('human_needed', **payload)\n"
        "def g(elog, payload):\n"
        "    elog.emit('human_needed', **{'detail': payload})\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert found == {}
    assert len(unanalyzable) == 2
    assert all("kwargs spread" in u for u in unanalyzable)


def test_scanner_flags_item_assigned_detail_name_as_unanalyzable(tmp_path):
    """Review round-2 finding 3 leg (a): `d = {}` then `d["reason"] = ...;
    d["severity"] = "critical"` then `emit(detail=d)` -- `_resolve_dict_node`
    resolved the Name to the empty `{}` literal, found no `severity` key,
    and the scanner silently `continue`d (no unanalyzable entry, nothing in
    found) even though `d` plainly carries a critical reason by the time it
    is emitted. Fails red (silently dropped) without the fix."""
    (tmp_path / "itemassign.py").write_text(
        "def oops1(elog):\n"
        "    d = {}\n"
        "    d['reason'] = 'sneaky_itemassign_critical'\n"
        "    d['severity'] = 'critical'\n"
        "    elog.emit('human_needed', detail=d)\n"
    )
    found, remedied, unanalyzable = _scan_critical_human_needed_reasons(root=tmp_path)
    assert "sneaky_itemassign_critical" not in found
    assert any("mutated via item assignment" in u for u in unanalyzable)
