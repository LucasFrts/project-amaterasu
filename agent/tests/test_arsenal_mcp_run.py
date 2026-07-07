import amaterasu.agent.mcp.arsenal_mcp_server as srv
from amaterasu.arsenal.runner import ToolResult


class _Spy:
    def __init__(self, res): self.res = res; self.kw = None
    def __call__(self, name, target, extra_args=(), scope_file=None,
                 confirm=False, **kw):
        self.kw = {"name": name, "target": target, "extra_args": extra_args,
                   "scope_file": scope_file, "confirm": confirm, **kw}
        return self.res


def _ok(name="nuclei"):
    return ToolResult(name, "https://h", "cmd", 0, stdout="[x] hit", ran=True, scope_ok=True)


def test_run_passes_scope_file_and_egress(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.setenv("AMATERASU_EGRESS", "proxy")
    spy = _Spy(_ok()); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("nuclei", "https://h", ["-t", "cves/"])
    assert spy.kw["scope_file"] == "/tmp/scope"
    assert spy.kw["egress"] == "proxy"
    assert spy.kw["extra_args"] == ("-t", "cves/")
    assert out["tool"] == "nuclei" and out["finding_count"] == 1


def test_run_refuses_when_scope_file_unset(monkeypatch):
    monkeypatch.delenv("AMATERASU_SCOPE_FILE", raising=False)
    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("nuclei", "https://h", [])
    assert called["n"] == 0
    assert out["ran"] is False and "no scope" in out["raw"].lower()


def test_aggressive_default_on_with_confirm_and_rails(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.delenv("AMATERASU_ARSENAL_SAFE_MODE", raising=False)
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("sqlmap", "https://h/?id=1", ["-p", "id"],
                   justification="confirmed error-based SQLi on id")
    assert spy.kw["confirm"] is True                       # vetted -> confirm granted
    ea = list(spy.kw["extra_args"])
    assert "--batch" in ea and "--level=1" in ea and "--risk=1" in ea  # safe defaults injected
    assert "-p" in ea and "id" in ea                       # caller args preserved


def test_aggressive_refuses_destructive_flag(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("sqlmap", "https://h/?id=1", ["--os-shell"],
                   justification="try shell")
    assert called["n"] == 0                                # never reached the runner
    assert out["ran"] is False and "os-shell" in out["raw"]


def test_aggressive_refuses_empty_justification(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool", lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("sqlmap", "https://h/?id=1", ["-p", "id"], justification="  ")
    assert called["n"] == 0 and out["ran"] is False
    assert "justification" in out["raw"].lower()


def test_safe_mode_reverts_aggressive_to_human_confirm(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.setenv("AMATERASU_ARSENAL_SAFE_MODE", "1")
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    srv._run("sqlmap", "https://h/?id=1", ["-p", "id"], justification="real lead")
    assert spy.kw["confirm"] is False                      # runner will refuse (125)


def test_aggressive_call_is_audited(monkeypatch, tmp_path):
    ev = tmp_path / "events.jsonl"
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    monkeypatch.setenv("AMATERASU_EVENTS_FILE", str(ev))
    monkeypatch.setattr(srv, "run_tool", _Spy(_ok("sqlmap")))
    srv._run("sqlmap", "https://h/?id=1", ["-p", "id"], justification="confirmed SQLi")
    import json as _j
    rec = _j.loads(ev.read_text().splitlines()[-1])
    assert rec["type"] == "arsenal_aggressive" and rec["tool"] == "sqlmap"
    assert rec["justification"] == "confirmed SQLi"


def test_sqlmap_allowlist_refuses_destructive_and_exfil_flags(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    for bad_flag in ("--sql-query", "--eval", "--dump", "--dump-table",
                     "--passwords", "--frobnicate",
                     # code-load / egress-bypass vectors
                     "--tamper", "--proxy",
                     # dangerous lowercase shorts that must NOT collide with the
                     # safe uppercase enumeration targeting flags -D/-T/-C
                     "-a", "-c", "-d", "-t"):
        called = {"n": 0}
        monkeypatch.setattr(srv, "run_tool",
                             lambda *a, **k: called.__setitem__("n", called["n"] + 1))
        out = srv._run("sqlmap", "https://h/?id=1", [bad_flag, "id"],
                       justification="try it")
        assert called["n"] == 0, f"{bad_flag} reached run_tool"
        assert out["ran"] is False
        assert "allowlist" in out["raw"].lower() or bad_flag.lstrip("-") in out["raw"].lower()


def test_sqlmap_allowlist_permits_enumeration_flags(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("sqlmap", "https://h/?id=1", ["-p", "id", "--dbs"],
                   justification="confirmed error-based SQLi on id")
    ea = list(spy.kw["extra_args"])
    assert "-p" in ea and "id" in ea and "--dbs" in ea
    assert "--batch" in ea and "--level=1" in ea and "--risk=1" in ea
    assert out["ran"] is True


def test_sqlmap_allowlist_case_sensitive_enumeration_shorts(monkeypatch):
    # -D/-T/-C (enumerate database/table/column, metadata only) are permitted;
    # their lowercase forms are dangerous and must be refused — proving the match
    # is case-sensitive and not folding -D onto the allowed-looking -d.
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("sqlmap", "https://h/?id=1",
                   ["-p", "id", "-D", "app", "-T", "users", "-C", "email"],
                   justification="enumerate schema to confirm impact")
    ea = list(spy.kw["extra_args"])
    assert "-D" in ea and "-T" in ea and "-C" in ea
    assert out["ran"] is True

    called = {"n": 0}
    monkeypatch.setattr(srv, "run_tool",
                        lambda *a, **k: called.__setitem__("n", called["n"] + 1))
    out = srv._run("sqlmap", "https://h/?id=1", ["-d", "mysql://u:p@h/db"],
                   justification="direct connect")
    assert called["n"] == 0 and out["ran"] is False


def test_sqlmap_allowlist_permits_numeric_looking_value(monkeypatch):
    monkeypatch.setenv("AMATERASU_SCOPE_FILE", "/tmp/scope")
    spy = _Spy(_ok("sqlmap")); monkeypatch.setattr(srv, "run_tool", spy)
    out = srv._run("sqlmap", "https://h/?id=1", ["--time-sec", "5"],
                   justification="tuning for confirm")
    ea = list(spy.kw["extra_args"])
    assert "--time-sec" in ea and "5" in ea
    assert out["ran"] is True
