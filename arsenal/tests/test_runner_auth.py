from amaterasu.arsenal import runner


def _reg():
    return [{"name": "httpx", "engine": "kali", "invoke": "httpx -u {target} -silent",
             "header_flag": "-H", "scope_required": True, "safety": "passive"},
            {"name": "dnsx", "engine": "kali", "invoke": "dnsx -d {target} -silent",
             "scope_required": True, "safety": "passive"}]   # no header_flag


def _ctx():
    return {"name": "u", "origin_apex": "t.com",
            "cookies": {"sid": "abc"}, "headers": {"Authorization": "Bearer X"}}


def _capture():
    seen = {}
    def exec_fn(argv, container=None, env=None, **kw):
        seen["argv"] = argv
        return 0, "", ""
    return exec_fn, seen


def test_auth_injected_for_in_scope_tool_with_header_flag():
    exec_fn, seen = _capture()
    runner.run_tool("httpx", "https://go.t.com/", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn,
                    egress="proxy", auth=_ctx())
    argv = seen["argv"]
    assert "-H" in argv
    joined = " ".join(argv)
    assert "Cookie: sid=abc" in joined
    assert "Authorization: Bearer X" in joined


def test_no_auth_leaves_command_unchanged():
    exec_fn, seen = _capture()
    runner.run_tool("httpx", "https://go.t.com/", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn, egress="proxy")
    assert "Cookie:" not in " ".join(seen["argv"])


def test_auth_not_injected_out_of_scope():
    exec_fn, seen = _capture()
    runner.run_tool("httpx", "https://evil.com/", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn,
                    egress="proxy", auth=_ctx())
    assert "Cookie:" not in " ".join(seen["argv"])


def test_auth_skipped_for_tool_without_header_flag():
    exec_fn, seen = _capture()
    runner.run_tool("dnsx", "t.com", registry=_reg(),
                    scope_check=lambda *a, **k: True, exec_fn=exec_fn,
                    egress="proxy", auth=_ctx())
    assert "Cookie:" not in " ".join(seen["argv"])
