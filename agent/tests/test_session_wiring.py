from amaterasu.agent.orchestrator import _build_runner_fn, _build_parser


def test_build_runner_fn_threads_auth():
    seen = {}
    def fake_run_tool(tool, target, *, scope_check, exec_fn, egress, allow_bare, auth,
                      extra_args=()):
        seen["auth"] = auth
        return "ok"
    ctx = {"name": "u", "origin_apex": "t.com", "cookies": {"sid": "abc"}, "headers": {}}
    fn = _build_runner_fn(fake_run_tool, scope_check=lambda *a: True,
                          exec_fn=None, egress="proxy", auth=ctx)
    fn("httpx", "https://t.com/")
    assert seen["auth"] is ctx


def test_build_runner_fn_defaults_auth_none():
    seen = {}
    def fake_run_tool(tool, target, *, scope_check, exec_fn, egress, allow_bare, auth,
                      extra_args=()):
        seen["auth"] = auth
        return "ok"
    fn = _build_runner_fn(fake_run_tool, scope_check=lambda *a: True,
                          exec_fn=None, egress="proxy")
    fn("httpx", "https://t.com/")
    assert seen["auth"] is None


def test_parser_has_session_flag():
    args = _build_parser().parse_args(["t.com", "--scope", "x", "--session", "userA"])
    assert args.session == "userA"
