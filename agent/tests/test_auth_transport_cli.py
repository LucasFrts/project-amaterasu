from amaterasu.agent import orchestrator as o


def test_resolve_auth_transport_default_browser():
    class A: mock = False; auth_transport = "browser"
    assert o._resolve_auth_transport(A()) == "browser"


def test_resolve_auth_transport_mock_forces_raw():
    class A: mock = True; auth_transport = "browser"
    assert o._resolve_auth_transport(A()) == "raw"


def test_resolve_auth_transport_explicit_raw():
    class A: mock = False; auth_transport = "raw"
    assert o._resolve_auth_transport(A()) == "raw"


def test_cli_parses_auth_transport_flag():
    args = o._build_parser().parse_args(
        ["x.test", "--scope", "x", "--auth-transport", "raw"])
    assert args.auth_transport == "raw"
