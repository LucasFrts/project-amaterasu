from amaterasu.agent import browser as B


def test_ab_mcp_argv_attaches_over_cdp():
    argv = B.ab_mcp_argv(9333)
    assert argv == ["agent-browser", "mcp", "--tools", "all", "--cdp", "9333"]


def test_ab_mcp_argv_tools_profile_override():
    argv = B.ab_mcp_argv(9333, tools="core,network")
    assert "--tools" in argv and argv[argv.index("--tools") + 1] == "core,network"


def test_ab_cli_argv_prefixes_cdp_then_subcommand():
    argv = B.ab_cli_argv(9333, "network", "har", "stop", "/tmp/out.har")
    assert argv == ["agent-browser", "--cdp", "9333", "network", "har", "stop", "/tmp/out.har"]
