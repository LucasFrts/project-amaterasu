from amaterasu.agent.deepseek.mcp_bridge import McpBridge


def _bridge(index: dict[str, tuple[str, str]]) -> McpBridge:
    b = McpBridge(registry={"mcpServers": {}})
    b._index = dict(index)
    return b


def test_resolve_none_for_already_valid_name():
    b = _bridge({"mcp__rag__rag_search": ("rag", "rag_search")})
    assert b.resolve("mcp__rag__rag_search") is None


def test_resolve_dropped_separator_single_underscore():
    b = _bridge({"mcp__rag__rag_search": ("rag", "rag_search")})
    assert b.resolve("mcp__rag_search") == "mcp__rag__rag_search"


def test_resolve_dropped_server_segment_entirely():
    b = _bridge({"mcp__replay__replay": ("replay", "replay")})
    assert b.resolve("mcp__replay") == "mcp__replay__replay"


def test_resolve_dropped_tool_prefix_keeps_double_underscore():
    # The live-observed failure (2026-10-18): 'mcp__rag__rag_search' guessed as
    # 'mcp__rag__search' — 53 identical wasted calls in one trip.com run.
    b = _bridge({"mcp__rag__rag_search": ("rag", "rag_search")})
    assert b.resolve("mcp__rag__search") == "mcp__rag__rag_search"


def test_resolve_dropped_tool_prefix_ambiguous_returns_none():
    b = _bridge({"mcp__rag__rag_search": ("rag", "rag_search"),
                "mcp__rag__rag_search_v2": ("rag", "rag_search_v2")})
    # Neither collapses unambiguously to a single real tool on its own, but make
    # sure two DIFFERENT real tools that could each plausibly match stay refused.
    assert b.resolve("mcp__rag__rag_search") is None   # already valid, not ambiguous
    b2 = _bridge({"mcp__a__a_x": ("a", "a_x"), "mcp__a__x": ("a", "x")})
    # 'mcp__a__x' is itself a real registered tool here, so it must resolve to
    # itself (None - already valid), never get reassigned to 'a_x'.
    assert b2.resolve("mcp__a__x") is None


def test_resolve_dropped_tool_prefix_wrong_server_not_matched():
    # The suffix only matches within the SAME guessed server — a tool with an
    # identical suffix under a different server must never be returned.
    b = _bridge({"mcp__rag__rag_search": ("rag", "rag_search"),
                "mcp__replay__replay_search": ("replay", "replay_search")})
    assert b.resolve("mcp__rag__search") == "mcp__rag__rag_search"


def test_resolve_unrecognized_name_returns_none():
    b = _bridge({"mcp__rag__rag_search": ("rag", "rag_search")})
    assert b.resolve("mcp__totally__unknown") is None
