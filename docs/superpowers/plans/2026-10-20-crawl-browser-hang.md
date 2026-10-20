# Fix: --crawl browser-MCP hang (agent-browser network-tool drift)

## Root cause (systematic-debugging Phase 1, confirmed)
`AgentBrowserBackend.observe_network()` / `get_request()` (agent/browser_backend.py)
call the MCP tools `agent_browser_network_requests` / `agent_browser_network_request`.
The pinned agent-browser version (`--tools all`, 64 tools) does **not** expose those —
its only network tools are `agent_browser_network_route` / `_unroute` (interception).
Every observation call hits a tool the server never advertises → the MCP bridge logs
`Tool agent_browser_network_requests not listed by server` and the call blocks in
`AgentBrowserSession.call` on `fut.result(timeout=CRAWL_TIMEOUT_S=180s)`. Across the
crawl/capture pages this accumulates into the multi-minute hang that killed eval runs
during fingerprint/crawl (memory: `project_agent_browser_network_tool_hang`).

Consumers (`copilot._capture`, `flow_recorder`) already tolerate an empty list
(`observe_network() or []`, `get_request` wrapped in try/except), so degrading to a
best-effort/empty result is safe and never sinks the crawl.

## Fix (deterministic, version-stable, generic)
1. `AgentBrowserBackend.observe_network()` stops calling the absent tool. It uses
   `agent_browser_eval` (a tool that DOES exist) to read the page's Resource Timing
   buffer (`performance.getEntriesByType('resource')`) → `[{reqid,method,url,status}]`
   (reqid = the URL, opaque string; method defaults GET; status unknown → 0). This is
   exactly the endpoint surface the capture path needs to harvest.
2. `get_request()` is best-effort: passive headers are unavailable via Resource Timing,
   so it returns `{url, headers:{}}` for the reqid. Never blocks.
3. Defense-in-depth: observation calls use a short bounded timeout so a future
   tool-name drift can never again block for CRAWL_TIMEOUT_S. Any error → `[]`/`{}`.

Parser `parse_ab_resource_timing(text)` added in browser.py (pure, unit-tested); the
old `parse_ab_network_rows`/`parse_ab_network_request` stay for the CLI/other paths.

## Out of scope (separate issues, noted not fixed here)
- `--proxyServer` hardcoded in the chrome MCP registry → loopback-target hang
  (`project_chrome_egress_proxy_loopback_hang`) — the chrome-devtools *fallback* path.
- Orphaned chrome-devtools-mcp re-solving the target on kill
  (`project_orphaned_browser_mcp_on_kill`).

## Tests (TDD, offline, fake session)
- observe_network parses Resource Timing eval JSON → rows.
- observe_network returns [] when eval errors / tool missing (never raises/blocks).
- get_request returns {url,headers:{}} best-effort.
- parse_ab_resource_timing: pure parse of the eval payload (+ malformed → []).

## Done = full agent suite green + merged to main (ff-only via ff worktree, no push).
