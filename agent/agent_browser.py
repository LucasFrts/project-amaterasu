# agent/agent_browser.py
"""agent-browser MCP session (D1): a persistent stdio session to
`agent-browser mcp --tools all --cdp <port>`, attached to OUR hardened Chrome.
Mirrors agent.crawl.LiveBrowser's threading model so the SYNC drivers issue many
tool calls against ONE browser. Integration — not unit-tested; layers above use a
fake with the same `.call(name, args) -> text` seam."""
from __future__ import annotations

from amaterasu.agent import browser as B
from amaterasu.agent.config import CRAWL_TIMEOUT_S

_CLOUD_PROVIDERS = {
    "kernel": "KERNEL_API_KEY",
    "browserless": "BROWSERLESS_API_KEY",
    "browserbase": "BROWSERBASE_API_KEY",
}


def resolve_browser_provider(requested: str, env: dict) -> tuple[str, str]:
    """Fail-closed cloud-browser gate. Returns (effective_provider, banner).
    A cloud provider is honored ONLY if: it was explicitly requested AND its API
    key is present AND AMATERASU_ALLOW_CLOUD_BROWSER=1. Any miss => fall back to
    chrome-cdp with a reason (never silently egress through a third-party cloud)."""
    if requested == "chrome-cdp" or requested not in _CLOUD_PROVIDERS:
        return "chrome-cdp", ""
    key_var = _CLOUD_PROVIDERS[requested]
    if not env.get(key_var):
        return "chrome-cdp", f"cloud provider {requested} refused: {key_var} not set"
    if env.get("AMATERASU_ALLOW_CLOUD_BROWSER") != "1":
        return "chrome-cdp", (f"cloud provider {requested} refused: set "
                              "AMATERASU_ALLOW_CLOUD_BROWSER=1 to authorize")
    banner = (f"BROWSER EGRESS = {requested} cloud, NOT the VPNGate/Proton pool; "
              f"exit IP = {requested} infra")
    return requested, banner


def _result_text(res) -> str:
    """Extract the text payload from an MCP CallToolResult: prefer
    structuredContent['stdout'] (byte-identical to CLI --json, what the parsers
    expect), else join content[].text. Pure so it is unit-testable."""
    sc = getattr(res, "structuredContent", None)
    if isinstance(sc, dict) and isinstance(sc.get("stdout"), str):
        return sc["stdout"]
    return "\n".join(getattr(c, "text", "") for c in (getattr(res, "content", None) or []))


class AgentBrowserSession:  # pragma: no cover - integration
    def __init__(self, port: int, *, tools: str = "all", call_timeout=None):
        self.port = port  # CDP port — used for out-of-band cookie injection (Storage.setCookies)
        self._argv = B.ab_mcp_argv(port, tools=tools)
        self._timeout = call_timeout or CRAWL_TIMEOUT_S
        self._loop = None
        self._thread = None
        self._session = None
        self._ready = None
        self._stop = None
        self._err = None

    def __enter__(self):
        import asyncio
        import threading
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        if not self._ready.wait(120) or self._session is None:
            raise RuntimeError(f"agent-browser mcp did not start: {self._err}")
        return self

    def _run(self):
        import asyncio
        asyncio.set_event_loop(self._loop)
        try:
            self._loop.run_until_complete(self._serve())
        except Exception as exc:
            self._err = repr(exc)
            self._ready.set()

    async def _serve(self):
        import asyncio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client
        params = StdioServerParameters(command=self._argv[0], args=self._argv[1:], env=None)
        self._stop = asyncio.Event()
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                self._session = session
                self._ready.set()
                await self._stop.wait()

    def call(self, name, args):
        import asyncio
        fut = asyncio.run_coroutine_threadsafe(
            self._session.call_tool(name, args), self._loop)
        res = fut.result(timeout=self._timeout)
        return _result_text(res)

    def __exit__(self, *exc):
        try:
            if self._stop is not None:
                self._loop.call_soon_threadsafe(self._stop.set)
            if self._thread is not None:
                self._thread.join(timeout=15)
        finally:
            try:
                self._loop.close()
            except Exception:
                pass
        return False
