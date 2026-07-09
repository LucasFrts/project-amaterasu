# agent-browser Driver Swap — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace `chrome-devtools-mcp` with `vercel-labs/agent-browser` as the browser driver behind the existing `BrowserBackend` Protocol, driving OUR hardened Chrome over CDP, with a fail-closed cloud-provider opt-in.

**Architecture:** agent-browser only *drives/observes*; our `launch_argv` Chrome (proxy + WebRTC-off + scope-gate + `--remote-debugging-port`) stays the thing that touches the network, so the `browser doctor` leak gate is untouched. A new `AgentBrowserSession` (stdio MCP client to `agent-browser mcp --tools all`, attached via `--cdp`) exposes a `.call(name, args) -> text` seam identical to today's `LiveBrowser`; a new `AgentBrowserBackend` implements `BrowserBackend`; a new `ab_live_driver` mirrors the crawl driver. Old `LiveBrowser`/`CDPBackend` stay as a `--browser-driver chrome-devtools` fallback for one cycle.

**Tech Stack:** Python 3, `mcp` client SDK (stdio), pytest, `agent-browser` (Rust CLI, npm-installed), Kali-docker egress mesh.

## Global Constraints

- Package rooting: this repo is the `amaterasu` package; tests run from INSIDE the repo (`python3 -m pytest agent/tests`); `conftest.py` roots imports (no `PYTHONPATH`).
- The host has NO VPN. IP cover is ONLY the egress mesh reached via OUR Chrome (`launch_argv`, proxy + WebRTC-off). agent-browser must NEVER launch the browser on the default path.
- Cloud providers (kernel/browserless/browserbase) bypass the egress mesh → never default; fail-closed double-latch (explicit flag + provider env + `AMATERASU_ALLOW_CLOUD_BROWSER=1`) + banner.
- Deterministic code wherever possible; keep external deps injectable so `--mock`/Fakes stay honest. Live browser paths carry `# pragma: no cover - integration`.
- Decisions D1 (MCP-mode `--tools all` + `--cdp` attach), D2 (native `@ref`, opaque round-trip), D3 (per-bundle leaklens default, HAR opt-in evidence) are settled in `docs/superpowers/specs/2026-07-08-agent-browser-open-decisions.md`.
- Existing pin to compare against: `chrome-devtools-mcp@1.5.0` (`CDP_MCP_PIN` in `agent/browser.py`). Pin agent-browser the same way.
- Commit message trailer: `Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>`.

---

### Task 1: Install agent-browser + record MCP tool-output fixtures (spike)

Proves D1 (can `agent-browser mcp` attach to our Chrome via `--cdp`?) and produces the REAL output fixtures every parser task below is written against. No fabricated formats.

**Files:**
- Create: `agent/tests/fixtures/agent_browser/` (fixture dir)
- Create: `docs/agent-browser-spike-notes.md`
- Modify: `install_tools.sh` (add agent-browser install block)

**Interfaces:**
- Produces: fixture files `network_requests.json`, `network_request_detail.json`, `get_url.txt`, `snapshot.txt` — the recorded stdout/JSON-RPC content of the corresponding agent-browser tools; consumed by Tasks 3 & 7.
- Produces: `AB_PIN` version string (e.g. `agent-browser@<x.y.z>`) recorded in spike notes; consumed by Task 2.

- [ ] **Step 1: Install agent-browser + its Chrome**

```bash
npm install -g agent-browser
agent-browser --version            # record this as AB_PIN
agent-browser install              # downloads Chrome for agent-browser (unused on default path, needed for spike)
```

- [ ] **Step 2: Bring up egress + launch OUR hardened Chrome with remote debugging**

```bash
./arsenal/docker/egress-up.sh
# Launch our Chrome via the existing builder, headful, remote-debug on :9333
python3 - <<'PY'
from pathlib import Path
from amaterasu.agent import browser as B
argv = B.launch_argv("example.com", Path("targets/example.com"), ["example.com"],
                     headless=True, remote_debug_port=9333, scope_gate=False)
print(" ".join(argv))
PY
# Run that argv in one terminal (npx chrome-devtools-mcp ... --remote-debugging-port=9333),
# OR launch Chrome directly with the same --proxyServer/--remote-debugging-port flags.
```

- [ ] **Step 3: Attempt MCP-mode attach and record fixtures**

```bash
# Does agent-browser mcp attach to our Chrome via --cdp? (D1 core risk)
agent-browser --cdp 9333 open https://httpbin.org/headers
agent-browser --cdp 9333 network requests --json   > agent/tests/fixtures/agent_browser/network_requests.json
# pick one id from the above, then:
agent-browser --cdp 9333 network request <id> --json > agent/tests/fixtures/agent_browser/network_request_detail.json
agent-browser --cdp 9333 get-url                    > agent/tests/fixtures/agent_browser/get_url.txt
agent-browser --cdp 9333 snapshot -i                > agent/tests/fixtures/agent_browser/snapshot.txt
```

- [ ] **Step 4: Record findings in spike notes**

Write `docs/agent-browser-spike-notes.md` documenting: AB_PIN, whether `agent-browser mcp --tools all --cdp <port>` attaches (D1 PASS/FALLBACK), the exact JSON key names seen in each fixture (so Task 3 parsers match reality), and the ref-token format from `snapshot -i` (D2). If MCP-mode attach fails, record it and mark Task 4 to use CLI-`--cdp` transport instead.

- [ ] **Step 5: Add the install block to install_tools.sh**

Add near the other tool installs in `install_tools.sh`:

```bash
# agent-browser (browser driver — see docs/superpowers/specs/2026-07-08-*)
if ! command -v agent-browser >/dev/null 2>&1; then
  echo "[*] installing agent-browser"
  npm install -g agent-browser && agent-browser install
else
  echo "[=] agent-browser present: $(agent-browser --version)"
fi
```

- [ ] **Step 6: Commit**

```bash
git add agent/tests/fixtures/agent_browser/ docs/agent-browser-spike-notes.md install_tools.sh
git commit -m "spike(browser): install agent-browser, record MCP output fixtures, verify --cdp attach

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 2: agent-browser argv builders (pure)

**Files:**
- Modify: `agent/browser.py` (add builders + `AB_PIN` near `CDP_MCP_PIN` line 28)
- Test: `agent/tests/test_agent_browser_argv.py` (create)

**Interfaces:**
- Consumes: `BROWSER_PROXY_URL`, `launch_argv` (existing, `agent/browser.py`).
- Produces:
  - `AB_PIN: str` — pinned agent-browser version (from spike, e.g. `"agent-browser"`; version pin optional if npm-global).
  - `ab_mcp_argv(port: int, *, tools: str = "all") -> list[str]` → `["agent-browser", "mcp", "--tools", tools, "--cdp", str(port)]`.
  - `ab_cli_argv(port: int, *subcmd: str) -> list[str]` → `["agent-browser", "--cdp", str(port), *subcmd]` (fallback transport + one-shot commands like HAR).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_agent_browser_argv.py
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
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_agent_browser_argv.py -v`
Expected: FAIL with `AttributeError: module 'amaterasu.agent.browser' has no attribute 'ab_mcp_argv'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/browser.py` after line 28 (`CDP_MCP_PIN = ...`):

```python
AB_PIN = "agent-browser"  # npm-global; pin the version in install_tools.sh per spike AB_PIN
```

Add near `attach_argv` (after line 102):

```python
def ab_mcp_argv(port: int, *, tools: str = "all") -> list[str]:
    """agent-browser MCP server (stdio) attached to OUR Chrome via --cdp (D1).
    `tools` selects the tool profile ('all' = full surface for hunting)."""
    return [AB_PIN, "mcp", "--tools", tools, "--cdp", str(port)]


def ab_cli_argv(port: int, *subcmd: str) -> list[str]:
    """agent-browser one-shot CLI attached via --cdp (fallback transport + HAR opt-in)."""
    return [AB_PIN, "--cdp", str(port), *subcmd]
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_agent_browser_argv.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/browser.py agent/tests/test_agent_browser_argv.py
git commit -m "feat(browser): agent-browser argv builders (mcp+cdp attach, cli fallback)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 3: agent-browser output parsers (pure, fixture-driven)

Normalize agent-browser output into the SAME dict shapes the existing consumers expect (`parse_network_rows` → `[{reqid,method,url,status}]`, `parse_network_request` → `{url,headers}`, `parse_current_url` → `str`). **Adjust the JSON key names below to match the Task 1 fixtures** if the spike found different keys.

**Files:**
- Modify: `agent/browser.py` (add `ab_*` parsers after the existing parsers, ~line 249)
- Test: `agent/tests/test_agent_browser_parse.py` (create)

**Interfaces:**
- Consumes: fixtures from Task 1.
- Produces:
  - `parse_ab_network_rows(text: str) -> list[dict]` → `[{"reqid": str, "method": str, "url": str, "status": int}]` (NOTE: `reqid` is a STRING for agent-browser, e.g. `"req_1"`, unlike chrome-devtools' int).
  - `parse_ab_network_request(text: str) -> dict` → `{"url": str, "headers": dict}` (request headers).
  - `parse_ab_response_body(text: str) -> str`.
  - `parse_ab_current_url(text: str) -> str`.
  - `parse_ab_snapshot_links(text: str) -> list[dict]` → `[{"role": str, "url": str, "ref": str}]` (links for crawl route discovery; `ref` is the opaque `@e1` token, D2).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_agent_browser_parse.py
import json
from pathlib import Path
from amaterasu.agent import browser as B

FIX = Path(__file__).parent / "fixtures" / "agent_browser"


def test_parse_ab_network_rows_from_fixture():
    rows = B.parse_ab_network_rows((FIX / "network_requests.json").read_text())
    assert rows, "expected >=1 request row"
    r = rows[0]
    assert set(r) == {"reqid", "method", "url", "status"}
    assert isinstance(r["reqid"], str) and isinstance(r["status"], int)


def test_parse_ab_network_request_headers_from_fixture():
    d = B.parse_ab_network_request((FIX / "network_request_detail.json").read_text())
    assert d["url"].startswith("http")
    assert isinstance(d["headers"], dict)


def test_parse_ab_current_url_from_fixture():
    url = B.parse_ab_current_url((FIX / "get_url.txt").read_text())
    assert url.startswith("http")


def test_parse_ab_network_rows_empty_is_safe():
    assert B.parse_ab_network_rows("") == []
    assert B.parse_ab_network_rows("{}") == []
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_agent_browser_parse.py -v`
Expected: FAIL with `AttributeError: ... has no attribute 'parse_ab_network_rows'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/browser.py` after `parse_response_body` (line 249). Key names assume the spike's JSON schema — reconcile with the recorded fixtures:

```python
import json as _json


def _ab_json(text: str) -> dict | list:
    try:
        return _json.loads(text or "")
    except Exception:
        return {}


def parse_ab_network_rows(text: str) -> list[dict]:
    """agent-browser `network requests --json` -> [{reqid,method,url,status}].
    reqid is agent-browser's STRING request id (e.g. 'req_1')."""
    data = _ab_json(text)
    reqs = data.get("requests", data) if isinstance(data, dict) else data
    out: list[dict] = []
    for r in reqs or []:
        if not isinstance(r, dict):
            continue
        out.append({"reqid": str(r.get("id", "")), "method": r.get("method", ""),
                    "url": r.get("url", ""), "status": int(r.get("status") or 0)})
    return out


def parse_ab_network_request(text: str) -> dict:
    """agent-browser `network request <id> --json` -> {url, headers} (request side)."""
    data = _ab_json(text)
    if not isinstance(data, dict):
        return {"url": "", "headers": {}}
    req = data.get("request", data)
    return {"url": req.get("url", ""), "headers": dict(req.get("headers") or {})}


def parse_ab_response_body(text: str) -> str:
    """Response body from agent-browser `network request <id> --json`."""
    data = _ab_json(text)
    if not isinstance(data, dict):
        return ""
    resp = data.get("response") or {}
    return str(resp.get("body") or "").strip()


def parse_ab_current_url(text: str) -> str:
    """agent-browser `get-url` -> current URL. Accepts bare text or {"url": ...}."""
    t = (text or "").strip()
    if t.startswith("{"):
        return str(_ab_json(t).get("url", "")) if isinstance(_ab_json(t), dict) else ""
    return _first_ip.__self__ and t if False else t  # bare URL line


_AB_LINK_RE = re.compile(r"(@\w+)\s+link\s+\"[^\"]*\"\s+(\S+)")


def parse_ab_snapshot_links(text: str) -> list[dict]:
    """Links from agent-browser `snapshot -i` text, each `@ref link \"name\" url`.
    ref is the opaque token round-tripped to click (D2)."""
    out: list[dict] = []
    for m in _AB_LINK_RE.finditer(text or ""):
        out.append({"role": "link", "ref": m.group(1), "url": m.group(2)})
    return out
```

Note: fix the `parse_ab_current_url` bare-line branch to simply `return t` (drop the dead ternary) — written cleanly:

```python
def parse_ab_current_url(text: str) -> str:
    t = (text or "").strip()
    if t.startswith("{"):
        d = _ab_json(t)
        return str(d.get("url", "")) if isinstance(d, dict) else ""
    return t
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_agent_browser_parse.py -v`
Expected: PASS (4 passed). If a key name assertion fails, correct the `.get(...)` keys to match the recorded fixture, not the test.

- [ ] **Step 5: Commit**

```bash
git add agent/browser.py agent/tests/test_agent_browser_parse.py
git commit -m "feat(browser): agent-browser output parsers normalized to existing dict shapes

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 4: AgentBrowserSession (stdio MCP client, integration seam)

Mirror of `LiveBrowser` but launching `agent-browser mcp --tools all --cdp <port>`. Provides the `.call(name, args) -> text` seam. Integration (`# pragma: no cover - integration`); no unit test drives a real browser — Tasks 5–7 test the layers ABOVE it with a fake.

**Files:**
- Create: `agent/agent_browser.py`

**Interfaces:**
- Consumes: `ab_mcp_argv` (Task 2).
- Produces: `AgentBrowserSession(port: int, *, call_timeout: float | None = None)` — context manager with `.call(name: str, args: dict) -> str`. Tool names are agent-browser MCP tool names (e.g. `agent_browser_snapshot`, `agent_browser_get_url`, `agent_browser_open`, `agent_browser_click`, `agent_browser_eval`) — confirm exact names from the spike's `agent-browser mcp --tools all` tools/list.

- [ ] **Step 1: Write the module**

```python
# agent/agent_browser.py
"""agent-browser MCP session (D1): a persistent stdio session to
`agent-browser mcp --tools all --cdp <port>`, attached to OUR hardened Chrome.
Mirrors agent.crawl.LiveBrowser's threading model so the SYNC drivers issue many
tool calls against ONE browser. Integration — not unit-tested; layers above use a
fake with the same `.call(name, args) -> text` seam."""
from __future__ import annotations

from amaterasu.agent import browser as B
from amaterasu.agent.config import CRAWL_TIMEOUT_S


class AgentBrowserSession:  # pragma: no cover - integration
    def __init__(self, port: int, *, tools: str = "all", call_timeout=None):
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
        return "\n".join(getattr(c, "text", "") for c in (res.content or []))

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
```

- [ ] **Step 2: Verify it imports (no unit test — integration)**

Run: `python3 -c "from amaterasu.agent.agent_browser import AgentBrowserSession; print('ok')"`
Expected: `ok`

- [ ] **Step 3: Manual smoke (optional, needs egress + our Chrome on :9333)**

```bash
python3 - <<'PY'
from amaterasu.agent.agent_browser import AgentBrowserSession
with AgentBrowserSession(9333) as s:
    print(s.call("agent_browser_get_url", {}))
PY
```

- [ ] **Step 4: Commit**

```bash
git add agent/agent_browser.py
git commit -m "feat(browser): AgentBrowserSession stdio MCP seam over --cdp attach

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 5: AgentBrowserBackend (implements BrowserBackend) + conformance test

**Files:**
- Modify: `agent/browser_backend.py` (add class after `CDPBackend`, line 64)
- Test: `agent/tests/test_agent_browser_backend.py` (create)

**Interfaces:**
- Consumes: `parse_ab_network_rows`, `parse_ab_network_request`, `parse_ab_current_url` (Task 3); the `.call(name,args)->text` seam (Task 4, or a fake).
- Produces: `AgentBrowserBackend(session)` implementing the `BrowserBackend` Protocol: `observe_network`, `get_request`, `snapshot_dom`, `current_url`, `navigate`, `click`, `evaluate`, `close`.

- [ ] **Step 1: Write the failing test (fake session records calls)**

```python
# agent/tests/test_agent_browser_backend.py
import json
from amaterasu.agent.browser_backend import AgentBrowserBackend, BrowserBackend


class FakeABSession:
    def __init__(self, responses):
        self.responses = responses     # dict tool_name -> text
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.responses.get(name, "")


def test_backend_satisfies_protocol():
    b = AgentBrowserBackend(FakeABSession({}))
    assert isinstance(b, BrowserBackend)


def test_observe_network_parses_rows():
    resp = {"agent_browser_network_requests":
            json.dumps({"requests": [{"id": "req_1", "method": "GET",
                                      "url": "https://x/api", "status": 200}]})}
    b = AgentBrowserBackend(FakeABSession(resp))
    rows = b.observe_network()
    assert rows == [{"reqid": "req_1", "method": "GET", "url": "https://x/api", "status": 200}]


def test_current_url_uses_get_url_not_snapshot():
    b = AgentBrowserBackend(FakeABSession({"agent_browser_get_url": "https://x/dash"}))
    assert b.current_url() == "https://x/dash"
    assert b._session.calls[-1][0] == "agent_browser_get_url"   # token-cheap (D2/token goal)


def test_click_passes_opaque_ref():
    b = AgentBrowserBackend(FakeABSession({}))
    b.click("@e7")
    assert ("agent_browser_click", {"ref": "@e7"}) in b._session.calls
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_agent_browser_backend.py -v`
Expected: FAIL with `ImportError: cannot import name 'AgentBrowserBackend'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/browser_backend.py` after `CDPBackend` (line 64). Confirm the MCP tool names + click arg key (`ref` vs `uid`) against the spike tools/list:

```python
class AgentBrowserBackend:
    """agent-browser implementation of BrowserBackend over an AgentBrowserSession-
    like `.call(name, args) -> text`. current_url() uses get-url (cheap) instead of
    a full snapshot (token goal). Element refs are opaque @-tokens (D2)."""

    def __init__(self, session):
        self._session = session

    def observe_network(self, since=None) -> list[dict]:
        txt = self._session.call("agent_browser_network_requests", {})
        return B.parse_ab_network_rows(txt)

    def get_request(self, ref) -> dict:
        txt = self._session.call("agent_browser_network_request", {"id": ref})
        return B.parse_ab_network_request(txt)

    def snapshot_dom(self) -> str:
        return self._session.call("agent_browser_snapshot", {"interactive": True})

    def current_url(self) -> str:
        return B.parse_ab_current_url(self._session.call("agent_browser_get_url", {}))

    def navigate(self, url: str) -> None:
        self._session.call("agent_browser_open", {"url": url})

    def click(self, uid: str) -> None:
        self._session.call("agent_browser_click", {"ref": uid})

    def evaluate(self, script: str) -> str:
        return self._session.call("agent_browser_eval", {"script": script})

    def close(self) -> None:
        return None
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_agent_browser_backend.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/browser_backend.py agent/tests/test_agent_browser_backend.py
git commit -m "feat(browser): AgentBrowserBackend implements BrowserBackend (get-url current_url, opaque @ref)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 6: Cloud-provider gate (fail-closed double-latch)

**Files:**
- Modify: `agent/agent_browser.py` (add `resolve_browser_provider`)
- Test: `agent/tests/test_browser_provider_gate.py` (create)

**Interfaces:**
- Produces: `resolve_browser_provider(requested: str, env: dict) -> tuple[str, str]` → `(effective_provider, banner)`. `requested` in `{"chrome-cdp","kernel","browserless","browserbase"}`. Returns `("chrome-cdp", "")` unless ALL latches pass: requested is a cloud provider AND its API-key env present AND `AMATERASU_ALLOW_CLOUD_BROWSER == "1"`. On any missing latch → falls back to `("chrome-cdp", "<reason>")` (never raises, never silently clouds).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_browser_provider_gate.py
from amaterasu.agent.agent_browser import resolve_browser_provider


def test_default_is_chrome_cdp():
    prov, banner = resolve_browser_provider("chrome-cdp", {})
    assert prov == "chrome-cdp" and banner == ""


def test_cloud_requires_all_latches():
    env = {"KERNEL_API_KEY": "k", "AMATERASU_ALLOW_CLOUD_BROWSER": "1"}
    prov, banner = resolve_browser_provider("kernel", env)
    assert prov == "kernel"
    assert "NOT the VPNGate/Proton pool" in banner


def test_cloud_missing_allow_latch_falls_back():
    env = {"KERNEL_API_KEY": "k"}   # no AMATERASU_ALLOW_CLOUD_BROWSER
    prov, banner = resolve_browser_provider("kernel", env)
    assert prov == "chrome-cdp"
    assert "AMATERASU_ALLOW_CLOUD_BROWSER" in banner


def test_cloud_missing_api_key_falls_back():
    env = {"AMATERASU_ALLOW_CLOUD_BROWSER": "1"}   # no KERNEL_API_KEY
    prov, banner = resolve_browser_provider("kernel", env)
    assert prov == "chrome-cdp"
    assert "KERNEL_API_KEY" in banner
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_browser_provider_gate.py -v`
Expected: FAIL with `ImportError: cannot import name 'resolve_browser_provider'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/agent_browser.py` (top-level, no pragma — this is pure/tested):

```python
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
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_browser_provider_gate.py -v`
Expected: PASS (4 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/agent_browser.py agent/tests/test_browser_provider_gate.py
git commit -m "feat(browser): fail-closed cloud-provider gate (double-latch + egress banner)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 7: agent-browser crawl driver + wire crawl_live/factory behind --browser-driver

**Files:**
- Modify: `agent/crawl.py` (add `ab_live_driver`; branch `crawl_live` + `live_capture_factory` on `driver`)
- Test: `agent/tests/test_agent_browser_crawl_driver.py` (create)

**Interfaces:**
- Consumes: `parse_ab_network_rows`, `parse_ab_snapshot_links` (Task 3); `AgentBrowserSession` (Task 4).
- Produces:
  - `ab_live_driver(session, in_scope_fn) -> driver(action, arg)` — same `driver` contract as `live_driver` (actions: `navigate`, `records`, `routes`, `snapshot`, `click`).
  - `crawl_live(..., driver: str = "agent-browser")` and `live_capture_factory(..., driver: str = "agent-browser")` — `driver="chrome-devtools"` selects the old `LiveBrowser`/`live_driver` path (fallback).

- [ ] **Step 1: Write the failing test (fake session)**

```python
# agent/tests/test_agent_browser_crawl_driver.py
import json
from amaterasu.agent.crawl import ab_live_driver


class FakeABSession:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def call(self, name, args):
        self.calls.append((name, args))
        return self.responses.get(name, "")


def _all_in_scope(url):
    return True


def test_records_action_returns_normalized_rows():
    resp = {"agent_browser_network_requests":
            json.dumps({"requests": [{"id": "req_1", "method": "POST",
                                      "url": "https://x/api", "status": 201}]})}
    driver = ab_live_driver(FakeABSession(resp), _all_in_scope)
    recs = driver("records")
    assert recs == [{"method": "POST", "url": "https://x/api", "status": 201, "resource": ""}]


def test_routes_action_filters_by_scope():
    snap = '@e1 link "Home" https://x/home\n@e2 link "Out" https://evil/x\n'
    driver = ab_live_driver(FakeABSession({"agent_browser_snapshot": snap}),
                            lambda u: "x/" in u)
    assert driver("routes") == ["https://x/home"]


def test_navigate_and_click_issue_calls():
    s = FakeABSession({})
    driver = ab_live_driver(s, _all_in_scope)
    driver("navigate", "https://x/")
    driver("click", "@e3")
    assert ("agent_browser_open", {"url": "https://x/"}) in s.calls
    assert ("agent_browser_click", {"ref": "@e3"}) in s.calls
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_agent_browser_crawl_driver.py -v`
Expected: FAIL with `ImportError: cannot import name 'ab_live_driver'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/crawl.py` after `live_driver` (line 734):

```python
def ab_live_driver(session, in_scope_fn):
    """Crawl driver over an AgentBrowserSession-like `.call(name,args)->text`.
    Same action contract as live_driver; agent-browser tool names + @ref (D2)."""
    from amaterasu.agent import browser as B

    def driver(action, arg=None):
        if action == "navigate":
            session.call("agent_browser_open", {"url": arg})
            return None
        if action == "records":
            txt = session.call("agent_browser_network_requests", {})
            return [{"method": r["method"], "url": r["url"], "status": r["status"],
                     "resource": ""} for r in B.parse_ab_network_rows(txt)]
        if action == "routes":
            snap = session.call("agent_browser_snapshot", {"interactive": True})
            return [c["url"] for c in B.parse_ab_snapshot_links(snap)
                    if c.get("url") and in_scope_fn(c["url"])]
        if action == "snapshot":
            return session.call("agent_browser_snapshot", {"interactive": True})
        if action == "click":
            session.call("agent_browser_click", {"ref": arg})
            return None
        return None

    return driver
```

Then branch `crawl_live` (line 737) — change the signature to add `driver="agent-browser"` and select the session/driver:

```python
def crawl_live(host, *, apex, apex_dir, in_patterns, in_scope_fn, session=None,
               provider=None, flow=False, max_depth=None, sweep_secrets=False,
               driver="agent-browser"):  # pragma: no cover - integration
    from amaterasu.agent import browser as B
    if driver == "chrome-devtools":
        argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True)
        live_cm = LiveBrowser(argv)
        make_driver = lambda live: live_driver(live, in_scope_fn)
        body_factory = live_bundle_body_fn
    else:
        from amaterasu.agent.agent_browser import AgentBrowserSession
        port = _pick_debug_port()
        argv = B.launch_argv(apex, apex_dir, in_patterns, headless=True, remote_debug_port=port)
        _spawn_our_chrome(argv)            # our Chrome only; agent-browser attaches
        live_cm = AgentBrowserSession(port)
        make_driver = lambda s: ab_live_driver(s, in_scope_fn)
        body_factory = ab_live_bundle_body_fn
    with live_cm as live:
        drv = make_driver(live)
        result = crawl_host(host, in_scope_fn=in_scope_fn, driver_fn=drv,
                            max_depth=max_depth, session=session)
        if flow and provider is not None:
            seen = {endpoint_key(e) for e in result["endpoints"]}
            for e in flow_walk(host, driver_fn=drv, provider=provider, in_scope_fn=in_scope_fn):
                if endpoint_key(e) not in seen:
                    seen.add(endpoint_key(e))
                    result["endpoints"].append(e)
        result["secrets"] = []
        if sweep_secrets and result.get("bundles"):
            scan_fn = leaklens_scan_fn(apex_dir, host=host)
            result["secrets"] = scan_bundles_for_secrets(
                result["bundles"], body_fn=body_factory(live), scan_fn=scan_fn)
        return result
```

Add the two helpers + the agent-browser body_fn near `live_bundle_body_fn` (line 634):

```python
def _pick_debug_port() -> int:  # pragma: no cover - integration
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _spawn_our_chrome(argv):  # pragma: no cover - integration
    """Launch OUR hardened Chrome (via chrome-devtools-mcp argv, which owns the
    --proxyServer/--remote-debugging-port flags) in the background so agent-browser
    can attach over --cdp. The leak gate (`browser doctor`) governs this Chrome."""
    import subprocess
    return subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def ab_live_bundle_body_fn(session):  # pragma: no cover - integration
    """body_fn(url) -> JS source via agent-browser: find the request for url, read
    its response body from `network request <id> --json`."""
    from amaterasu.agent import browser as B

    def body_fn(url):
        txt = session.call("agent_browser_network_requests", {})
        reqid = next((r["reqid"] for r in B.parse_ab_network_rows(txt) if r["url"] == url), None)
        if not reqid:
            return ""
        return B.parse_ab_response_body(session.call("agent_browser_network_request", {"id": reqid}))

    return body_fn
```

Mirror the same `driver` branch in `live_capture_factory` (line 769): accept `driver="agent-browser"`, and when agent-browser, spawn our Chrome per context + wrap an `AgentBrowserSession`.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_agent_browser_crawl_driver.py -v`
Expected: PASS (3 passed)

- [ ] **Step 5: Run the full browser/crawl suite for regressions**

Run: `python3 -m pytest agent/tests/test_browser.py agent/tests/test_agent_browser_crawl_driver.py -v`
Expected: PASS (existing tests unchanged, new ones green)

- [ ] **Step 6: Commit**

```bash
git add agent/crawl.py agent/tests/test_agent_browser_crawl_driver.py
git commit -m "feat(crawl): agent-browser crawl driver + crawl_live/factory driver switch (chrome-devtools fallback)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 8: Thread --browser-driver / --browser-provider through copilot + orchestrator

**Files:**
- Modify: `agent/copilot.py:113,140-147` (select backend by driver + apply provider banner)
- Modify: `agent/orchestrator.py` (add the two CLI flags; pass into `crawl_live`/copilot)
- Test: `agent/tests/test_copilot_driver_select.py` (create)

**Interfaces:**
- Consumes: `AgentBrowserBackend` (Task 5), `CDPBackend` (existing), `resolve_browser_provider` (Task 6).
- Produces: `copilot.select_backend(driver: str, session_or_live) -> BrowserBackend` — returns `AgentBrowserBackend` for `"agent-browser"`, `CDPBackend` for `"chrome-devtools"`. Orchestrator CLI gains `--browser-driver {agent-browser,chrome-devtools}` (default `agent-browser`) and `--browser-provider {chrome-cdp,kernel,browserless,browserbase}` (default `chrome-cdp`).

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_copilot_driver_select.py
from amaterasu.agent.copilot import select_backend
from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend


class Fake:
    def call(self, name, args):
        return ""


def test_select_agent_browser_backend():
    assert isinstance(select_backend("agent-browser", Fake()), AgentBrowserBackend)


def test_select_chrome_devtools_backend():
    assert isinstance(select_backend("chrome-devtools", Fake()), CDPBackend)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_copilot_driver_select.py -v`
Expected: FAIL with `ImportError: cannot import name 'select_backend'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/copilot.py`:

```python
def select_backend(driver, session_or_live):
    """Pick the BrowserBackend for the chosen driver. 'agent-browser' wraps an
    AgentBrowserSession; 'chrome-devtools' wraps a LiveBrowser (fallback)."""
    from amaterasu.agent.browser_backend import AgentBrowserBackend, CDPBackend
    if driver == "chrome-devtools":
        return CDPBackend(session_or_live)
    return AgentBrowserBackend(session_or_live)
```

Update `copilot.run` (around line 113-147) to launch our Chrome with a debug port, wrap `AgentBrowserSession` (or `LiveBrowser` for the fallback), call `select_backend(driver, live)`, and print the provider banner from `resolve_browser_provider(provider, os.environ)` before driving.

In `agent/orchestrator.py`, add to the argparser:

```python
ap.add_argument("--browser-driver", choices=["agent-browser", "chrome-devtools"],
                default="agent-browser",
                help="browser driver (default agent-browser; chrome-devtools = fallback)")
ap.add_argument("--browser-provider",
                choices=["chrome-cdp", "kernel", "browserless", "browserbase"],
                default="chrome-cdp",
                help="cloud browser provider (default chrome-cdp; cloud bypasses egress mesh, gated)")
```

Thread `args.browser_driver` into `crawl_live(..., driver=args.browser_driver)` at orchestrator.py:1412,1442 and into the copilot entry.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_copilot_driver_select.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/copilot.py agent/orchestrator.py agent/tests/test_copilot_driver_select.py
git commit -m "feat(agent): --browser-driver/--browser-provider flags threaded through copilot+orchestrator

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 9: HAR opt-in evidence capture (D3)

**Files:**
- Modify: `agent/crawl.py` (add `capture_har` helper)
- Test: `agent/tests/test_har_capture.py` (create)

**Interfaces:**
- Produces: `har_evidence_path(apex_dir, host) -> Path` → `targets/<apex>/evidence/har/<host>-<safe>.har` (deterministic, testable). Live capture uses `ab_cli_argv(port, "network", "har", "stop", str(path))` — integration.

- [ ] **Step 1: Write the failing test**

```python
# agent/tests/test_har_capture.py
from pathlib import Path
from amaterasu.agent.crawl import har_evidence_path


def test_har_evidence_path_under_evidence_dir(tmp_path):
    p = har_evidence_path(tmp_path, "app.example.com")
    assert p.parent == tmp_path / "evidence" / "har"
    assert p.name.startswith("app.example.com") and p.suffix == ".har"


def test_har_evidence_path_sanitizes_host(tmp_path):
    p = har_evidence_path(tmp_path, "a/b:c")
    assert "/" not in p.name and ":" not in p.name
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_har_capture.py -v`
Expected: FAIL with `ImportError: cannot import name 'har_evidence_path'`

- [ ] **Step 3: Write minimal implementation**

Add to `agent/crawl.py`:

```python
def har_evidence_path(apex_dir, host: str) -> Path:
    """Deterministic path for an opt-in HAR evidence artifact (D3): a full-traffic
    dump for the hunter/replay to mine, kept OUT of the leaklens secrets path."""
    import re as _re
    safe = _re.sub(r"[^A-Za-z0-9._-]", "_", host or "host")
    d = Path(apex_dir) / "evidence" / "har"
    d.mkdir(parents=True, exist_ok=True)
    return d / f"{safe}.har"
```

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_har_capture.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Commit**

```bash
git add agent/crawl.py agent/tests/test_har_capture.py
git commit -m "feat(crawl): opt-in HAR evidence path (D3, kept off the leaklens path)

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 10: arsenal doctor check + BROWSER.md operator note

**Files:**
- Modify: `agent/mcp/BROWSER.md` (document the driver swap + provider gate)
- Modify: `agent/arsenal`/doctor location (`python3 -m amaterasu.arsenal.runner doctor`) — add agent-browser presence check
- Test: `agent/tests/test_doctor_agent_browser.py` (create, if doctor logic is unit-reachable)

**Interfaces:**
- Produces: doctor prints `agent-browser: present <version>` or `agent-browser: MISSING (npm i -g agent-browser)`.

- [ ] **Step 1: Write the failing test (pure check fn)**

```python
# agent/tests/test_doctor_agent_browser.py
from amaterasu.arsenal.runner import agent_browser_status


def test_status_present():
    assert agent_browser_status(lambda: "agent-browser 1.2.3") == "agent-browser: present (agent-browser 1.2.3)"


def test_status_missing():
    def boom():
        raise FileNotFoundError
    assert "MISSING" in agent_browser_status(boom)
```

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m pytest agent/tests/test_doctor_agent_browser.py -v`
Expected: FAIL with `ImportError: cannot import name 'agent_browser_status'`

- [ ] **Step 3: Write minimal implementation**

Add to `amaterasu/arsenal/runner.py`:

```python
def agent_browser_status(version_fn=None) -> str:
    """One-line health string for agent-browser presence (arsenal doctor)."""
    def _default():
        import subprocess
        return subprocess.run(["agent-browser", "--version"],
                              capture_output=True, text=True, timeout=10).stdout.strip()
    version_fn = version_fn or _default
    try:
        v = version_fn()
        return f"agent-browser: present ({v})" if v else "agent-browser: MISSING (npm i -g agent-browser)"
    except Exception:
        return "agent-browser: MISSING (npm i -g agent-browser)"
```

Wire `agent_browser_status()` into the `doctor` subcommand output.

- [ ] **Step 4: Run test to verify it passes**

Run: `python3 -m pytest agent/tests/test_doctor_agent_browser.py -v`
Expected: PASS (2 passed)

- [ ] **Step 5: Update BROWSER.md**

Replace the "chrome-devtools-mcp" framing in `agent/mcp/BROWSER.md` with: agent-browser is now the default driver (attaches to OUR hardened Chrome over `--cdp`; leak gate unchanged); chrome-devtools-mcp remains via `--browser-driver chrome-devtools`; document the cloud-provider gate (double-latch + banner) and that HAR is opt-in evidence.

- [ ] **Step 6: Commit**

```bash
git add agent/mcp/BROWSER.md amaterasu/arsenal/runner.py agent/tests/test_doctor_agent_browser.py
git commit -m "chore(browser): arsenal doctor agent-browser check + BROWSER.md driver-swap note

Co-Authored-By: Claude Opus 4.8 <noreply@anthropic.com>"
```

---

### Task 11: Full-suite regression + finish the branch

**Files:** none (verification + integration).

- [ ] **Step 1: Run the full agent suite**

Run: `python3 -m pytest agent/tests`
Expected: PASS (all green, including the new agent-browser tests and unchanged chrome-devtools tests).

- [ ] **Step 2: Run the cross-package suite**

Run: `python3 -m pytest {agent,arsenal,rag,plugin}/tests`
Expected: PASS.

- [ ] **Step 3: Manual live smoke (needs egress up)**

```bash
./arsenal/docker/egress-up.sh
python3 -m amaterasu.agent.browser doctor example.com   # leak gate still OK (our Chrome unchanged)
python3 -m amaterasu.agent.orchestrator example.com --scope targets/example.com \
    --phases recon --browser-driver agent-browser
```
Expected: leak gate `OK`; crawl runs via agent-browser attached to our Chrome; no host-IP leak.

- [ ] **Step 4: Update the memory pointer**

Append to `MEMORY.md` a pointer noting the [[chrome-mcp-ip-leak]] mitigation is now the agent-browser-over-our-Chrome swap (driver behind the Protocol; chrome-devtools fallback retained one cycle).

- [ ] **Step 5: Finish the branch**

Use `superpowers:finishing-a-development-branch` to decide merge/PR. Do NOT delete chrome-devtools-mcp yet (fallback stays one cycle per the migration plan).

---

## Self-Review

- **Spec coverage:** driver swap behind Protocol (T4/T5/T7/T8) ✓; our-Chrome-over-CDP + leak gate untouched (T1 spike, T7 `_spawn_our_chrome`, T11 doctor) ✓; token frugality via `get-url` current_url (T5) ✓; bug-bounty surface — network parsers (T3), HAR opt-in (T9), full `--tools all` (T2/T4) ✓; provider opt-in fail-closed double-latch + banner (T6/T8) ✓; nav-error fix via persistent daemon session (T4) ✓; install/doctor (T1/T10) ✓; migration/rollback flag + fallback retained (T7/T8/T11) ✓; D1/D2/D3 honored (T4/T5/T9). `explore`/browser-use swap explicitly out of scope.
- **Placeholder scan:** the parser JSON keys (T3) and MCP tool names (T4/T5/T7) are the one deliberate dependency on the T1 spike fixtures — each task says "reconcile with the recorded fixtures." That is a spike-gated concretization, not a TODO.
- **Type consistency:** `reqid` is a STRING for agent-browser throughout (T3 parser, T5 backend, T7 driver, T7 body_fn) — deliberately different from chrome-devtools' int, and never mixed across drivers. `.call(name, args) -> text` seam identical across `AgentBrowserSession` (real) and the `FakeABSession` (tests). Backend method names match the `BrowserBackend` Protocol exactly (`observe_network`, `get_request`, `snapshot_dom`, `current_url`, `navigate`, `click`, `evaluate`, `close`).
