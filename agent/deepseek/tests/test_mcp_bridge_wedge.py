"""Reproduce the 2026-07-16 chrome-MCP hang WITHOUT an eval run.

The hunt shares one McpStdioSession across width>1 wave threads. When the MCP
server (chrome-devtools-mcp) wedges mid-response, `_rpc` must still return within
its timeout — otherwise the read blocks forever and (under the _rpc lock) freezes
every wave thread, hanging the whole run. These drive a real subprocess through the
production `_rpc`/`call_tool` path in each wedge mode and assert the call is bounded.

Each call runs on a daemon thread; the test asserts it FINISHES within a generous
wall-clock bound. A hang shows up as `completed is False` (not a frozen suite).
"""
import sys
import threading

from amaterasu.agent.deepseek.mcp_bridge import McpStdioSession

# Mode C control: always answers with a complete newline-terminated line.
_NORMAL = r"""
import sys, json
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try: obj = json.loads(line)
    except Exception: continue
    mid = obj.get("id")
    if mid is None: continue
    m = obj.get("method")
    r = {"content":[{"type":"text","text":"ok"}]} if m=="tools/call" else (
        {"tools":[]} if m=="tools/list" else {"protocolVersion":"2024-11-05","capabilities":{}})
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":r})+"\n"); sys.stdout.flush()
"""

# Mode A: answers handshake, then goes SILENT on tools/call (no bytes at all).
_SILENT = r"""
import sys, json, time
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try: obj = json.loads(line)
    except Exception: continue
    mid = obj.get("id")
    if mid is None: continue
    m = obj.get("method")
    if m == "tools/call":
        time.sleep(3600)                      # never responds
        continue
    r = {"tools":[]} if m=="tools/list" else {"protocolVersion":"2024-11-05","capabilities":{}}
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":r})+"\n"); sys.stdout.flush()
"""

# Mode B: answers handshake, then on tools/call writes a PARTIAL line (valid JSON
# prefix, NO trailing newline) and wedges — the readline() gotcha.
_PARTIAL = r"""
import sys, json, time
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    try: obj = json.loads(line)
    except Exception: continue
    mid = obj.get("id")
    if mid is None: continue
    m = obj.get("method")
    if m == "tools/call":
        sys.stdout.write('{"jsonrpc":"2.0","id":%d,"result":{"content":[{"type":"text' % mid)
        sys.stdout.flush()                    # ready-to-read, but no newline ever
        time.sleep(3600)
        continue
    r = {"tools":[]} if m=="tools/list" else {"protocolVersion":"2024-11-05","capabilities":{}}
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":r})+"\n"); sys.stdout.flush()
"""


def _call_bounded(server_src: str, *, timeout: float, wait: float):
    """Run one call_tool on a daemon thread; return (completed, error)."""
    session = McpStdioSession([sys.executable, "-c", server_src], timeout=timeout)
    done = threading.Event()
    box: dict = {}

    def go():
        try:
            box["result"] = session.call_tool("x", {})
        except Exception as exc:
            box["error"] = exc
        finally:
            done.set()

    threading.Thread(target=go, daemon=True).start()
    completed = done.wait(timeout=wait)
    try:
        session.close()
    except Exception:
        pass
    return completed, box


def test_normal_server_returns():
    completed, box = _call_bounded(_NORMAL, timeout=2, wait=8)
    assert completed and box.get("result") == "ok"


def test_silent_server_times_out_bounded():
    completed, box = _call_bounded(_SILENT, timeout=2, wait=8)
    assert completed, "silent server: call_tool did not return within the bound"
    assert isinstance(box.get("error"), TimeoutError)


def test_partial_line_then_wedge_is_bounded():
    completed, box = _call_bounded(_PARTIAL, timeout=2, wait=8)
    assert completed, "partial-line server: call_tool hung past its timeout (readline block)"
    assert isinstance(box.get("error"), TimeoutError)
