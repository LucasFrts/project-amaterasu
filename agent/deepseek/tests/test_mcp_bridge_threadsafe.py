"""McpStdioSession is shared across the concurrent hunt threads of a width>1 wave
(orchestrator wave.run_wave -> one DeepSeekProvider -> one McpBridge -> one
persistent McpStdioSession per server). Without serialization, concurrent _rpc
calls interleave: threads steal/discard each other's JSON-RPC responses (the read
loop drops a line whose id != its own without requeueing it), so calls return the
wrong payload or time out — the root of the 2026-07-16 width=4 chrome hang.

This drives a real echo subprocess (so select()/readline() are exercised) with many
concurrent calls and asserts every call gets ITS OWN response back.
"""
import sys
from concurrent.futures import ThreadPoolExecutor

from amaterasu.agent.deepseek.mcp_bridge import McpStdioSession

# A minimal JSON-RPC-over-stdio echo server: replies to initialize/tools/list, and
# for tools/call echoes back the request's `tag` argument (after a small delay to
# widen the interleave window). Notifications (no id) get no reply.
_ECHO = r"""
import sys, json, time
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        obj = json.loads(line)
    except Exception:
        continue
    mid = obj.get("id")
    if mid is None:
        continue
    method = obj.get("method")
    if method == "tools/call":
        tag = obj.get("params", {}).get("arguments", {}).get("tag", "")
        time.sleep(0.005)
        result = {"content": [{"type": "text", "text": tag}]}
    elif method == "tools/list":
        result = {"tools": []}
    else:
        result = {"protocolVersion": "2024-11-05", "capabilities": {}}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": result}) + "\n")
    sys.stdout.flush()
"""


def test_rpc_serializes_concurrent_calls():
    session = McpStdioSession([sys.executable, "-c", _ECHO], timeout=5)
    tags = [f"tag-{i:03d}" for i in range(60)]
    results: dict[str, str] = {}
    errors: list[tuple[str, str]] = []

    def call(tag: str) -> None:
        try:
            results[tag] = session.call_tool("echo", {"tag": tag})
        except Exception as exc:                       # pragma: no cover - failure path
            errors.append((tag, repr(exc)))

    try:
        with ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(call, tags))
    finally:
        session.close()

    assert not errors, f"concurrent calls raised: {errors[:5]}"
    mismatched = {t: results.get(t) for t in tags if results.get(t) != t}
    assert not mismatched, f"responses crossed threads: {dict(list(mismatched.items())[:5])}"
