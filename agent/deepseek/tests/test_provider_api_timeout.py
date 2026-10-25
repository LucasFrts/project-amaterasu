"""The DeepSeek API call must be bounded. `_build_client` sets `timeout=DS_API_TIMEOUT`,
but the openai SDK's DEFAULT max_retries=2 RE-ISSUES the request on a read timeout, so
a stalled API socket blocks ~3x the timeout per create() — with timeout=120 that is
~360s+, and a validate/hunt makes several create() calls (the 2026-07-16 v5 hang: the
main thread parked in ssl.py recv for 756s during _validate_candidate). We own the
retry policy (create_fn only retries 429), so the SDK's internal retries must be off.

The stalling server accepts the TCP connection and never answers, reproducing the hang
locally in seconds — no eval run needed.
"""
import socket
import threading
import time

import pytest
from openai import OpenAI


def _stalling_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    held = []

    def loop():
        while True:
            try:
                c, _ = srv.accept()
                held.append(c)                 # accept, hold open, never respond
            except OSError:
                break
    threading.Thread(target=loop, daemon=True).start()
    return srv, port


@pytest.mark.builds_client
def test_build_client_disables_sdk_internal_retries(monkeypatch):
    import amaterasu.agent.deepseek.provider as prov
    captured = {}

    class _FakeOpenAI:
        def __init__(self, *a, **kw):
            captured.update(kw)

    import openai
    monkeypatch.setattr(openai, "OpenAI", _FakeOpenAI)
    monkeypatch.setattr(prov, "load_env", lambda: None, raising=False)
    prov._build_client()
    assert captured.get("max_retries") == 0, (
        "SDK internal retries stack on the read timeout — we own the retry loop")


def test_stalled_api_read_bounded_to_timeout():
    srv, port = _stalling_server()
    client = OpenAI(api_key="x", base_url=f"http://127.0.0.1:{port}/v1",
                    timeout=2, max_retries=0)
    t0 = time.monotonic()
    with pytest.raises(Exception):
        client.chat.completions.create(model="m",
                                       messages=[{"role": "user", "content": "hi"}])
    elapsed = time.monotonic() - t0
    srv.close()
    # ~2s with max_retries=0; ~3x (SDK retries) if the guard regresses.
    assert elapsed < 5, f"stalled API not bounded to the timeout: {elapsed:.1f}s"
