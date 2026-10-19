"""Env-gated live probe of the real local model. SKIPs unless
AMATERASU_OLLAMA_LIVE is set, so it is green on CI and any GPU-less box; it is a
diagnostic, never a gate (a GPU-starved host legitimately reports ok=False)."""
import os
import pytest

from amaterasu.agent.ollama_provider import local_health_check
from amaterasu.agent.config import OLLAMA_BASE_URL, OLLAMA_MODEL


@pytest.mark.skipif(not os.environ.get("AMATERASU_OLLAMA_LIVE"),
                    reason="set AMATERASU_OLLAMA_LIVE=1 to probe the real local model")
def test_local_model_serves_in_flow():
    r = local_health_check(base_url=OLLAMA_BASE_URL, model=OLLAMA_MODEL, timeout=60)
    assert set(r) >= {"ok", "served", "secs", "error", "model"}
    print("LOCAL HEALTH:", r)
