"""Task 4 — payload_forge deterministic KB seed floor (cache-safe)."""
import json

from amaterasu.agent import payload_forge as pf
from amaterasu.agent.provider import FakeProvider

# sqli is in PAYLOAD_CLASSES and has a committed KB entry (login-tautology).
ITEM = {"url": "https://t.example/rest/user/login", "param": "email",
        "vuln_class": "sqli"}
FP = {"server": {"tech": ["sqlite"]}, "products": ["sqlite"]}


def _ledger(tmp_path):
    return pf.ForgeLedger(1, cache_path=tmp_path / "payload-cache.json")


def _empty_llm(*a, **k):
    return {"data": []}


def _forge(tmp_path, run_agent):
    return pf.forge(ITEM, FP, host="t.example", provider=FakeProvider(),
                    in_scope=["t.example"], ledger=_ledger(tmp_path),
                    model="m", run_agent=run_agent)


def _has_kb_oracle(scenarios):
    return any(isinstance(s, dict) and s.get("kb_oracle") for s in scenarios)


def test_forge_floor_on_empty_llm(tmp_path):
    out = _forge(tmp_path, _empty_llm)
    assert out, "KB floor must produce scenarios even when the LLM returns nothing"
    assert _has_kb_oracle(out)


def test_forge_floor_on_stale_cache_hit(tmp_path):
    led = _ledger(tmp_path)
    # Simulate a pre-KB cache entry: a valid forge scenario with NO kb_oracle.
    good = {"data": [{"payload": "' OR 1=1--",
                      "inject_at": {"location": "param", "name": "email"},
                      "oracle": {"type": "reflect", "expect": "logged in"}}]}
    pf.forge(ITEM, FP, host="t.example", provider=FakeProvider(),
             in_scope=["t.example"], ledger=led, model="m",
             run_agent=lambda *a, **k: good)
    # Second call hits the cache (admit not consumed); floor must still apply.
    out2 = pf.forge(ITEM, FP, host="t.example", provider=FakeProvider(),
                    in_scope=["t.example"], ledger=led, model="m",
                    run_agent=_empty_llm)
    assert _has_kb_oracle(out2), "seed floor must apply on the cache-hit path too"


def test_forge_seeds_not_cached(tmp_path):
    cache_path = tmp_path / "payload-cache.json"
    pf.forge(ITEM, FP, host="t.example", provider=FakeProvider(),
             in_scope=["t.example"],
             ledger=pf.ForgeLedger(1, cache_path=cache_path), model="m",
             run_agent=_empty_llm)
    data = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    flat = [s for v in data.values() if isinstance(v, list) for s in v]
    assert not any(isinstance(s, dict) and s.get("kb_oracle") for s in flat), \
        "KB seeds must not be persisted to the distrusted cache"


def test_forge_floor_survives_full_cache(tmp_path):
    led = _ledger(tmp_path)
    # A stale pre-KB cache already yielding the full 6 scenarios (no kb_oracle).
    full = {"data": [{"payload": f"' OR {i}=1--",
                      "inject_at": {"location": "param", "name": "email"},
                      "oracle": {"type": "reflect", "expect": "x"}} for i in range(1, 7)]}
    pf.forge(ITEM, FP, host="t.example", provider=FakeProvider(),
             in_scope=["t.example"], ledger=led, model="m",
             run_agent=lambda *a, **k: full)
    out2 = pf.forge(ITEM, FP, host="t.example", provider=FakeProvider(),
                    in_scope=["t.example"], ledger=led, model="m",
                    run_agent=_empty_llm)
    assert len(out2) <= 6
    assert _has_kb_oracle(out2), "at least one KB seed must survive a full cache"
