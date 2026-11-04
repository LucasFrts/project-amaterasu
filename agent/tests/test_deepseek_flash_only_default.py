"""Pins the flash-only DeepSeek default (2026-11-04).

Verified live against the DeepSeek API (`GET /models`) and the official pricing
page on 2026-11-04. Two models exist:

    deepseek-flash    DeepSeek-V4.1-Flash-1017   in 0.30 / out 1.20 (peak, per 1M)
    deepseek-v4-pro   DeepSeek-V4-Pro-0813       in 1.32 / out 3.96 (peak, per 1M)

Pro is 4.4x the input and 3.3x the output price of Flash, is the OLDER model
version, has no vision and a 5x lower concurrency limit. So no default phase may
route to it: it is opt-in only, via `--model deepseek-v4-pro`.

`deepseek-v4-flash` is a RETIRED legacy alias (still accepted, served by and
billed as V4.1-Flash-1017) — the canonical id is `deepseek-flash`, and that is
what the API echoes back in the response's `model` field.

The cheap tier keeps a distinct marker id (`deepseek-flash:cheap`) because
HybridProvider routes the local Ollama tier on `model == MODEL_CHEAP`. With every
tier on one wire model, collapsing the ids would send validate/consult/hunt to
qwen3.5:2b as well. The marker is normalized to the canonical id at the single
wire choke point.
"""
import pytest

from amaterasu.agent import config
from amaterasu.agent.deepseek.provider import DeepSeekProvider, wire_model


class _Msg:
    def __init__(self, content=None, tool_calls=None, reasoning_content=None):
        self.content, self.tool_calls, self.reasoning_content = (
            content, tool_calls, reasoning_content)


class _Choice:
    def __init__(self, msg): self.message = msg


class _Resp:
    def __init__(self, msg): self.choices = [_Choice(msg)]


class _FakeClient:
    def __init__(self, msgs, captured=None):
        self._msgs = iter(msgs)
        self.captured = captured if captured is not None else []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.captured.append(kwargs)
        return _Resp(next(self._msgs))


# ── the ids themselves ────────────────────────────────────────────────────────

def test_flash_is_the_canonical_id_not_the_retired_legacy_alias():
    assert config.DS_FLASH == "deepseek-flash"


def test_pro_id_still_exists_for_the_explicit_model_override():
    # Kept so `--model deepseek-v4-pro` remains expressible; just never a default.
    assert config.DS_PRO == "deepseek-v4-pro"


def test_cheap_marker_is_a_flash_variant_not_a_second_model():
    assert config.MODEL_CHEAP.startswith(config.DS_FLASH)
    assert config.MODEL_CHEAP != config.DS_FLASH   # distinct for tier routing


# ── no default route reaches Pro ──────────────────────────────────────────────

def _default_model_values():
    return {
        "MODEL_CHEAP": config.MODEL_CHEAP,
        "MODEL_MID": config.MODEL_MID,
        "MODEL_HEAVY": config.MODEL_HEAVY,
        "DEFAULT_MODEL": config.DEFAULT_MODEL,
        "FLOW_MODEL": config.FLOW_MODEL,
        "HUNT_MODEL_SEED": config.HUNT_MODEL_SEED,
        "HUNT_MODEL_NOSIG": config.HUNT_MODEL_NOSIG,
        **{f"PHASE_MODELS[{k}]": v for k, v in config.PHASE_MODELS.items()},
    }


@pytest.mark.parametrize("name", sorted(_default_model_values()))
def test_no_default_tier_or_phase_routes_to_pro(name):
    value = _default_model_values()[name]
    assert wire_model(value) == config.DS_FLASH, (
        f"{name}={value!r} does not resolve to {config.DS_FLASH} on the wire"
    )


@pytest.mark.parametrize("args", [
    ("report", {}), ("triage", {}), ("validate", {}), ("cve_analyst", {}),
    ("payload_smith", {}), ("consult", {}),
    ("hunt", {"case": "seed"}), ("hunt", {"case": "root"}),
    ("hunt", {"seed": {"confidence": 0.9}}), ("hunt", {"seed": {"confidence": 0.2}}),
])
def test_model_for_never_resolves_to_pro(args):
    phase, kw = args
    assert wire_model(config.model_for(phase, **kw)) == config.DS_FLASH


# STRIX_LLM's flash default has one owner: agent/tests/test_load_env_strix.py
# (load_env writes it straight into os.environ, outside monkeypatch's view).


# ── pricing matches the official table (peak rates) ───────────────────────────

def test_pricing_matches_the_official_peak_rates():
    assert config.LLM_PRICING_PER_1M[config.DS_FLASH] == (0.30, 1.20)
    assert config.LLM_PRICING_PER_1M[config.DS_PRO] == (1.32, 3.96)


def test_cache_hit_pricing_matches_the_official_peak_rates():
    assert config.LLM_CACHE_HIT_PER_1M[config.DS_FLASH] == 0.006
    assert config.LLM_CACHE_HIT_PER_1M[config.DS_PRO] == 0.044


def test_the_cheap_marker_is_priced_exactly_like_flash():
    # Telemetry logs the marker id, so an unpriced marker would show cost '—'
    # for every cheap-tier call and silently lose the whole tier from the
    # cost report.
    marker = config.llm_cost_usd(config.MODEL_CHEAP, 1_000_000, 1_000_000)
    flash = config.llm_cost_usd(config.DS_FLASH, 1_000_000, 1_000_000)
    assert marker is not None
    assert marker == flash


def test_pro_is_still_priced_for_an_explicit_override_run():
    assert config.llm_cost_usd(config.DS_PRO, 1_000_000, 0) == pytest.approx(1.32)


# ── the wire choke point normalizes the marker ────────────────────────────────

def test_wire_model_strips_the_tier_marker():
    assert wire_model(config.MODEL_CHEAP) == "deepseek-flash"
    assert wire_model("deepseek-flash") == "deepseek-flash"
    assert wire_model("deepseek-v4-pro") == "deepseek-v4-pro"


def test_wire_model_canonicalizes_the_retired_legacy_alias():
    assert wire_model("deepseek-v4-flash") == "deepseek-flash"


def test_provider_sends_the_canonical_id_for_a_cheap_tier_call():
    client = _FakeClient([_Msg(content="done")])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p.complete("triage", model=config.MODEL_CHEAP, max_turns=2, timeout=30)
    assert client.captured[0]["model"] == "deepseek-flash"


def test_telemetry_keeps_the_tier_marker_so_the_cost_report_can_split_tiers(tmp_path):
    from amaterasu.agent.telemetry import EventLog
    client = _FakeClient([_Msg(content="done")])
    p = DeepSeekProvider(["api.t.com"], client=client)
    p.event_log = EventLog(tmp_path)
    events = []
    p.event_log.emit = lambda t, **kw: events.append({"type": t, **kw})
    p.complete("triage", model=config.MODEL_CHEAP, max_turns=2, timeout=30)
    models = [e["detail"]["model"] for e in events
              if e["type"] == "llm_call" and "model" in e.get("detail", {})]
    assert models == [config.MODEL_CHEAP]


# ── the local tier must not widen ─────────────────────────────────────────────

def test_hybrid_routes_only_the_cheap_tier_to_ollama():
    """The regression this marker exists to prevent: with every tier on one wire
    model, a collapsed id would send validate/consult/hunt to the local model."""
    from amaterasu.agent.ollama_provider import HybridProvider

    class _DS:
        _executor = None
        def __init__(self): self.calls = []
        def complete_ex(self, prompt, *, model, **kw):
            self.calls.append(model)
            return "ds", 1

    ds = _DS()
    local = []

    h = HybridProvider(ds, base_url="http://x/v1", model="qwen3.5:2b")
    h._complete_ollama = lambda prompt, **kw: (local.append(1), ("local", 1))[1]

    h.complete_ex("a", model=config.MODEL_CHEAP, max_turns=2, timeout=30)
    assert local == [1] and ds.calls == []

    h.complete_ex("b", model=config.MODEL_MID, max_turns=2, timeout=30)
    h.complete_ex("c", model=config.MODEL_HEAVY, max_turns=2, timeout=30)
    assert local == [1], "MID/HEAVY must never reach the local model"
    assert ds.calls == [config.MODEL_MID, config.MODEL_HEAVY]
