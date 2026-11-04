import importlib
import os

from amaterasu.agent import config


def test_llm_cost_usd_priced_model():
    # deepseek-flash priced at (0.30, 1.20) per 1M tokens -- the official PEAK
    # rate (off-peak is exactly half), pinned in test_deepseek_flash_only_default.
    cost = config.llm_cost_usd(config.DS_FLASH, 1_000_000, 1_000_000)
    assert round(cost, 4) == round(0.30 + 1.20, 4)


def test_llm_cost_usd_unknown_model_is_none():
    assert config.llm_cost_usd("some-unpriced-model", 1000, 1000) is None


def test_llm_cost_usd_handles_zero_and_none_tokens():
    assert config.llm_cost_usd(config.DS_PRO, 0, 0) == 0.0
    assert config.llm_cost_usd(config.DS_PRO, None, None) == 0.0


def test_load_env_populates_without_overriding(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("# comment\n\nDEEPSEEK_API_KEY=sk-from-file\n"
                   'export QUOTED="val with space"\n')
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    monkeypatch.delenv("QUOTED", raising=False)
    config.load_env(env)
    assert os.environ["DEEPSEEK_API_KEY"] == "sk-from-file"
    assert os.environ["QUOTED"] == "val with space"          # quotes + export stripped


def test_load_env_does_not_override_existing(tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text("DEEPSEEK_API_KEY=sk-from-file\n")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "sk-already-set")
    config.load_env(env)
    assert os.environ["DEEPSEEK_API_KEY"] == "sk-already-set"  # env wins over .env


def test_load_env_missing_file_is_noop(tmp_path):
    config.load_env(tmp_path / "nope.env")                     # must not raise


def test_phases_include_fingerprint_and_triage():
    assert config.PHASES == ["recon", "fingerprint", "triage", "battery", "explore_bot",
                             "cve_analyst", "hunt", "auth_hunt", "strix_exploit",
                             "validate", "report"]


def test_new_knobs_present():
    assert config.SPECIALIZED_PER_HOST >= 1
    assert isinstance(config.TRIAGE_MAX_TURNS, int) and config.TRIAGE_MAX_TURNS > 0


def test_triage_max_turns_is_three():
    # Cut from 8 -> 3: triage was spending its full budget on hunt-style path
    # enumeration instead of a light first pass (2026-07-02 spec).
    assert config.TRIAGE_MAX_TURNS == 3


def test_batch_triage_knobs_present():
    assert config.TRIAGE_BATCH_SIZE == 10
    assert config.TRIAGE_BATCH_MAX_TURNS == 2


def test_model_for_phase_policy():
    from amaterasu.agent.config import (model_for, MODEL_MID, MODEL_CHEAP)
    assert model_for("triage") == MODEL_CHEAP
    assert model_for("validate") == MODEL_MID
    assert model_for("report") == MODEL_CHEAP


def test_model_for_hunt_cases():
    from amaterasu.agent.config import (model_for, MODEL_MID, MODEL_CHEAP)
    assert model_for("hunt", case="seed") == MODEL_MID
    assert model_for("hunt", case="root") == MODEL_CHEAP
    assert model_for("hunt", case="suspected", seed={"confidence": 0.6}) == MODEL_MID
    assert model_for("hunt", case="suspected", seed={"confidence": 0.59}) == MODEL_CHEAP
    assert model_for("hunt", case="suspected", seed=None) == MODEL_CHEAP   # no score -> cheap


def test_no_auto_phase_uses_max_thinking():
    from amaterasu.agent.config import thinking_for
    # No auto phase uses max-effort thinking — that is consult-only.
    for phase in ("triage", "validate", "report"):
        _enabled, effort = thinking_for(phase)
        assert effort != "max"
    # validate still gets thinking, just at "high" — not max.
    assert thinking_for("validate") == (True, "high")
    assert thinking_for("consult") == (True, "max")


def test_default_provider_is_hybrid():
    # The 3-way hybrid (ollama CHEAP -> deepseek -> opus senior) is the default;
    # an absent/unstable local tier degrades to deepseek at runtime.
    assert config.DEFAULT_PROVIDER == "hybrid"


def test_model_for_maps_to_deepseek_tiers():
    # Every tier is deepseek-flash on the wire now (pro is 4.4x/3.3x the price and
    # an older model version) -- the tiers differ by thinking effort, and the cheap
    # tier keeps a marker id so only IT is eligible for the local Ollama tier.
    # See agent/tests/test_deepseek_flash_only_default.py.
    from amaterasu.agent.config import (model_for, MODEL_CHEAP, MODEL_MID)
    assert model_for("report") == MODEL_CHEAP
    assert model_for("triage") == MODEL_CHEAP
    assert model_for("validate") == MODEL_MID
    assert model_for("hunt", case="seed") == MODEL_MID
    assert model_for("hunt", case="root") == MODEL_CHEAP
    assert model_for("hunt", seed={"confidence": 0.9}) == MODEL_MID
    assert model_for("hunt", seed={"confidence": 0.2}) == MODEL_CHEAP


def test_thinking_for_cheap_phases_disabled():
    from amaterasu.agent.config import thinking_for
    assert thinking_for("report") == (False, "")
    assert thinking_for("triage") == (False, "")
    assert thinking_for("hunt", case="root") == (False, "")


def test_thinking_for_judgment_phases_enabled():
    from amaterasu.agent.config import thinking_for
    assert thinking_for("validate") == (True, "high")
    assert thinking_for("consult") == (True, "max")
    assert thinking_for("hunt", case="impact") == (True, "high")


def test_triage_model_for_reserves_pro_for_high_signal():
    from amaterasu.agent.config import (triage_model_for, TRIAGE_PRO_SIGNAL_CUT,
                                        MODEL_MID, MODEL_CHEAP)
    cut = TRIAGE_PRO_SIGNAL_CUT
    # Default is the cheap tier — a small program where every host is "in top N"
    # but carries no real deterministic signal must NOT all get the pro tier
    # (the airbnb run ran 9/9 hosts on pro because they were all top-10).
    assert triage_model_for(signal_score=0.0, in_top=True) == MODEL_CHEAP
    assert triage_model_for(signal_score=cut - 0.01, in_top=True) == MODEL_CHEAP
    # Genuine high signal in the top band earns pro.
    assert triage_model_for(signal_score=cut, in_top=True) == MODEL_MID
    assert triage_model_for(signal_score=0.95, in_top=True) == MODEL_MID
    # High signal but outside the top band stays cheap (budget guard on wide scope).
    assert triage_model_for(signal_score=0.95, in_top=False) == MODEL_CHEAP
    # Explicit --model override wins over the policy.
    assert triage_model_for(signal_score=0.0, in_top=True, override="x") == "x"


def test_hunt_max_turns_scales_with_lead_strength():
    from amaterasu.agent.config import hunt_max_turns, HUNT_MAX_TURNS
    # A no-signal root hunt gets the smallest turn budget — it should not be
    # allowed to burn a 40-turn session accumulating full tool dumps.
    root = hunt_max_turns(case="root")
    seed = hunt_max_turns(case="seed")
    cve = hunt_max_turns(case="cve")
    sus_lo = hunt_max_turns(case="suspected", seed={"confidence": 0.2})
    sus_hi = hunt_max_turns(case="suspected", seed={"confidence": 0.9})
    assert root < sus_lo <= sus_hi < seed
    assert root < cve
    # seed / cve are real leads — full budget, capped at HUNT_MAX_TURNS.
    assert seed == HUNT_MAX_TURNS and cve == HUNT_MAX_TURNS
    # high-confidence suspected earns more turns than low-confidence.
    assert sus_hi > sus_lo
    # unknown case falls back to the full budget (never silently truncate a lead).
    assert hunt_max_turns(case=None) == HUNT_MAX_TURNS
    # a mined js-catalog endpoint is a FOCUSED probe, not a 40-turn "real lead" — it
    # gets a tighter base budget (progress-gated laps still extend a promising one),
    # so a rich SPA worklist doesn't burn ~10 min/hunt research-spinning.
    from amaterasu.agent.config import HUNT_ENDPOINT_MAX_TURNS
    js = hunt_max_turns(case="js-catalog")
    assert js == HUNT_ENDPOINT_MAX_TURNS
    assert sus_lo <= js < seed          # more than a weak guess, less than a full lead


def test_consult_budget_is_proportional():
    from amaterasu.agent.config import consult_budget
    assert consult_budget(0) == 1       # floor
    assert consult_budget(1) == 1
    assert consult_budget(5) == 1
    assert consult_budget(6) == 2       # ceil(6/5)
    assert consult_budget(20) == 4


def test_consult_constants_present():
    from amaterasu.agent import config
    assert "blocked" in config.CONSULT_REASONS and "needs_chaining" in config.CONSULT_REASONS
    assert config.CONSULT_PER_LEAD == 1
    assert config.CONSULT_ROUND_CAP == 2
    assert "rce" in config.IMPACT_CLASSES and "ssrf" in config.IMPACT_CLASSES


def test_rank_is_not_a_selectable_phase():
    # ranking is unconditional (within-host worklist); 'rank' must not be advertised
    assert "rank" not in config.PHASES


def test_phases_are_the_real_phase_machine_steps():
    assert config.PHASES == ["recon", "fingerprint", "triage", "battery", "explore_bot",
                            "cve_analyst", "hunt", "auth_hunt", "strix_exploit",
                            "validate", "report"]


def test_ollama_num_ctx_and_predict_defaults_and_env_override(monkeypatch):
    assert config.OLLAMA_NUM_CTX == 65536
    assert config.OLLAMA_NUM_PREDICT == 4096

    monkeypatch.setenv("OLLAMA_NUM_CTX", "8192")
    monkeypatch.setenv("OLLAMA_NUM_PREDICT", "512")
    reloaded = importlib.reload(config)
    try:
        assert reloaded.OLLAMA_NUM_CTX == 8192
        assert reloaded.OLLAMA_NUM_PREDICT == 512
    finally:
        monkeypatch.delenv("OLLAMA_NUM_CTX", raising=False)
        monkeypatch.delenv("OLLAMA_NUM_PREDICT", raising=False)
        importlib.reload(config)   # restore module-level state for later tests


def test_recon_strategist_budget_proportional_floor_of_one():
    from amaterasu.agent.config import recon_strategist_budget
    assert recon_strategist_budget(0) == 1
    assert recon_strategist_budget(1) == 1
    assert recon_strategist_budget(4) == 1
    assert recon_strategist_budget(5) == 1
    assert recon_strategist_budget(6) == 2
    assert recon_strategist_budget(20) == 4


def test_recon_strategist_floor_seconds_is_a_positive_int():
    from amaterasu.agent.config import RECON_STRATEGIST_FLOOR_SECONDS
    assert isinstance(RECON_STRATEGIST_FLOOR_SECONDS, int)
    assert RECON_STRATEGIST_FLOOR_SECONDS > 0


def test_recon_dispatch_wave_width_and_wall_are_sane():
    from amaterasu.agent import config
    assert config.RECON_DISPATCH_WAVE_WIDTH >= 1
    assert config.RECON_DISPATCH_WAVE_WALL_S > 0
