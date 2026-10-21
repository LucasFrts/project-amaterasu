from amaterasu.agent.config import DS_FLASH, LLM_CACHE_HIT_PER_1M, llm_cost_usd


def test_llm_cost_cache_hit_cheaper():
    with_cache = llm_cost_usd(DS_FLASH, 100, 0, cache_hit_tokens=100)
    without_cache = llm_cost_usd(DS_FLASH, 100, 0)
    assert with_cache < without_cache
    assert with_cache == 100 / 1e6 * LLM_CACHE_HIT_PER_1M[DS_FLASH]


def test_llm_cost_backcompat_3arg():
    # Pre-change formula: all input priced at the normal input rate.
    from amaterasu.agent.config import LLM_PRICING_PER_1M
    in_rate, out_rate = LLM_PRICING_PER_1M[DS_FLASH]
    expected = 100 / 1e6 * in_rate + 50 / 1e6 * out_rate
    assert llm_cost_usd(DS_FLASH, 100, 50) == expected
