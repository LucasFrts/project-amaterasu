"""Slice 1: validate-phase candidate drain.

Every residual candidate left in state["candidates"] must pass through the 7-Q
gate (ranked, deduped, budget-bounded) so a run never ends with promotable
candidates it simply never looked at (the `unvalidated_candidates` leak)."""
from amaterasu.agent import validate_drain


def _cand(name, tier=3, boost=0, confirmed_sig=None):
    c = {"name": name, "impact_tier": tier, "rank_boost": boost,
         "vuln_class": "idor", "url": f"https://h/{name}"}
    if confirmed_sig is not None:
        c["_sig"] = confirmed_sig
    return c


def test_rank_candidates_order():
    # lower impact_tier first; within a tier, higher rank_boost first
    cands = [_cand("a", tier=3, boost=0), _cand("b", tier=1, boost=0),
             _cand("c", tier=1, boost=5)]
    ranked = validate_drain.rank_candidates(cands)
    assert [c["name"] for c in ranked] == ["c", "b", "a"]


def test_drain_validates_ranked_until_cap():
    calls = []
    cands = [_cand("a", tier=3), _cand("b", tier=1, boost=5), _cand("c", tier=1)]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: calls.append(c["name"]) or False,
        is_dupe_fn=lambda c, cf: False, rank_fn=validate_drain.rank_candidates, cap=2)
    assert calls == ["b", "c"]            # ranked order, stopped at cap
    assert res["validated"] == 2
    assert res["capped"] == 1


def test_drain_skips_confirmed_and_dupes():
    calls = []
    cands = [_cand("dupe"), _cand("fresh")]
    res = validate_drain.drain(
        cands, confirmed=[{"x": 1}],
        validate_fn=lambda c: calls.append(c["name"]) or False,
        is_dupe_fn=lambda c, cf: c["name"] == "dupe",
        rank_fn=lambda x: x, cap=10)
    assert calls == ["fresh"]
    assert res["skipped_dupe"] == 1
    assert res["validated"] == 1


def test_drain_honors_cap():
    cands = [_cand(str(i)) for i in range(50)]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x,
        cap=validate_drain.DRAIN_CAP)
    assert res["validated"] == validate_drain.DRAIN_CAP


def test_drain_counts_promotions():
    cands = [_cand("a"), _cand("b"), _cand("c")]
    promoted = {"a", "c"}
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: c["name"] in promoted,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=10)
    assert res["promoted"] == 2


def test_drain_fail_safe():
    seen = []

    def _vf(c):
        seen.append(c["name"])
        if c["name"] == "boom":
            raise RuntimeError("validate blew up")
        return False

    cands = [_cand("a"), _cand("boom"), _cand("b")]
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=_vf,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=10)
    # the raising candidate does not sink the drain; the rest still run
    assert seen == ["a", "boom", "b"]
    assert res["promoted"] == 0


def test_drain_skips_already_validated():
    calls = []
    cands = [_cand("done"), _cand("fresh")]
    cands[0]["_validated"] = True
    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: calls.append(c["name"]) or False,
        is_dupe_fn=lambda c, cf: False, rank_fn=lambda x: x, cap=10)
    assert calls == ["fresh"]
    assert res["skipped_validated"] == 1


def test_drain_fail_safe_bad_rank():
    # a rank_fn that raises (e.g. impact_tier=None breaking the sort key) must not
    # sink the drain — it falls back to unranked order and still validates
    calls = []
    cands = [_cand("a"), _cand("b")]

    def _boom_rank(x):
        raise TypeError("'<' not supported between NoneType and int")

    res = validate_drain.drain(
        cands, confirmed=[], validate_fn=lambda c: calls.append(c["name"]) or False,
        is_dupe_fn=lambda c, cf: False, rank_fn=_boom_rank, cap=10)
    assert set(calls) == {"a", "b"}
    assert res["validated"] == 2
