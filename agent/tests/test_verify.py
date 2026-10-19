from amaterasu.agent.verify import verify_candidates


def test_annotates_and_caps():
    cands = [{"id": i} for i in range(5)]
    seen = []

    def vf(c):
        seen.append(c["id"])
        return {"real": c["id"] % 2 == 0, "why": "x"}

    out = verify_candidates(cands, verify_fn=vf, max_n=3)
    assert len(seen) == 3
    assert out[0]["verify"]["real"] is True
    assert out[1]["verify"]["real"] is False
    assert all("confirmed" not in c for c in out)


def test_default_caps_at_candidate_count_and_tolerates_verify_errors():
    cands = [{"id": 0}, {"id": 1}]

    def vf(c):
        if c["id"] == 1:
            raise RuntimeError("verify agent crashed")
        return {"real": True, "why": "ok"}

    out = verify_candidates(cands, verify_fn=vf)
    assert out[0]["verify"]["real"] is True
    # a crashing verify never aborts the batch; it degrades to no annotation
    assert out[1].get("verify") is None


def test_empty_is_noop():
    assert verify_candidates([], verify_fn=lambda c: {"real": True}) == []
