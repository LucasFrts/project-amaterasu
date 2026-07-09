from amaterasu.agent.memory.recall import recall


class FakeStore:
    def __init__(self, rows):
        self._rows = rows
    def search(self, query, k):
        return self._rows[:k]


def _row(vc, dist, app_fp=""):
    return {"host": "h", "vuln_class": vc, "kind": "probe", "claim": vc,
            "text": vc, "ts": "t", "app_fingerprint": app_fp, "distance": dist}


def test_merges_and_sorts_by_distance():
    run = FakeStore([_row("idor", 0.30)])
    tgt = FakeStore([_row("ssrf", 0.10)])
    hits = recall("q", run_store=run, target_store=tgt, k=6)
    assert [h["vuln_class"] for h in hits] == ["ssrf", "idor"]
    assert hits[0]["tier"] == "target" and hits[1]["tier"] == "run"


def test_target_hit_stale_on_app_fingerprint_change():
    tgt = FakeStore([_row("idor", 0.1, app_fp="v13")])
    hits = recall("q", run_store=FakeStore([]), target_store=tgt,
                  current_app_fingerprint="v14")
    assert hits[0]["stale"] is True


def test_run_hit_never_stale():
    run = FakeStore([_row("idor", 0.1, app_fp="v13")])
    hits = recall("q", run_store=run, current_app_fingerprint="v14")
    assert hits[0]["stale"] is False


def test_broken_store_degrades_to_empty():
    class Boom:
        def search(self, q, k):
            raise RuntimeError("chroma down")
    assert recall("q", run_store=Boom()) == []
