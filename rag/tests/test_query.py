from amaterasu.rag.query import query, build_where, Hit


class _FakeEmbedder:
    def encode(self, texts):
        return [[0.0, 0.0, 1.0] for _ in texts]


class _FakeStore:
    """Returns canned candidates regardless of vector; records the where passed."""
    def __init__(self, candidates):
        self.candidates = candidates
        self.last_where = "UNSET"

    def query(self, vector, where, k):
        self.last_where = where
        return self.candidates[:k]


def _cand(doc_id, distance, tier, classes="", source="watchstack",
          severity="HIGH", url="http://u", title="T", heading=""):
    return {
        "document": f"snippet for {doc_id}",
        "distance": distance,
        "meta": {
            "doc_id": doc_id, "source": source, "url": url, "title": title,
            "impact_tier": tier, "vuln_class": classes, "heading": heading,
            "severity": severity,
        },
    }


def test_impact_tier_reranks_above_similar_match():
    # A: higher similarity (lower distance) but low impact (tier 3)
    # B: slightly lower similarity but RCE (tier 0)
    cands = [_cand("A", 0.20, 3), _cand("B", 0.22, 0)]
    store = _FakeStore(cands)
    hits = query("blind ssrf", k=2, embedder=_FakeEmbedder(), store=store)
    # sim_A = 0.80, final_A = 0.80 - 3*0.05 = 0.65
    # sim_B = 0.78, final_B = 0.78 - 0*0.05 = 0.78  -> B first
    assert hits[0].ref == "B"
    assert hits[1].ref == "A"
    assert isinstance(hits[0], Hit)


def test_hit_fields_populated():
    store = _FakeStore([_cand("CVE-1", 0.1, 0, classes="rce,ssrf",
                              url="http://w/CVE-1", title="Doctreat")])
    hit = query("x", k=1, embedder=_FakeEmbedder(), store=store)[0]
    assert hit.title == "Doctreat"
    assert hit.source == "watchstack"
    assert hit.ref == "CVE-1"
    assert hit.impact_tier == 0
    assert hit.vuln_class == ["rce", "ssrf"]
    assert hit.snippet.startswith("snippet for")
    assert hit.score > 0


def test_build_where_combines_filters():
    w = build_where(impact="rce", severity="CRITICAL", min_year=2024, source="watchstack")
    assert {"vc_rce": True} in w["$and"]
    assert {"severity": "CRITICAL"} in w["$and"]
    assert {"year": {"$gte": 2024}} in w["$and"]
    assert {"source": "watchstack"} in w["$and"]


def test_build_where_single_filter_not_wrapped():
    assert build_where(impact="ssrf", severity=None, min_year=None, source=None) == {"vc_ssrf": True}


def test_build_where_none_when_no_filters():
    assert build_where(None, None, None, None) is None


def test_query_passes_where_to_store():
    store = _FakeStore([_cand("A", 0.1, 0)])
    query("x", k=1, impact="rce", embedder=_FakeEmbedder(), store=store)
    assert store.last_where == {"vc_rce": True}
