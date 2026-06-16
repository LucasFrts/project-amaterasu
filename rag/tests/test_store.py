import pytest

from amaterasu.rag.chunk import Chunk
from amaterasu.rag.store import Store, chunk_metadata


def _chunk(cid, tier, classes, severity=None, year=None, source="watchstack"):
    return Chunk(
        id=cid, text=f"text {cid}", heading="", chunk_idx=0,
        source=source, doc_id=cid.split(":")[0], title="T", url="http://u",
        severity=severity, cvss=None, year=year,
        vuln_class=classes, impact_tier=tier,
    )


def test_chunk_metadata_omits_none_and_adds_vc_keys():
    m = chunk_metadata(_chunk("a:0", 0, ["rce", "auth-bypass"]))
    assert "severity" not in m and "cvss" not in m and "year" not in m
    assert m["vuln_class"] == "rce,auth-bypass"
    assert m["impact_tier"] == 0
    assert m["vc_rce"] is True
    assert m["vc_auth_bypass"] is True


def test_chunk_metadata_keeps_present_scalars():
    m = chunk_metadata(_chunk("a:0", 1, ["sqli"], severity="CRITICAL", year=2025))
    assert m["severity"] == "CRITICAL"
    assert m["year"] == 2025


def test_upsert_is_idempotent(tmp_path):
    store = Store(path=tmp_path / "chroma", name="t")
    c = _chunk("a:0", 2, ["ssrf"])
    store.upsert([c], [[0.1, 0.2, 0.3]])
    store.upsert([c], [[0.1, 0.2, 0.3]])   # same id again
    assert store.stats()["chunks"] == 1


def test_query_where_filter(tmp_path):
    store = Store(path=tmp_path / "chroma", name="t")
    store.upsert(
        [_chunk("a:0", 0, ["rce"]), _chunk("b:0", 2, ["ssrf"])],
        [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0]],
    )
    hits = store.query([1.0, 0.0, 0.0], where={"vc_rce": True}, k=5)
    assert len(hits) == 1
    assert hits[0]["meta"]["doc_id"] == "a"
    assert "distance" in hits[0] and "document" in hits[0]
