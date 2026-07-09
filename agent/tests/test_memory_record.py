from amaterasu.agent.memory.record import MemoryRecord


def _rec(**kw):
    base = dict(host="app.x.com", vuln_class="idor", kind="probe",
                claim="id param not authz-checked", text="tried id=2 -> 200",
                ts="2026-07-09T00:00:00Z")
    base.update(kw)
    return MemoryRecord(**base)


def test_fingerprint_stable_and_class_sensitive():
    a = _rec()
    b = _rec(text="different text", ts="2026-07-09T09:99:99Z")
    assert a.fingerprint() == b.fingerprint()          # text/ts not identifying
    c = _rec(vuln_class="ssrf")
    assert a.fingerprint() != c.fingerprint()           # class IS identifying


def test_metadata_is_chroma_safe():
    meta = _rec(app_fingerprint="").to_metadata()
    assert all(isinstance(v, (str, int, float, bool)) for v in meta.values())
    assert None not in meta.values()
    assert meta["vuln_class"] == "idor"


def test_from_hit_flattens():
    row = MemoryRecord.from_hit("tried id=2 -> 200",
                                _rec().to_metadata(), 0.12)
    assert row["host"] == "app.x.com"
    assert row["distance"] == 0.12
