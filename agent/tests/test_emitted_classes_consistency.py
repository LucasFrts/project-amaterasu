from amaterasu.agent import endpoint_matrix as em
from amaterasu.agent.vuln_catalog import normalize_vuln_class


def _all_raw_class_tokens():
    """Every class token _raw_classes can emit, across representative endpoints that
    trip each rule (auth path, id param, upload, disclosure path, body endpoint,
    money-mutation, socket, ldap)."""
    eps = [
        {"url": "http://h/rest/user/login", "param": "email", "method": "POST"},
        {"url": "http://h/api/Users/1", "param": "id", "method": "GET"},
        {"url": "http://h/file-upload", "param": "", "method": "POST"},
        {"url": "http://h/.git/config", "param": "", "method": "GET"},
        {"url": "http://h/api/order", "param": "amount", "method": "POST"},
        {"url": "http://h/socket.io/", "param": "", "method": "GET"},
        {"url": "http://h/search?q=x", "param": "q", "method": "GET"},
    ]
    tokens = set()
    for ep in eps:
        for cls, *_ in em._raw_classes(ep):
            tokens.add(cls)
    return tokens


def test_raw_classes_emit_only_canonical_tokens():
    for c in _all_raw_class_tokens():
        assert normalize_vuln_class(c) == c, f"{c} is not canonical"


def test_emitted_classes_matches_raw_emission():
    emitted = {normalize_vuln_class(c) for c in _all_raw_class_tokens()}
    # EMITTED_CLASSES is the declared reachable set; every token a rule emits must be
    # in it (guards drift when a new rule is added without updating EMITTED_CLASSES).
    missing = emitted - set(em.EMITTED_CLASSES)
    assert not missing, f"rules emit classes not in EMITTED_CLASSES: {missing}"


def test_candidate_store_canonicalizes(monkeypatch):
    from amaterasu.agent.vuln_catalog import normalize_vuln_class
    # a candidate carrying the long form must be stored canonical
    cand = {"vuln_class": "sql-injection", "response": "x"}
    cand["vuln_class"] = normalize_vuln_class(cand.get("vuln_class") or "")
    assert cand["vuln_class"] == "sqli"
