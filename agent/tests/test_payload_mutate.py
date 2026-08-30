from amaterasu.agent.payload_mutate import (MARKER_TRANSPARENT, MUTATORS,
                                            MUTATORS_FOR_CLASS, expand)


def test_url_and_double_url():
    assert MUTATORS["url"]("a b") == "a%20b"
    assert MUTATORS["double_url"]("a b") == "a%2520b"


def test_html_entity_and_from_char_code():
    assert MUTATORS["html_entity"]("ab") == "&#x61;&#x62;"
    assert MUTATORS["from_char_code"]("ab") == "String.fromCharCode(97,98)"


def test_case_mix_needs_letters():
    assert MUTATORS["case_mix"]("select") == "SeLeCt"
    assert MUTATORS["case_mix"]("12345") is None       # no letters -> not applicable


def test_space_mutators_return_none_without_space():
    for name in ("sql_comment_split", "whitespace_alt", "ifs_sub"):
        assert MUTATORS[name]("nospace") is None
    assert MUTATORS["sql_comment_split"]("or 1=1") == "or/**/1=1"
    assert MUTATORS["whitespace_alt"]("or 1=1") == "or%0a1=1"
    assert MUTATORS["ifs_sub"]("cat /etc/hostname") == "cat${IFS}/etc/hostname"


def test_ip_mutators():
    assert MUTATORS["ip_decimal"]("http://127.0.0.1/x") == "http://2130706433/x"
    assert MUTATORS["ip_hex"]("http://127.0.0.1/x") == "http://0x7f000001/x"
    assert MUTATORS["ipv6_mapped"]("http://127.0.0.1/x") == "http://[::ffff:127.0.0.1]/x"
    assert MUTATORS["at_userinfo"]("http://169.254.169.254/") == \
        "http://amaterasu@169.254.169.254/"
    assert MUTATORS["ip_decimal"]("http://example.com/") is None


def test_proto_alt_and_xxe_mutators():
    assert MUTATORS["proto_alt"]('{"__proto__":{"x":1}}') == \
        '{"constructor.prototype":{"x":1}}'
    assert MUTATORS["proto_alt"]('{"a":1}') is None
    assert MUTATORS["param_entity"]('<!ENTITY xxe SYSTEM "file:///etc/passwd">') == \
        '<!ENTITY % xxe SYSTEM "file:///etc/passwd">'
    assert MUTATORS["utf16"]('<?xml version="1.0"?><a/>').startswith(
        '<?xml version="1.0" encoding="UTF-16"?>')


def test_registry_covers_every_payload_class():
    from amaterasu.agent.payload_mutate import MUTATORS_FOR_CLASS as reg
    expected = {"xss", "sqli", "ssti", "rce", "command-injection", "deserialization",
                "xxe", "ssrf", "nosqli", "prototype-pollution"}
    assert expected <= set(reg)
    for names in reg.values():
        assert all(n in MUTATORS for n in names)


def test_no_mutator_output_is_dead_on_arrival_at_the_gate():
    """F2: a mutator whose output the gate always rejects burns a variant slot for
    nothing (the `echo <b64>|base64 -d|sh` wrapper did exactly that)."""
    from amaterasu.agent.payload_gate import check
    assert "b64_wrapper" not in MUTATORS
    for vuln_class, names in MUTATORS_FOR_CLASS.items():
        assert "b64_wrapper" not in names
        for text, _enc in expand("cat /etc/hostname", vuln_class, cap=9):
            assert check(text) is None, (vuln_class, text)


def test_expand_returns_base_first_and_respects_cap():
    out = expand("<svg onload=alert(1)>", "xss", cap=2)
    assert out[0] == ("<svg onload=alert(1)>", [])
    assert len(out) <= 3
    assert all(isinstance(p, str) and isinstance(e, list) for p, e in out)


def test_expand_dedupes_identical_variants():
    out = expand("abc", "xss", cap=6)
    texts = [p for p, _ in out]
    assert len(texts) == len(set(texts))


def test_expand_drops_variants_that_destroy_the_marker():
    out = expand("alert('amt7f3x')", "xss", cap=6, marker="amt7f3x")
    for text, encs in out:
        if encs and encs[0] in MARKER_TRANSPARENT:
            continue
        assert "amt7f3x" in text


def test_expand_unknown_class_returns_base_only():
    assert expand("x", "not-a-class") == [("x", [])]
