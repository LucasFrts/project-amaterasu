from amaterasu.scout.hypothesis import Hypothesis, parse_hypothesis_reply

VALID = '''Some preamble text.
```json
[{"vuln_class": "SSRF", "target_hint": "api.privy.io", "rationale": "new wildcard zone", "confidence": 0.7}]
```
'''

def test_parses_valid_fenced_json_block():
    out = parse_hypothesis_reply(VALID, source="broad")
    assert out == [Hypothesis(vuln_class="ssrf", target_hint="api.privy.io",
                               rationale="new wildcard zone", confidence=0.7,
                               source="broad")]

def test_clamps_out_of_range_confidence():
    raw = '```json\n[{"vuln_class": "xss", "target_hint": "h", "rationale": "r", "confidence": 5.0}]\n```'
    out = parse_hypothesis_reply(raw, source="specific")
    assert out[0].confidence == 1.0

def test_malformed_json_returns_empty_list():
    assert parse_hypothesis_reply("not json at all", source="broad") == []

def test_missing_fenced_block_returns_empty_list():
    assert parse_hypothesis_reply("no code fence here", source="broad") == []

def test_entry_missing_required_field_is_skipped_not_fatal():
    raw = '```json\n[{"vuln_class": "xss"}, {"vuln_class": "ssrf", "target_hint": "h", "rationale": "r", "confidence": 0.5}]\n```'
    out = parse_hypothesis_reply(raw, source="specific")
    assert len(out) == 1
    assert out[0].vuln_class == "ssrf"

def test_unrecognized_vuln_class_passes_through_lowercased():
    raw = '```json\n[{"vuln_class": "Totally-New-Class", "target_hint": "h", "rationale": "r", "confidence": 0.5}]\n```'
    out = parse_hypothesis_reply(raw, source="broad")
    assert out[0].vuln_class == "totally-new-class"
