from amaterasu.scout.roles import broad_hypothesis, specific_hypothesis


class FakeProvider:
    def __init__(self, reply): self.reply = reply
    def complete(self, prompt, model=None, **kw): return self.reply


VALID_REPLY = '```json\n[{"vuln_class": "ssrf", "target_hint": "api.privy.io", "rationale": "new zone", "confidence": 0.6}]\n```'


def test_broad_hypothesis_tags_source():
    out = broad_hypothesis("privy", provider=FakeProvider(VALID_REPLY), context={})
    assert out and out[0].source == "broad"


def test_specific_hypothesis_tags_source():
    out = specific_hypothesis("privy", provider=FakeProvider(VALID_REPLY), context={})
    assert out and out[0].source == "specific"


def test_malformed_reply_yields_empty_list_not_exception():
    out = broad_hypothesis("privy", provider=FakeProvider("garbage"), context={})
    assert out == []
