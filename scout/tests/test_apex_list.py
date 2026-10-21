from amaterasu.scout.apex_list import list_apexes


class FakeClient:
    def __init__(self, policy): self._policy = policy
    def get_program_stats(self, handle): return {}
    def get_program_policy(self, handle): return self._policy


def test_list_apexes_maps_scopes():
    client = FakeClient({"scopes": [
        {"identifier": "privy.io", "type": "URL", "bounty_eligible": True},
        {"identifier": "docs.privy.io", "type": "URL", "bounty_eligible": False},
    ]})
    out = list_apexes("privy", client=client)
    assert out == [
        {"identifier": "privy.io", "asset_type": "URL", "bounty_eligible": True},
        {"identifier": "docs.privy.io", "asset_type": "URL", "bounty_eligible": False},
    ]


def test_list_apexes_empty_scopes_returns_empty_list():
    client = FakeClient({"scopes": []})
    assert list_apexes("privy", client=client) == []


def test_list_apexes_missing_scopes_key_returns_empty_list():
    client = FakeClient({"error": "Program 'nope' not found"})
    assert list_apexes("nope", client=client) == []
