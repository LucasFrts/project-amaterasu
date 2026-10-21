from amaterasu.scout.h1_client import RealHackerOneClient


def test_real_client_delegates_to_loaded_module(monkeypatch):
    client = RealHackerOneClient()
    calls = {}
    client._mod.get_program_stats = lambda h: calls.setdefault("stats", h) and {"program": h}
    client._mod.get_program_policy = lambda h: calls.setdefault("policy", h) and {"scopes": []}
    assert client.get_program_stats("privy")["program"] == "privy"
    assert client.get_program_policy("privy")["scopes"] == []
    assert calls == {"stats": "privy", "policy": "privy"}


def test_real_client_loads_the_live_server_module():
    client = RealHackerOneClient()
    assert hasattr(client._mod, "get_program_stats")
    assert hasattr(client._mod, "get_program_policy")
