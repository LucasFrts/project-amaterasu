from amaterasu.agent.recon import _valid_host, discover


class _Gate:
    in_patterns = ["localhost"]
    def allows(self, url):
        return "localhost" in url


def test_valid_host_accepts_localhost():
    assert _valid_host("localhost") is True


def test_valid_host_still_rejects_junk_and_bare_labels():
    assert _valid_host("policy prose that slipped in") is False
    assert _valid_host("randomword") is False          # bare non-loopback single label
    assert _valid_host("app.example.com") is True


def test_discover_seeds_localhost():
    # subfinder returns nothing; the explicit localhost seed must still surface.
    def runner_fn(tool, target):
        class R: ran = True; stdout = ""; stderr = ""
        return R()
    hosts = discover("localhost", _Gate(), runner_fn=runner_fn)
    assert ("localhost", "core") in hosts
