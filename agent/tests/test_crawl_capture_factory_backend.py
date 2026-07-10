from amaterasu.agent import crawl as crawl_mod


def test_factory_memoizes_and_exposes_backend():
    made = []

    class FakeBackend:
        def __init__(self, ctx): self.ctx = ctx
        def evaluate(self, js): return "{}"

    def fake_spawn(context):
        be = FakeBackend(context)
        made.append(context)
        def driver_fn(url, **kw): return {"records": []}
        return driver_fn, be

    factory = crawl_mod.live_capture_factory(
        "apex", "/tmp/apex", ["*.x.test"], lambda u: True, _spawn=fake_spawn)

    d1 = factory("userA")
    d2 = factory("userA")            # memoized -> no second spawn
    assert d1 is d2
    assert made == ["userA"]

    be = factory.backend("userA")    # same context's backend
    assert isinstance(be, FakeBackend) and be.ctx == "userA"
    assert made == ["userA"]         # still one spawn

    factory.backend("userB")         # new context -> spawn
    assert made == ["userA", "userB"]
    factory.close_all()
