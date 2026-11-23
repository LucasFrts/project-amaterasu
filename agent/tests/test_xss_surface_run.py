from amaterasu.agent.xss_surface import run

JS = 'var q=new URLSearchParams(location.hash.slice(1)).get("q");el.innerHTML=q;'
ROUTES = ["https://x/#/search?q="]


class SD:
    def __init__(self, surface=None):
        self.state = {"surface": surface if surface is not None else []}
        self.saves = 0

    def save(self):
        self.saves += 1


class Elog:
    def __init__(self):
        self.calls = []

    def subsystem(self, name, **kw):
        self.calls.append((name, kw))


class Gate:
    def __init__(self, deny=()):
        self.deny = set(deny)

    def allows(self, url):
        return url not in self.deny


def _run(sd, body_fn, gate=None, urls=("https://x/main.js",), budget=5):
    elog = Elog()
    r = run(sd, bundle_urls=list(urls), routes=ROUTES, fingerprint={}, body_fn=body_fn,
            scope_gate=gate or Gate(), budget=budget, elog=elog)
    return r, elog


def test_run_appends_surface_and_stashes_dom_candidates():
    sd = SD([{"url": "https://x/rest/products/search?q=", "method": "GET"}])
    r, elog = _run(sd, lambda u: JS)
    assert any(i.get("vuln_class") == "xss" and i.get("source") == "xss-surface" for i in sd.state["surface"])
    assert sd.state["xss_dom_sink_candidates"]
    assert r["ran"] is True and r["endpoints_added"] >= 1 and r["dom_candidates"]
    assert len(elog.calls) == 1
    name, kw = elog.calls[0]
    assert name == "xss_surface" and kw["ran"] is True and kw["fired"] is True
    assert sd.saves >= 1


def test_run_inert_without_body_fn():
    sd = SD([{"url": "https://x/s?q=", "method": "GET"}])
    r, elog = _run(sd, None)
    assert r["dom_candidates"] == [] and r["ran"] is True
    assert len(elog.calls) == 1 and elog.calls[0][1]["ran"] is True
    assert len(sd.state["surface"]) > 1


def test_run_skips_out_of_scope_bundle():
    called = []
    sd = SD()
    r, _ = _run(sd, lambda u: called.append(u) or JS, gate=Gate(deny=["https://x/main.js"]))
    assert called == [] and r["dom_candidates"] == []


def test_run_respects_budget():
    called = []
    _run(SD(), lambda u: called.append(u) or JS, urls=["https://x/a.js", "https://x/b.js", "https://x/c.js"], budget=1)
    assert len(called) <= 1


def test_run_never_raises_on_body_fn_error():
    def boom(u):
        raise RuntimeError("x")
    r, elog = _run(SD(), boom)
    assert r["ran"] is True and r["dom_candidates"] == []
    assert len(elog.calls) == 1
