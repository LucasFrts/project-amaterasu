"""make_dom_oracle warms the SPA once per origin before the first payload nav,
so a client-side solve/victim emit that rides a transport opened at app start
actually lands. Cold single-nav to the payload URL loses it (measured live).
Generic: just loads the app root; no target-specific knowledge.

`bootstrap_s` is the warm-settle duration AND the on/off switch: >0 warms the
app root once per origin then waits that long; 0 disables the warm-up entirely."""
from amaterasu.agent.browser_backend import make_dom_oracle

_PROBE = {"global": "__amat_xss_z__", "expect": "tok"}


class _RecBackend:
    """Records navigations; the injected handler 'executes' (global set) so the
    probe confirms immediately and the settle loop exits fast."""
    def __init__(self):
        self.navs = []

    def navigate(self, url):
        self.navs.append(url)

    def evaluate(self, script):
        return "tok"   # global reads back the expected token -> executed


def test_bootstraps_origin_root_before_first_probe():
    be = _RecBackend()
    fn = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.01)
    snap = fn("http://h.t/#/search?q=PAYLOAD", _PROBE)
    assert snap["global_set"] is True
    assert be.navs[0] == "http://h.t/"                 # app root warmed FIRST
    assert be.navs[1] == "http://h.t/#/search?q=PAYLOAD"


def test_bootstrap_is_once_per_origin():
    be = _RecBackend()
    fn = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.01)
    fn("http://h.t/#/search?q=A", _PROBE)
    fn("http://h.t/#/search?q=B", _PROBE)              # same origin -> no re-boot
    roots = [u for u in be.navs if u == "http://h.t/"]
    assert len(roots) == 1
    fn("http://other.t/#/search?q=C", _PROBE)          # new origin -> boots again
    assert "http://other.t/" in be.navs


def test_bootstrap_zero_disables_warmup():
    be = _RecBackend()
    fn = make_dom_oracle(be, settle_s=0.0, bootstrap_s=0.0)
    fn("http://h.t/#/s?q=A", _PROBE)
    assert be.navs == ["http://h.t/#/s?q=A"]           # no root warm nav at all
