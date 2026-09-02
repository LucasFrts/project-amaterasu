"""Every lead enters through Worklist.push, so that is where an invented API version
gets corrected — once, for pivots and seeds alike, before a hunt is spent on a 404."""
from amaterasu.agent import pivots


def _wl(**kw):
    return pivots.Worklist([], is_tested=lambda k: False, in_scope=lambda h: True, **kw)


def test_push_rewrites_an_invented_version_when_a_canonicalizer_is_given():
    wl = _wl(canonicalize=lambda u: u.replace("/v1/", "/v2/"))
    wl.push(pivots.make_lead(url="https://x/api/front/v1/tip", host="x",
                             param="p", vuln_class="idor"))
    assert wl.pop_wave(1)[0].url == "https://x/api/front/v2/tip"


def test_dedup_sees_the_canonical_url_so_two_spellings_are_one_lead():
    wl = _wl(canonicalize=lambda u: u.replace("/v1/", "/v2/"))
    a = wl.push(pivots.make_lead(url="https://x/api/front/v1/tip", host="x",
                                 param="p", vuln_class="idor"))
    b = wl.push(pivots.make_lead(url="https://x/api/front/v2/tip", host="x",
                                 param="p", vuln_class="idor"))
    assert (a, b) == (True, False)


def test_no_canonicalizer_is_the_previous_behaviour():
    wl = _wl()
    wl.push(pivots.make_lead(url="https://x/api/front/v1/tip", host="x",
                             param="p", vuln_class="idor"))
    assert wl.pop_wave(1)[0].url == "https://x/api/front/v1/tip"


def test_a_raising_canonicalizer_never_drops_the_lead():
    def boom(_u):
        raise RuntimeError("catalog unreadable")
    wl = _wl(canonicalize=boom)
    assert wl.push(pivots.make_lead(url="https://x/api/front/v1/tip", host="x",
                                    param="p", vuln_class="idor")) is True
    assert wl.pop_wave(1)[0].url == "https://x/api/front/v1/tip"
