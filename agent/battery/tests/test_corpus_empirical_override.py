"""Corpus-empirical binding override in match_templates.

A corpus-sourced endpoint carries its OWN observed injection signal (rank_corpus
bucketed it from a real param_echo/reflection probe). It must bind the matching-
class param-injection templates to its own param EVEN when the param name is
outside the template's param_profile (the 2026-11-20 corpus bound=0 bug: juice-shop's
reflecting params like email/key are in no profile). Scoped to corpus endpoints,
class-matched, so mined endpoints are never over-bound.
"""
from collections import Counter

from amaterasu.agent.battery.loader import host_tech, load_templates, match_templates

_T = load_templates(None)
_HT = host_tech({})


def _classes(endpoints):
    return Counter(t.vuln_class for t, _ in match_templates(_T, host_tech=_HT, endpoints=endpoints))


def _corpus_ep(param, vuln_class, **extra):
    return {"method": "GET", "url": "http://h/e", "path": "/e", "params": [param],
            "param": param, "inject_at": "param", "vuln_class": vuln_class,
            "corpus_rank": 0, **extra}


def test_corpus_nonprofile_param_binds_its_class():
    # 'email' is in no param_profile; corpus bucketed it xss -> xss templates bind.
    assert _classes([_corpus_ep("email", "xss")])["xss"] >= 1


def test_corpus_override_is_class_matched():
    # sqli-bucketed 'email' binds sqli, NOT xss.
    c = _classes([_corpus_ep("email", "sqli")])
    assert c["sqli"] >= 1 and c["xss"] == 0


def test_mined_endpoint_not_over_bound():
    # same non-profile param but NOT corpus-sourced (no corpus_rank) -> no injection bind.
    mined = {"method": "GET", "url": "http://h/e", "path": "/e", "params": ["email"]}
    c = _classes([mined])
    assert c["xss"] == 0 and c["sqli"] == 0


def test_corpus_override_is_noop_for_in_profile_param():
    # 'q' is already in the xss param_profile, so the name path binds it; the
    # override must not RE-add a template the name path already bound for this
    # endpoint. Corpus 'q' therefore binds >= mined 'q' (the override may add a
    # class-matched template whose profile lacks 'q', e.g. stored-xss), and every
    # (template, endpoint) pair stays unique per template occurrence.
    corpus = match_templates(_T, host_tech=_HT, endpoints=[_corpus_ep("q", "xss")])
    mined = match_templates(_T, host_tech=_HT,
                            endpoints=[{"method": "GET", "url": "http://h/e",
                                        "path": "/e", "params": ["q"]}])
    cx = [t.id for t, _ in corpus if t.vuln_class == "xss"]
    mx = [t.id for t, _ in mined if t.vuln_class == "xss"]
    assert len(cx) >= len(mx)
    # the override never binds the SAME template id more than the name path would
    # have added it (no net new duplicate of a name-matched template id)
    from collections import Counter
    cc, mc = Counter(cx), Counter(mx)
    for tid in mc:
        assert cc[tid] == mc[tid]          # name-matched templates not re-added


def test_corpus_override_needs_a_param():
    # the override contributes ONLY when the corpus endpoint actually names a
    # param: a non-profile param binds strictly MORE than an empty-param corpus
    # endpoint (same class signal, no param to inject).
    with_param = _classes([_corpus_ep("email", "xss")])["xss"]
    empty = _classes([{"method": "GET", "url": "http://h/e", "path": "/e",
                       "params": [], "param": "", "inject_at": "param",
                       "vuln_class": "xss", "corpus_rank": 0}])["xss"]
    assert with_param > empty
