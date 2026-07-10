from amaterasu.agent.pivots import Worklist, make_lead


def _wl(*leads):
    return Worklist(list(leads), is_tested=lambda k: False, in_scope=lambda h: True)


def test_boost_pulls_focus_class_to_front():
    a = make_lead(url="https://h/a", host="h", vuln_class="xss")
    b = make_lead(url="https://h/b", host="h", vuln_class="ssrf")
    wl = _wl(a, b)
    wl.reprioritize(boost_class="ssrf")
    assert wl.pop().vuln_class == "ssrf"          # boosted past xss


def test_drop_kills_deprioritized_and_blocks_reenqueue():
    a = make_lead(url="https://h/a", host="h", vuln_class="xss")
    b = make_lead(url="https://h/b", host="h", vuln_class="ssrf")
    wl = _wl(a, b)
    killed = wl.reprioritize(drop_classes={"xss"})
    assert killed == 1
    remaining = [wl.pop(), wl.pop()]
    assert remaining[0].vuln_class == "ssrf" and remaining[1] is None
    # a re-push of the killed lead is rejected (key retained in _queued)
    assert wl.push(a) is False


def test_noop_reprioritize_preserves_order():
    a = make_lead(url="https://h/a", host="h", vuln_class="rce")   # impact -> higher score
    b = make_lead(url="https://h/b", host="h", vuln_class="xss")
    wl = _wl(a, b)
    wl.reprioritize()
    assert wl.pop().vuln_class == "rce"
