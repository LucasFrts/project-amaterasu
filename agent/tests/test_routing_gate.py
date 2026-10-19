from amaterasu.agent import routing_gate as rg


def test_specialist_class_resolves_dedicated():
    r = rg.resolve("ssrf")
    assert r.specialist is True and r.skill and r.persona == "hunt"


def test_unspecialized_class_is_flagged_not_guessed():
    r = rg.resolve("sector-intel")
    assert r.specialist is False and r.skill is None


def test_empty_class_is_safe():
    for v in ("", None, "   "):
        r = rg.resolve(v)
        assert r.specialist is False and r.skill is None


def test_known_hunting_class_has_skill():
    assert rg.resolve("idor").specialist is True
    assert rg.resolve("xss").specialist is True
