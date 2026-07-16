from amaterasu.agent import orchestrator as o


def test_retain_keeps_top_cap_when_no_playbook_overflow():
    susp = [{"vuln_class": "a"}, {"vuln_class": "b"}, {"vuln_class": "c"}]
    kept = o._retain_suspected(susp, cap=2, playbook_classes=set())
    assert [s["vuln_class"] for s in kept] == ["a", "b"]


def test_retain_adds_back_sliced_playbook_class():
    # xss is ranked 3rd, cap=2 would drop it; the floor adds it back.
    susp = [{"vuln_class": "a"}, {"vuln_class": "b"}, {"vuln_class": "xss"}]
    kept = o._retain_suspected(susp, cap=2, playbook_classes={"xss"})
    classes = [s["vuln_class"] for s in kept]
    assert classes[:2] == ["a", "b"] and "xss" in classes


def test_retain_drops_sector_intel():
    susp = [{"vuln_class": "sector-intel"}, {"vuln_class": "xss"}]
    kept = o._retain_suspected(susp, cap=5, playbook_classes={"xss"})
    assert all(s["vuln_class"] != "sector-intel" for s in kept)


def test_retain_no_duplicate_when_playbook_class_within_cap():
    susp = [{"vuln_class": "xss"}, {"vuln_class": "b"}]
    kept = o._retain_suspected(susp, cap=2, playbook_classes={"xss"})
    assert [s["vuln_class"] for s in kept].count("xss") == 1
