"""class_focus wired into run(): with a focus set, only leads whose class family
is in focus are hunted — the hunt budget is NOT spent on the other classes."""
from amaterasu.agent import orchestrator as O
from amaterasu.agent import class_focus as class_focus_mod
from amaterasu.agent.provider import FakeProvider


def _lead(host, cls, i):
    return {"url": f"https://{host}/p{cls}{i}", "host": host, "param": "q",
            "vuln_class": cls, "impact_tier": 1}


def _mixed_seed(host):
    # three distinct families: xss, injection (sqli), access (idor)
    return [_lead(host, "xss", 0), _lead(host, "sqli", 0), _lead(host, "idor", 0)]


def _reachable_send_fn(method, url, headers, body):
    return {"status": 200, "headers": {}, "body": ""}


def _hunt_prompts(calls):
    return [c for c in calls if "# THIS LEAD:" in c]


def _run(tmp_path, *, class_focus):
    def runner_fn(tool, target):
        class _R:
            stdout = "a.t.com\n" if tool == "subfinder" else ""
        return _R()
    provider = FakeProvider([])
    O.run("t.com", in_scope=["*.t.com"], out_scope=[], base=tmp_path,
          provider=provider, runner_fn=runner_fn, query_fn=lambda t: [],
          seed_surface=_mixed_seed("a.t.com"),
          phases=["recon", "hunt"], max_hunts=50, class_focus=class_focus,
          reachability_send_fn=_reachable_send_fn)
    return _hunt_prompts(provider.calls)


def test_focus_hunts_only_the_focused_class(tmp_path):
    prompts = _run(tmp_path, class_focus=class_focus_mod.parse_focus("xss"))
    assert prompts, "no hunt prompts captured — test would be vacuous"
    joined = "\n".join(prompts)
    assert "pxss0" in joined                 # the xss lead WAS hunted
    assert "psqli0" not in joined            # sqli lead was NOT hunted (saved)
    assert "pidor0" not in joined            # idor lead was NOT hunted (saved)


def test_no_focus_hunts_every_class(tmp_path):
    prompts = _run(tmp_path, class_focus=class_focus_mod.parse_focus(""))
    joined = "\n".join(prompts)
    # control: without a focus, all three class leads are eligible to be hunted
    assert "pxss0" in joined and "psqli0" in joined and "pidor0" in joined


def test_category_focus_covers_member(tmp_path):
    # focusing the broad category 'broken-access-control' must hunt the 'idor' lead
    prompts = _run(tmp_path, class_focus=class_focus_mod.parse_focus("broken-access-control"))
    joined = "\n".join(prompts)
    assert "pidor0" in joined                 # member of the access family hunted
    assert "pxss0" not in joined              # different family not hunted
