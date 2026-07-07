from amaterasu.agent.analyst import analyze
from amaterasu.agent.recon import discover
from amaterasu.agent.scope_gate import ScopeGate


class _Hit:
    def __init__(self, ref, source, tier, vc, snip):
        self.ref, self.source, self.impact_tier = ref, source, tier
        self.vuln_class, self.snippet, self.title = vc, snip, ref


def test_analyze_turns_hits_into_intel():
    def fake_query(text):
        return [_Hit("CVE-2021-43798", "watchstack", 0, ["lfi"], "Grafana path traversal"),
                _Hit("lfi-path-traversal", "arsenal", 2, ["lfi"], "hunt LFI skill")]
    intel = analyze("Grafana 8.3.0 lfi", query_fn=fake_query)
    assert len(intel) == 2
    assert intel[0]["ref"] == "CVE-2021-43798"
    assert intel[0]["source"] == "watchstack"
    assert intel[0]["impact_tier"] == 0
    assert "lfi" in intel[0]["vuln_class"]


def test_discover_scope_filters_subdomains():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        assert tool == "subfinder"
        return _Res("api.t.com\nblog.t.com\nevil.com\n")
    g = ScopeGate(["*.t.com"], ["blog.t.com"])
    subs = discover("t.com", g, runner_fn=fake_runner)
    hosts = [h for h, _ in subs]
    assert "api.t.com" in hosts
    assert "blog.t.com" not in hosts       # excluded
    assert "evil.com" not in hosts         # out of scope
    assert dict(subs)["api.t.com"] == "core"   # enumerating apex_host itself -> core


def test_discover_tags_other_wildcard_zones_internal():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        # apex_host ("t.com") enumeration -> empty; the *other* wildcard zone
        # ("zone.net") enumeration -> one host
        if target == "t.com":
            return _Res("")
        if target == "zone.net":
            return _Res("box.zone.net\n")
        return _Res("")
    g = ScopeGate(["*.zone.net"], [])
    subs = discover("t.com", g, runner_fn=fake_runner)
    by_host = dict(subs)
    assert by_host["box.zone.net"] == "internal"


def test_discover_skips_already_enumerated_zone():
    # Resume idempotency: a zone whose hosts were already discovered in a prior
    # (crashed) run must NOT be re-enumerated — the airbnb run re-ran subfinder on
    # all 7 apexes after a mid-recon restart (~7 wasted min).
    calls = []
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        calls.append(target)
        return _Res("box.zone.net\n") if target == "zone.net" else _Res("")
    g = ScopeGate(["*.t.com", "*.zone.net"], [])
    subs = discover("t.com", g, runner_fn=fake_runner, known_hosts={"api.t.com"})
    assert "t.com" not in calls        # done zone (api.t.com already known) -> skipped
    assert "zone.net" in calls         # fresh zone still enumerated
    assert dict(subs).get("box.zone.net") == "internal"


def test_discover_explicit_hosts_are_core():
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        return _Res("")    # no enumeration results — explicit host is seeded directly
    g = ScopeGate(["explicit.t.com"], [])
    subs = discover("t.com", g, runner_fn=fake_runner)
    assert dict(subs)["explicit.t.com"] == "core"


def test_hosts_in_text_extracts_dedups_and_decodes_escapes():
    from amaterasu.agent.recon import hosts_in_text
    html = ('<a href="https://br.stripchat.com/">br</a> '
            'json:"\\u002Fdocs.stripchat.com" '
            'cdn-1.example.net BR.STRIPCHAT.COM')          # dup (case-insensitive)
    hosts = hosts_in_text(html)
    assert "br.stripchat.com" in hosts
    assert "docs.stripchat.com" in hosts                    # / decoded to '/'
    assert "cdn-1.example.net" in hosts
    assert hosts.count("br.stripchat.com") == 1             # deduped, lowercased
    assert "u002fdocs.stripchat.com" not in hosts           # no escape artifact


def test_discover_promotes_in_scope_hosts_from_fetched_html():
    # The apex/known hosts' HTML references sibling in-scope hosts (language
    # subdomains) that passive subfinder misses; recon fetches + promotes them.
    class _Res:
        def __init__(self, out, ran=True): self.stdout, self.ran = out, ran
    def fake_runner(tool, target):
        if tool == "subfinder":
            return _Res("")                                 # passive enum: nothing
        if tool == "fetch":
            assert target == "https://t.com"                # fetches the apex
            return _Res('href="https://br.t.com/" '
                        '"\\u002Fes.t.com" api.t.com evil.com')
        return _Res("")
    g = ScopeGate(["*.t.com", "t.com"], [])
    subs = discover("t.com", g, runner_fn=fake_runner)
    hosts = [h for h, _ in subs]
    assert "br.t.com" in hosts
    assert "es.t.com" in hosts                              # /-decoded
    assert "api.t.com" in hosts
    assert "evil.com" not in hosts                          # out of scope, gate-dropped
    assert all(t == "core" for _, t in subs)


def test_discover_html_fetch_failure_is_skipped():
    # A fetch tool that is absent / errors must never abort recon.
    class _Res:
        def __init__(self, out): self.stdout = out
    def fake_runner(tool, target):
        if tool == "fetch":
            raise RuntimeError("fetch tool not installed")
        return _Res("api.t.com\n")
    g = ScopeGate(["*.t.com"], [])
    subs = discover("t.com", g, runner_fn=fake_runner)      # must not raise
    assert "api.t.com" in [h for h, _ in subs]              # subfinder path intact
