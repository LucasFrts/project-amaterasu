from amaterasu.agent.recon_dispatch import (
    HOST_ENUM_TOOLS, CONTENT_DISCOVERY_TOOLS, PORT_SCAN_TOOLS, SCREENSHOT_TOOLS,
    PARAM_DISCOVERY_TOOLS,
    dispatch_host_enum_stages, dispatch_content_discovery_stages,
    dispatch_port_scan_stages, dispatch_screenshot_stages,
    dispatch_param_discovery_stages,
)


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _AllowAll:
    def allows(self, url):
        return True


def test_host_enum_tools_set_is_exactly_the_five_registered_tools():
    assert HOST_ENUM_TOOLS == frozenset({"amass", "assetfinder", "findomain", "shuffledns", "dnsx"})


def test_dispatch_runs_only_host_enum_stages():
    stages = [{"tool": "amass", "host": "example.com", "reason": "wildcard zone"},
              {"tool": "naabu", "host": "a.example.com", "reason": "no WAF"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(tool)
        return _Res(stdout="new.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == ["amass"]   # naabu is NOT a host-enum tool, must not be called
    assert result == [("new.example.com", "core")]


def test_dispatch_dedupes_hosts_across_multiple_stages():
    stages = [{"tool": "amass", "host": "example.com", "reason": "r1"},
              {"tool": "assetfinder", "host": "example.com", "reason": "r2"}]

    def runner_fn(tool, target):
        return _Res(stdout="shared.example.com\nshared.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("shared.example.com", "core")]


def test_dispatch_drops_invalid_and_out_of_scope_hosts():
    stages = [{"tool": "dnsx", "host": "example.com", "reason": "r"}]

    class _DenyAll:
        def allows(self, url):
            return False

    def runner_fn(tool, target):
        return _Res(stdout="good.example.com\nby participating you agree\n")

    result = dispatch_host_enum_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert result == []   # gate denies everything, even the syntactically valid host


def test_dispatch_handles_empty_stages_list():
    assert dispatch_host_enum_stages([], gate=_AllowAll(), runner_fn=lambda t, x: _Res()) == []


def test_dispatch_ignores_tool_result_when_runner_raises():
    def runner_fn(tool, target):
        raise RuntimeError("tool crashed")
    # Must not raise -- a single stage's tool failure must not abort the others.
    stages = [{"tool": "amass", "host": "example.com", "reason": "r"}]
    assert dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn) == []


def test_dispatch_never_calls_runner_on_an_out_of_scope_target():
    """The theory's `host` (the enumeration TARGET) is LLM-chosen -- unlike
    recon.discover(), whose targets come deterministically from the scope
    file. It must be gated BEFORE dispatch, not just its results after --
    otherwise a theory naming an out-of-scope zone as the enum target would
    run a real tool against it."""
    stages = [{"tool": "amass", "host": "out-of-scope.evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append((tool, target))
        return _Res(stdout="whatever.example.com\n")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_host_enum_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []   # runner_fn must never be called for an out-of-scope target
    assert result == []


def test_content_discovery_tools_set_is_exactly_the_three_registered_tools():
    assert CONTENT_DISCOVERY_TOOLS == frozenset({"waybackurls", "gobuster", "dirsearch"})


def test_content_discovery_dispatch_runs_only_content_discovery_stages():
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"},
              {"tool": "amass", "host": "a.example.com", "reason": "not this category"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(tool)
        return _Res("")

    dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == ["waybackurls"]   # amass is NOT a content-discovery tool


def test_waybackurls_output_becomes_ranked_surface():
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        assert target == "a.example.com"   # waybackurls takes a bare host, not a URL
        return _Res("https://a.example.com/api/users?id=1\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert len(result) >= 1
    urls = {r["url"] for r in result}
    assert "https://a.example.com/api/users?id=1" in urls
    for r in result:
        assert r["source"] == "recon-dispatch"
        assert r["case"] == "recon-endpoint"
        assert r["host"] == "a.example.com"


def test_gobuster_output_becomes_ranked_surface_via_target_url():
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"}]
    seen_targets = []

    def runner_fn(tool, target, **kwargs):
        seen_targets.append(target)
        return _Res("/admin\n")   # gobuster -q prints bare matched paths

    # D5: gobuster is now gated behind content_discovery_enabled (default
    # off) -- see test_gobuster_dirsearch_default_off_without_content_
    # discovery_enabled below for the off-by-default case this test used to
    # exercise unknowingly.
    result = dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn, content_discovery_enabled=True)
    assert seen_targets == ["https://a.example.com"]   # gobuster needs target_url(), not a bare host
    urls = {r["url"] for r in result}
    assert any(u.endswith("/admin") for u in urls)


# --- D5 (Stage-5 correction round): gobuster/dirsearch get the ffuf gate ---
# Pre-fix, these two were unpaced, uncapped, and reachable with NO opt-in at
# all (the default-on recon strategist could dispatch either during
# triage) -- 9,000-36,000 requests/host at 50-200rps, larger and faster than
# everything R1/R2 bounded for ffuf/katana. Same opt-in flag, same pacer.

def test_gobuster_dirsearch_default_off_without_content_discovery_enabled():
    """The BOUND, not the call: with content_discovery_enabled left at its
    default (False/omitted), gobuster/dirsearch stages must dispatch ZERO
    requests -- not merely 'be marked off', but produce no runner_fn call
    and no pacer charge at all."""
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"},
              {"tool": "dirsearch", "host": "b.example.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target, **kwargs):
        calls.append((tool, target))
        return _Res("/admin\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == [], "gobuster/dirsearch must not dispatch without an explicit opt-in"
    assert result == []


def test_waybackurls_is_unaffected_by_content_discovery_enabled_default_off():
    """waybackurls is the one CONTENT_DISCOVERY_TOOLS member that only
    queries a third-party archive API (passive), so it must keep dispatching
    even when content_discovery_enabled is left at its default."""
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target, **kwargs):
        calls.append(tool)
        return _Res("https://a.example.com/x\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert calls == ["waybackurls"]
    assert result


def test_gobuster_dispatch_charges_the_pacer_the_real_per_host_budget():
    """When opted in, each active dispatch must charge the pacer
    CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST BEFORE it is launched -- the
    same acquire_many-before-dispatch discipline R1/R2 established for
    ffuf/katana, proven by measuring the pacer's own ledger, not by reading
    a flag back."""
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=1_000_000, per_apex_rps=1_000_000, sleep_fn=lambda s: None)
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target, **kwargs):
        return _Res("")

    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn,
        content_discovery_enabled=True, pacer=pacer)
    charged = pacer.stats()["per_host"].get("a.example.com", 0)
    assert charged == config_mod.CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST


def test_dirsearch_dispatch_charges_the_pacer_too():
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=1_000_000, per_apex_rps=1_000_000, sleep_fn=lambda s: None)
    stages = [{"tool": "dirsearch", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target, **kwargs):
        return _Res("")

    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn,
        content_discovery_enabled=True, pacer=pacer)
    charged = pacer.stats()["per_host"].get("a.example.com", 0)
    assert charged == config_mod.CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST


def test_gobuster_dirsearch_pass_rate_capped_extra_args_derived_from_config():
    """Belt-and-suspenders: even a dispatch that somehow never reaches the
    pacer must be self-throttled near RATE_PER_HOST_RPS by its own flags."""
    from amaterasu.agent import config as config_mod

    seen = {}
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"},
              {"tool": "dirsearch", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target, extra_args=(), **kwargs):
        seen[tool] = list(extra_args)
        return _Res("")

    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn, content_discovery_enabled=True)
    for tool in ("gobuster", "dirsearch"):
        assert seen.get(tool), f"no {tool} dispatch reached the runner"
        extra = seen[tool]
        assert "-t" in extra
        t_idx = extra.index("-t")
        assert int(extra[t_idx + 1]) <= config_mod.CONTENT_DISCOVERY_RATE_RPS


def test_gobuster_dirsearch_worst_case_per_host_volume_is_provably_bounded():
    """Acceptance (mirrors the ffuf R1/R2 acceptance test): the total tokens
    the pacer is charged for one host across every active content-discovery
    dispatch on it never exceeds a fixed worst case derived purely from
    config constants."""
    from amaterasu.agent import config as config_mod
    from amaterasu.agent.pacer import Pacer

    pacer = Pacer(per_host_rps=1_000_000, per_apex_rps=1_000_000, sleep_fn=lambda s: None)
    stages = [{"tool": "gobuster", "host": "a.example.com", "reason": "r"},
              {"tool": "dirsearch", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target, **kwargs):
        return _Res("")

    dispatch_content_discovery_stages(
        stages, gate=_AllowAll(), runner_fn=runner_fn,
        content_discovery_enabled=True, pacer=pacer)
    charged = pacer.stats()["per_host"].get("a.example.com", 0)
    worst_case = 2 * config_mod.CONTENT_DISCOVERY_REQUEST_BUDGET_PER_HOST
    assert charged <= worst_case
    wall_clock_bound_s = worst_case / config_mod.RATE_PER_APEX_RPS
    assert wall_clock_bound_s < 300, "worst case no longer provably bounded under 5 minutes"


def test_content_discovery_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "waybackurls", "host": "out-of-scope.evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res("https://out-of-scope.evil.com/x\n")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_content_discovery_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_content_discovery_dispatch_drops_out_of_scope_result_urls():
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]

    class _OnlyTargetInScope:
        def allows(self, url):
            return "a.example.com" in url and "evil.com" not in url

    def runner_fn(tool, target):
        return _Res("https://a.example.com/ok\nhttps://evil.com/leaked\n")

    result = dispatch_content_discovery_stages(
        stages, gate=_OnlyTargetInScope(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert "https://a.example.com/ok" in urls
    assert not any("evil.com" in u for u in urls)


def test_content_discovery_dispatch_ignores_tool_result_when_runner_raises():
    def runner_fn(tool, target):
        raise RuntimeError("tool crashed")
    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]
    assert dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn) == []


def test_content_discovery_dispatch_handles_empty_stages_list():
    assert dispatch_content_discovery_stages([], gate=_AllowAll(), runner_fn=lambda t, x: _Res()) == []


def test_host_enum_dispatch_runs_multiple_stages_concurrently(monkeypatch):
    """With width>1, two stages' tool calls overlap in wall-clock time --
    proves dispatch_host_enum_stages is actually using the wave path, not
    silently staying serial."""
    import time
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WALL_S", 5.0)

    stages = [{"tool": "amass", "host": "a.example.com", "reason": "r"},
              {"tool": "assetfinder", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        time.sleep(0.2)
        return _Res(f"{tool}.example.com\n")

    start = time.monotonic()
    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    elapsed = time.monotonic() - start

    assert elapsed < 0.35   # two 0.2s calls in parallel, not 0.4s serial
    hosts = {h for h, _ in result}
    assert hosts == {"amass.example.com", "assetfinder.example.com"}


def test_host_enum_dispatch_width1_stays_sequential_and_correct(monkeypatch):
    """width<=1 is the byte-equivalent anchor -- same results, just serial."""
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 1)

    stages = [{"tool": "amass", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("new.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("new.example.com", "core")]


def test_host_enum_dispatch_one_stage_error_does_not_abort_others(monkeypatch):
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)

    stages = [{"tool": "amass", "host": "a.example.com", "reason": "r"},
              {"tool": "assetfinder", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        if tool == "amass":
            raise RuntimeError("tool crashed")
        return _Res("ok.example.com\n")

    result = dispatch_host_enum_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [("ok.example.com", "core")]


def test_content_discovery_dispatch_runs_multiple_stages_concurrently(monkeypatch):
    import time
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WALL_S", 5.0)

    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"},
              {"tool": "waybackurls", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        time.sleep(0.2)
        return _Res(f"https://{target}/api/x?id=1\n")

    start = time.monotonic()
    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    elapsed = time.monotonic() - start

    assert elapsed < 0.35
    urls = {r["url"] for r in result}
    assert "https://a.example.com/api/x?id=1" in urls
    assert "https://b.example.com/api/x?id=1" in urls


def test_content_discovery_dispatch_width1_stays_sequential_and_correct(monkeypatch):
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 1)

    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("https://a.example.com/api/users?id=1\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert "https://a.example.com/api/users?id=1" in urls


def test_content_discovery_dispatch_one_stage_error_does_not_abort_others(monkeypatch):
    from amaterasu.agent import recon_dispatch
    monkeypatch.setattr(recon_dispatch, "RECON_DISPATCH_WAVE_WIDTH", 2)

    stages = [{"tool": "waybackurls", "host": "a.example.com", "reason": "r"},
              {"tool": "waybackurls", "host": "b.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        if target == "a.example.com":
            raise RuntimeError("tool crashed")
        return _Res(f"https://{target}/ok\n")

    result = dispatch_content_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert urls == {"https://b.example.com/ok"}


def test_port_scan_tools_set_is_exactly_naabu():
    assert PORT_SCAN_TOOLS == frozenset({"naabu"})


def test_port_scan_dispatch_parses_host_port_lines():
    stages = [{"tool": "naabu", "host": "a.example.com", "reason": "no WAF"}]

    def runner_fn(tool, target):
        assert target == "a.example.com"   # naabu takes a bare host, not a URL
        return _Res("a.example.com:22\na.example.com:8080\n")

    result = dispatch_port_scan_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert {"host": "a.example.com", "port": 22} in result
    assert {"host": "a.example.com", "port": 8080} in result


def test_port_scan_dispatch_ignores_malformed_lines():
    stages = [{"tool": "naabu", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("not-a-port-line\na.example.com:not-a-number\na.example.com:443\n")

    result = dispatch_port_scan_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [{"host": "a.example.com", "port": 443}]


def test_port_scan_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "naabu", "host": "evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res("evil.com:22\n")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_port_scan_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_port_scan_dispatch_dedupes_host_port_pairs():
    stages = [{"tool": "naabu", "host": "a.example.com", "reason": "r1"}]

    def runner_fn(tool, target):
        return _Res("a.example.com:443\na.example.com:443\n")

    result = dispatch_port_scan_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [{"host": "a.example.com", "port": 443}]


def test_screenshot_tools_set_is_exactly_gowitness():
    assert SCREENSHOT_TOOLS == frozenset({"gowitness"})


def test_screenshot_dispatch_never_calls_runner_on_out_of_scope_target(tmp_path):
    stages = [{"tool": "gowitness", "host": "evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target, extra_args=()):
        calls.append(target)
        return _Res("")

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_screenshot_dispatch_one_stage_error_does_not_abort_others(tmp_path):
    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r1"},
              {"tool": "gowitness", "host": "b.example.com", "reason": "r2"}]
    calls = []

    def runner_fn(tool, target, extra_args=()):
        calls.append(target)
        if "a.example.com" in target:
            raise RuntimeError("tool crashed")
        return _Res("")

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    # Proves the loop actually continued to host b after a's runner_fn
    # raised -- not just that the final result happens to be empty (b's
    # fake runner_fn writes no jsonl file, so its absence in `result` alone
    # can't distinguish "attempted but no file" from "never attempted").
    assert any("b.example.com" in c for c in calls)
    assert result == []   # a's runner raises (skipped); b's runner writes no jsonl file either


def test_param_discovery_tools_set_is_exactly_arjun():
    assert PARAM_DISCOVERY_TOOLS == frozenset({"arjun"})


def test_param_discovery_dispatch_parses_arjun_json_output():
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        assert target == "https://a.example.com"   # arjun needs target_url(), not a bare host
        return _Res('{"https://a.example.com": ["id", "redirect_url"]}')

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    params = {r["param"] for r in result}
    assert params == {"id", "redirect_url"}
    for r in result:
        assert r["url"] == "https://a.example.com"
        assert r["vuln_class"] == "generic"
        assert r["source"] == "recon-dispatch"
        assert r["case"] == "recon-endpoint"


def test_param_discovery_dispatch_fails_open_on_unparseable_output():
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res("Arjun v2.x\n[+] Parameters found: id, name\n")   # not JSON

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == []


def test_param_discovery_dispatch_never_calls_runner_on_out_of_scope_target():
    stages = [{"tool": "arjun", "host": "evil.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target):
        calls.append(target)
        return _Res('{"https://evil.com": ["id"]}')

    class _DenyAll:
        def allows(self, url):
            return False

    result = dispatch_param_discovery_stages(stages, gate=_DenyAll(), runner_fn=runner_fn)
    assert calls == []
    assert result == []


def test_param_discovery_dispatch_dedupes_params():
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target):
        return _Res('{"https://a.example.com/x": ["id"], "https://a.example.com/y": ["id"]}')

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    assert len(result) == 1
    assert result[0]["param"] == "id"


def test_param_discovery_dispatch_keeps_same_param_name_across_different_hosts():
    """Dedup must be keyed by (target, param), not param alone -- a common param
    name like 'id' discovered on two different hosts must yield two leads, not
    silently collapse into one and drop the second host's real surface."""
    stages = [{"tool": "arjun", "host": "a.example.com", "reason": "r1"},
              {"tool": "arjun", "host": "b.example.com", "reason": "r2"}]

    def runner_fn(tool, target):
        return _Res(f'{{"{target}": ["id"]}}')

    result = dispatch_param_discovery_stages(stages, gate=_AllowAll(), runner_fn=runner_fn)
    urls = {r["url"] for r in result}
    assert urls == {"https://a.example.com", "https://b.example.com"}
    assert len(result) == 2


def test_dispatch_service_scan_runs_nmap_scoped_to_open_ports(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    open_ports = [{"host": "a.example.com", "port": 8080},
                  {"host": "a.example.com", "port": 22}]
    calls = []
    nmap_xml = (
        '<?xml version="1.0"?><nmaprun>'
        '<host><address addr="1.2.3.4"/>'
        '<ports><port portid="8080"><state state="open"/>'
        '<service name="http" product="Jetty" version="9.4.31"/></port>'
        '<port portid="22"><state state="open"/>'
        '<service name="ssh" product="OpenSSH" version="8.2"/></port>'
        '</ports></host></nmaprun>')

    def runner_fn(tool, target, extra_args=()):
        calls.append((tool, target, tuple(extra_args)))
        return _Res(stdout=nmap_xml)

    result = dispatch_service_scan_stages(
        open_ports, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)

    assert calls[0][0] == "nmap"
    assert "-p" in calls[0][2] and "8080,22" in calls[0][2]
    by_port = {r["port"]: r for r in result}
    assert by_port[8080] == {"host": "a.example.com", "port": 8080,
                             "service": "http", "product": "jetty",
                             "version": "9.4.31"}
    assert by_port[22]["product"] == "openssh"


def test_dispatch_service_scan_ignores_out_of_scope_host(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    class _DenyAll:
        def allows(self, url):
            return False

    open_ports = [{"host": "evil.example.com", "port": 80}]

    def runner_fn(tool, target, extra_args=()):
        raise AssertionError("must never be called for an out-of-scope host")

    result = dispatch_service_scan_stages(
        open_ports, apex_dir=tmp_path, gate=_DenyAll(), runner_fn=runner_fn)
    assert result == []


def test_dispatch_service_scan_handles_malformed_xml(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    open_ports = [{"host": "a.example.com", "port": 80}]

    def runner_fn(tool, target, extra_args=()):
        return _Res(stdout="not xml at all")

    result = dispatch_service_scan_stages(
        open_ports, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == []   # never raises


def test_dispatch_screenshot_parses_jsonl_into_structured_records(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages

    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r"}]
    calls = []

    def runner_fn(tool, target, extra_args=()):
        calls.append((tool, target, list(extra_args)))
        return _Res(stdout="")

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    # Flag arity matters (upstream cmd/scan.go): --write-jsonl is a BOOLEAN
    # enable flag taking no value; the path goes to --write-jsonl-file. And
    # without --screenshot-path the images land in the container's cwd
    # ./screenshots, where the screenshot_path we build can never find them.
    ev_dir = tmp_path / "evidence"
    assert calls == [("gowitness", "https://a.example.com",
                      ["--write-jsonl", "--write-jsonl-file",
                       str(ev_dir / "a.example.com.jsonl"),
                       "--screenshot-path", str(ev_dir)])]
    # No file was actually written by the fake runner above (no container) —
    # confirms the "file never appears" path degrades to [] rather than
    # raising.
    assert result == []


def test_dispatch_screenshot_reads_jsonl_file_gowitness_wrote(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages
    import json

    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r"}]
    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()

    def runner_fn(tool, target, extra_args=()):
        jsonl_path = tmp_path / "evidence" / "a.example.com.jsonl"
        jsonl_path.write_text(json.dumps({
            "url": "https://a.example.com", "response_code": 200,
            "title": "Welcome", "screenshot": "a.example.com.png",
            "technologies": [{"value": "nginx"}],
        }) + "\n", encoding="utf-8")
        return _Res(stdout="")

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == [{
        "host": "a.example.com", "status_code": 200, "title": "Welcome",
        "screenshot_path": str(ev_dir / "a.example.com.png"),
        "tech": ["nginx"],
    }]


def test_dispatch_screenshot_never_parses_a_prior_runs_stale_jsonl(tmp_path):
    """The jsonl path is host-keyed and survives runs. If THIS run's gowitness
    call writes nothing (crash / egress block), the prior run's file must not
    be re-read as if it were fresh."""
    from amaterasu.agent.recon_dispatch import dispatch_screenshot_stages
    import json

    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (ev_dir / "a.example.com.jsonl").write_text(
        json.dumps({"response_code": 200, "title": "STALE"}) + "\n", encoding="utf-8")

    stages = [{"tool": "gowitness", "host": "a.example.com", "reason": "r"}]

    def runner_fn(tool, target, extra_args=()):
        return _Res(stdout="")      # writes nothing this run

    result = dispatch_screenshot_stages(
        stages, apex_dir=tmp_path, gate=_AllowAll(), runner_fn=runner_fn)
    assert result == []
    assert not (ev_dir / "a.example.com.jsonl").exists()


def test_dispatch_service_scan_never_parses_a_prior_runs_stale_xml(tmp_path):
    from amaterasu.agent.recon_dispatch import dispatch_service_scan_stages

    ev_dir = tmp_path / "evidence"
    ev_dir.mkdir()
    (ev_dir / "a.example.com-nmap.xml").write_text(
        '<?xml version="1.0"?><nmaprun><host><ports><port portid="8080">'
        '<state state="open"/><service name="http" product="StaleJetty"/>'
        '</port></ports></host></nmaprun>', encoding="utf-8")

    def runner_fn(tool, target, extra_args=()):
        return _Res(stdout="")      # writes nothing, returns nothing this run

    result = dispatch_service_scan_stages(
        [{"host": "a.example.com", "port": 8080}], apex_dir=tmp_path,
        gate=_AllowAll(), runner_fn=runner_fn)
    assert result == []
    assert not (ev_dir / "a.example.com-nmap.xml").exists()


def test_status_buckets_groups_by_status_class():
    from amaterasu.agent.recon_dispatch import status_buckets

    screenshots = [
        {"host": "a", "status_code": 200, "title": "", "screenshot_path": "", "tech": []},
        {"host": "b", "status_code": 403, "title": "", "screenshot_path": "", "tech": []},
        {"host": "c", "status_code": 502, "title": "", "screenshot_path": "", "tech": []},
        {"host": "d", "status_code": 0, "title": "", "screenshot_path": "", "tech": []},
    ]
    buckets = status_buckets(screenshots)
    assert [r["host"] for r in buckets["2xx"]] == ["a"]
    assert [r["host"] for r in buckets["4xx"]] == ["b"]
    assert [r["host"] for r in buckets["5xx"]] == ["c"]
    assert [r["host"] for r in buckets["failed"]] == ["d"]


def test_dispatch_dork_stages_wraps_urls_as_surface_entries():
    from amaterasu.agent.recon_dispatch import dispatch_dork_stages

    def runner_fn(tool, target, extra_args=()):
        assert tool == "google-dork"
        return _Res(stdout="https://example.com/backup.sql\nhttps://example.com/admin\n")

    result = dispatch_dork_stages("example.com", gate=_AllowAll(), runner_fn=runner_fn)
    urls = {e["url"] for e in result}
    assert urls == {"https://example.com/backup.sql", "https://example.com/admin"}
    assert all(e["source"] == "google-dork" for e in result)


def test_dispatch_dork_stages_scope_filters_results():
    from amaterasu.agent.recon_dispatch import dispatch_dork_stages

    class _OnlyExample:
        def allows(self, url):
            return "example.com" in url

    def runner_fn(tool, target, extra_args=()):
        return _Res(stdout="https://example.com/ok\nhttps://evil.com/no\n")

    result = dispatch_dork_stages("example.com", gate=_OnlyExample(), runner_fn=runner_fn)
    assert [e["url"] for e in result] == ["https://example.com/ok"]
