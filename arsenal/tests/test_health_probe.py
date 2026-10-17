"""The probe is the whole point: a capability check, not `which`. These tests
pin WHERE each canary runs (container + proxy env), because getting that wrong
is how gau came back empty and naabu never resolved a hostname."""
from amaterasu.arsenal import runner
from amaterasu.arsenal.config import CONTAINER, SCAN_CONTAINER
from amaterasu.arsenal.health import probe_plan

NUCLEI = {"name": "nuclei", "invoke": "nuclei -u {target} -silent",
          "health": {"net_class": "proxied", "degrade_policy": "block",
                     "required_for": ["fingerprint"],
                     "canary": {"net": "local",
                                "cmd": "nuclei -u http://127.0.0.1:9901 -silent",
                                "expect": {"min_bytes": 1, "must_match": "git"}}}}
GAU = {"name": "gau", "invoke": "gau {target}",
       "health": {"net_class": "third-party-passive", "degrade_policy": "block",
                  "required_for": ["recon"],
                  "canary": {"net": "tier",
                             "cmd": "gau example.com --providers wayback",
                             "expect": {"min_bytes": 50}}}}
NAABU = {"name": "naabu", "invoke": "naabu -host {target} -silent",
         "raw_syn": True,
         "health": {"net_class": "tcp-raw", "degrade_policy": "block",
                    "required_for": ["triage"],
                    "canary": {"net": "tier",
                               "cmd": "naabu -host localhost -p 9901 -silent",
                               "expect": {"min_bytes": 1}}}}
NO_CANARY = {"name": "arjun", "invoke": "arjun -u {target}"}


def test_probe_plan_returns_argv_and_both_network_axes():
    argv, canary_net, net_class = probe_plan(NUCLEI)
    assert argv[:3] == ["nuclei", "-u", "http://127.0.0.1:9901"]
    assert canary_net == "local"
    assert net_class == "proxied"


def test_probe_plan_defaults_canary_net_to_local():
    tool = {"name": "x", "invoke": "x", "health": {"canary": {"cmd": "x --v"}}}
    _, canary_net, net_class = probe_plan(tool)
    assert canary_net == "local" and net_class == "proxied"


def test_probe_plan_is_none_without_a_canary():
    assert probe_plan(NO_CANARY) is None


def test_local_canary_runs_in_the_main_container_with_no_proxy_env():
    calls = []

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        calls.append({"argv": argv, "container": container, "env": env,
                      "timeout": timeout})
        if argv[0] == "start-canary":
            return 0, "", ""
        return 0, "[exposed-git] http://127.0.0.1:9901/.git/config\n", ""

    res = runner.probe_tool(NUCLEI, exec_fn=fake_exec, egress="proxy")
    # Loopback never leaves the host: no tunnel, no proxy env, main container.
    assert calls[0]["argv"] == ["start-canary"]
    assert calls[-1]["container"] == CONTAINER
    # Explicit empty values, not {}: the container bakes HTTP_PROXY/HTTPS_PROXY
    # as always-on default env, so a plain {} would NOT actually unset them —
    # docker exec inherits the container's default env regardless of what
    # python passes. Only an explicit "" override clears it (measured: without
    # this, nuclei/katana/gowitness try to route a 127.0.0.1 request through
    # haproxy -> the VPNGate relay, which can't reach back into the
    # container's own loopback, and hang until the probe cap kills them).
    assert calls[-1]["env"] == {"HTTP_PROXY": "", "HTTPS_PROXY": "", "ALL_PROXY": "",
                                "http_proxy": "", "https_proxy": "", "all_proxy": ""}
    assert calls[-1]["timeout"] == runner.PROBE_TIMEOUT_S
    assert res.ran is True and res.exit_code == 0


def test_tier_canary_for_a_tcp_raw_tool_runs_in_the_scan_container():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen.update(container=container, env=env)
        return 0, "localhost:9901\n", ""

    runner.probe_tool(NAABU, exec_fn=fake_exec, egress="proxy")
    # tcp-raw cannot traverse an HTTP proxy -> ProtonVPN scan container.
    assert seen["container"] == SCAN_CONTAINER
    assert seen["env"] == {}


def test_tier_canary_for_a_third_party_passive_tool_runs_on_the_host():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen.update(container=container, env=env)
        return 0, "x" * 80, ""

    runner.probe_tool(GAU, exec_fn=fake_exec, egress="proxy")
    # Real IP, by operator decision: the archive providers refuse the VPNGate
    # pool, and the main container is firewalled to haproxy only.
    assert seen["container"] == runner.HOST_EXEC
    assert seen["env"] == {}


def test_probe_is_bounded():
    seen = {}

    def fake_exec(argv, *, container=None, env=None, timeout=None):
        seen["timeout"] = timeout
        return 0, "[exposed-git] x", ""

    runner.probe_tool(NUCLEI, exec_fn=fake_exec, egress="proxy")
    assert seen["timeout"] == runner.PROBE_TIMEOUT_S == 10


def test_a_raising_exec_becomes_probe_error_not_a_crash():
    def boom(argv, *, container=None, env=None, timeout=None):
        raise OSError("docker daemon gone")

    report = runner.probe_all([NUCLEI], exec_fn=boom, egress="proxy")
    assert report.ok is False
    assert report.degraded[0].reason == "probe_error"
    assert "docker daemon gone" in report.degraded[0].detail


def test_probe_all_judges_each_canary_and_skips_tools_without_one():
    def fake_exec(argv, *, container=None, env=None, timeout=None):
        if argv[0] == "nuclei":
            return 0, "[exposed-git] http://127.0.0.1:9901/.git/config\n", ""
        return 0, "", ""        # gau: zero bytes, the real failure

    report = runner.probe_all([NUCLEI, GAU, NO_CANARY],
                              exec_fn=fake_exec, egress="proxy")
    assert [v.tool for v in report.verdicts] == ["nuclei", "gau"]
    assert {v.tool for v in report.degraded} == {"gau"}
    assert report.degraded[0].reason == "empty_output"


def test_doctor_lines_include_the_probe_report_when_probing():
    lines = runner._doctor_lines(
        main_up=True, scan_up=True, missing=[], browser="browser: ok",
        health_lines=["arsenal health: 1/2 probed tools DEGRADED",
                      "  gau: empty_output — 0 bytes < min_bytes 50"])
    text = "\n".join(lines)
    assert "gau: empty_output" in text


def test_doctor_lines_without_probing_are_unchanged():
    lines = runner._doctor_lines(main_up=True, scan_up=True, missing=["x"],
                                 browser="browser: ok")
    assert lines[-1] == "browser: ok"
    assert not any("arsenal health" in ln for ln in lines)
