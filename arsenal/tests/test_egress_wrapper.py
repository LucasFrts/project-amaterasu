import pytest

from amaterasu.arsenal.egress.wrapper import EgressError, plan_egress
from amaterasu.arsenal.egress.config import PROXY_URL, SCAN_CONTAINER

MAIN = "amaterasu-arsenal"
HTTP_TOOL = {"name": "httpx", "invoke": "httpx -u {target}"}
ENV_BLIND_TOOL = {"name": "sqlmap", "invoke": "sqlmap -u {target}", "ignores_proxy_env": True}
SYN_TOOL = {"name": "masscan", "invoke": "masscan {target}", "raw_syn": True}


def test_unknown_mode_is_denied():
    with pytest.raises(EgressError):
        plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "banana", main_container=MAIN)


def test_proxy_mode_injects_proxy_env_for_http_tool():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "proxy", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.argv == ["httpx", "-u", "x"]
    assert plan.env["HTTP_PROXY"] == PROXY_URL
    assert plan.env["HTTPS_PROXY"] == PROXY_URL
    assert plan.env["ALL_PROXY"] == PROXY_URL


def test_proxy_mode_wraps_env_blind_tool_with_proxychains():
    plan = plan_egress(ENV_BLIND_TOOL, ["sqlmap", "-u", "x"], "proxy", main_container=MAIN)
    assert plan.argv[:2] == ["proxychains4", "-q"]
    assert plan.argv[2:] == ["sqlmap", "-u", "x"]


PROXY_FLAG_TOOL = {"name": "httpx", "invoke": "httpx -u {target}", "proxy_flag": "-proxy"}


def test_proxy_mode_appends_native_proxy_flag():
    # httpx is a Go binary but uses a custom dialer that ignores HTTP_PROXY env —
    # it needs its native -proxy flag pointed at the pool, or it connects direct and
    # times out (the container has no direct egress). proxy_flag declares that flag.
    plan = plan_egress(PROXY_FLAG_TOOL, ["httpx", "-u", "x"], "proxy", main_container=MAIN)
    assert plan.argv == ["httpx", "-u", "x", "-proxy", PROXY_URL]
    assert plan.env["HTTPS_PROXY"] == PROXY_URL          # env still set (harmless for env-honoring paths)


def test_direct_mode_does_not_append_proxy_flag():
    # direct tier rides the Proton netns tunnel — no proxy, so no -proxy flag.
    plan = plan_egress(PROXY_FLAG_TOOL, ["httpx", "-u", "x"], "direct", main_container=MAIN)
    assert plan.argv == ["httpx", "-u", "x"]


def test_proxy_mode_refuses_raw_syn_tool():
    with pytest.raises(EgressError):
        plan_egress(SYN_TOOL, ["masscan", "x"], "proxy", main_container=MAIN)


def test_direct_mode_routes_http_to_scan_container():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "direct", main_container=MAIN)
    assert plan.container == SCAN_CONTAINER   # only the scan ctr is on the Proton netns
    assert plan.env == {}                     # netns-tunnelled, no proxy env
    assert plan.argv == ["httpx", "-u", "x"]  # unwrapped


def test_direct_mode_routes_raw_syn_to_scan_container():
    plan = plan_egress(SYN_TOOL, ["masscan", "x"], "direct", main_container=MAIN)
    assert plan.container == SCAN_CONTAINER
    assert plan.argv == ["masscan", "x"]


def test_off_mode_is_bare_no_proxy_env():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "off", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.env == {}
    assert plan.argv == ["httpx", "-u", "x"]


def test_leaklens_proxy_uses_env_not_proxychains():
    from amaterasu.arsenal.registry import load_registry, index_by_name
    from amaterasu.arsenal.config import CONTAINER

    tool = index_by_name(load_registry())["leaklens"]
    argv = ["leaklens", "scan", "https://app.example.com", "--crawl"]
    plan = plan_egress(tool, argv, "proxy", main_container=CONTAINER)

    # Go binaries ignore LD_PRELOAD -> proxychains can't wrap them.
    assert plan.argv[0] != "proxychains4"
    assert plan.argv == argv
    # Traffic is forced through the pool via env vars (Go net/http honors these).
    assert plan.env.get("HTTP_PROXY") == PROXY_URL
    assert plan.env.get("HTTPS_PROXY") == PROXY_URL
    assert plan.env.get("ALL_PROXY") == PROXY_URL
    assert plan.container == CONTAINER


def test_tcp_raw_net_class_routes_to_the_scan_container_on_the_proxy_tier():
    # naabu/nmap send raw SYN: an HTTP proxy cannot carry it, and the main
    # container has no DNS/direct egress (this is why naabu died with
    # "no valid ipv4 or ipv6 targets" for the whole trip-focus run).
    from amaterasu.arsenal.config import SCAN_CONTAINER
    naabu = {"name": "naabu", "invoke": "naabu -host {target} -silent",
             "raw_syn": True, "health": {"net_class": "tcp-raw"}}
    plan = plan_egress(naabu, ["naabu", "-host", "x.com"], "proxy",
                       main_container="amaterasu-arsenal")
    assert plan.container == SCAN_CONTAINER
    assert plan.env == {}


def test_third_party_passive_net_class_runs_on_the_host():
    # wayback/commoncrawl/crt.sh refuse the rotating VPNGate pool, and the main
    # arsenal container is firewalled to haproxy only. Real IP, by decision.
    from amaterasu.arsenal.runner import HOST_EXEC
    gau = {"name": "gau", "invoke": "gau {target}",
           "health": {"net_class": "third-party-passive"}}
    plan = plan_egress(gau, ["gau", "x.com"], "proxy",
                       main_container="amaterasu-arsenal")
    assert plan.container == HOST_EXEC
    assert plan.env == {}


def test_raw_syn_without_a_net_class_still_refuses_on_the_proxy_tier():
    # Back-compat: a card that declares raw_syn but no health block keeps the
    # old fail-closed behavior rather than being silently re-routed.
    legacy = {"name": "masscan", "invoke": "masscan {target}", "raw_syn": True}
    with pytest.raises(EgressError):
        plan_egress(legacy, ["masscan", "x.com"], "proxy",
                    main_container="amaterasu-arsenal")


def test_proxied_net_class_is_unchanged():
    nuclei = {"name": "nuclei", "invoke": "nuclei -u {target}",
              "health": {"net_class": "proxied"}}
    plan = plan_egress(nuclei, ["nuclei", "-u", "https://x.com"], "proxy",
                       main_container="amaterasu-arsenal")
    assert plan.container == "amaterasu-arsenal"
    assert plan.env["HTTP_PROXY"]


def test_net_class_does_not_override_egress_off():
    # --egress off is the operator's explicit bare-IP debug mode; run_tool's
    # bare-IP guard owns that decision, not the planner.
    gau = {"name": "gau", "invoke": "gau {target}",
           "health": {"net_class": "third-party-passive"}}
    plan = plan_egress(gau, ["gau", "x.com"], "off",
                       main_container="amaterasu-arsenal")
    assert plan.container == "amaterasu-arsenal"


def test_container_agent_engine_routes_to_host_exec():
    # strix (SP-C) manages its OWN docker sandbox as a host-side CLI process —
    # it must never be docker-exec'd INSIDE the Kali arsenal container (that
    # container has no `strix` binary and no docker-in-docker setup). This
    # holds for every egress mode, since the routing decision here is about
    # WHERE amaterasu's own subprocess call lands, not strix's own sandbox
    # egress (a separate, still-open concern — see arsenal/tools.yaml's strix
    # entry).
    from amaterasu.arsenal.runner import HOST_EXEC
    strix = {"name": "strix", "engine": "container-agent",
             "invoke": "strix --target {target}"}
    for mode in ("off", "proxy", "direct"):
        plan = plan_egress(strix, ["strix", "--target", "https://x.com"], mode,
                           main_container="amaterasu-arsenal")
        assert plan.container == HOST_EXEC, f"mode={mode}"
    assert plan.argv == ["strix", "--target", "https://x.com"]
