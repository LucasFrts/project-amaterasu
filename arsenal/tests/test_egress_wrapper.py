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


def test_proxy_mode_refuses_raw_syn_tool():
    with pytest.raises(EgressError):
        plan_egress(SYN_TOOL, ["masscan", "x"], "proxy", main_container=MAIN)


def test_direct_mode_runs_unwrapped_in_main_container():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "direct", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.argv == ["httpx", "-u", "x"]
    assert plan.env == {}


def test_direct_mode_routes_raw_syn_to_scan_container():
    plan = plan_egress(SYN_TOOL, ["masscan", "x"], "direct", main_container=MAIN)
    assert plan.container == SCAN_CONTAINER
    assert plan.argv == ["masscan", "x"]


def test_off_mode_is_bare_no_proxy_env():
    plan = plan_egress(HTTP_TOOL, ["httpx", "-u", "x"], "off", main_container=MAIN)
    assert plan.container == MAIN
    assert plan.env == {}
    assert plan.argv == ["httpx", "-u", "x"]
