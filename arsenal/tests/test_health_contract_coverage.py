"""Reachability: a contract that exists but checks nothing is worse than no
contract, because it reads as coverage. These tests make an empty contract fail
loudly, and pin the nine tools whose outage this sub-project exists to fix."""
import pytest

from amaterasu.arsenal.health import (CONTRACTS, REASONS, health_contract,
                                      probe_plan, required_tools)
from amaterasu.arsenal.registry import index_by_name, load_registry

# Dead in targets/trip-focus/src.trip.com, with the observed symptom.
MUST_HAVE_CONTRACTS = {
    "nuclei":    "0 bytes in ~10s over critical+high (templates absent)",
    "gowitness": "exit 127 (binary absent from the Kali base)",
    "naabu":     "exit 1, no valid ipv4 targets (no DNS on the proxy tier)",
    "nmap":      "never ran (depends on naabu)",
    "gau":       "0 bytes x71 (providers refuse the VPNGate pool)",
    "katana":    "<=37 bytes (no browser in the container)",
    "leaklens":  "3 bytes, 'no installed Chrome or Chromium executable'",
    "ffuf":      "6/71 non-empty, 2 timeouts",
    "httpx-fp":  "the one tool that worked — guard it against regressing",
}
VALID_NET_CLASSES = {"proxied", "tcp-raw", "third-party-passive"}
VALID_CANARY_NETS = {"local", "tier"}


@pytest.fixture(scope="module")
def tools():
    return index_by_name(load_registry())


def test_every_known_dead_tool_declares_a_contract(tools):
    for name, symptom in MUST_HAVE_CONTRACTS.items():
        assert "health" in tools[name], f"{name} has no health block ({symptom})"


@pytest.mark.parametrize("name", sorted(MUST_HAVE_CONTRACTS))
def test_contract_is_complete_and_well_formed(tools, name):
    health = tools[name]["health"]
    assert health.get("net_class") in VALID_NET_CLASSES
    assert health.get("degrade_policy") in {"block", "warn"}
    assert health.get("required_for"), f"{name}: required_for must not be empty"

    plan = probe_plan(tools[name])
    assert plan is not None, f"{name}: no canary cmd"
    argv, canary_net, _ = plan
    assert canary_net in VALID_CANARY_NETS
    assert argv, f"{name}: empty canary argv"
    assert health_contract(tools[name], "canary"), f"{name}: canary has no expect"
    assert health_contract(tools[name], "runtime"), f"{name}: runtime has no expect"


def test_local_canaries_only_target_the_fixture(tools):
    """A canary must never touch a real host. Local ones may only name
    127.0.0.1:9901 (the baked-in fixture) or localhost."""
    for name in MUST_HAVE_CONTRACTS:
        argv, canary_net, _ = probe_plan(tools[name])
        if canary_net != "local":
            continue
        joined = " ".join(argv)
        assert ("127.0.0.1:9901" in joined or "localhost" in joined), \
            f"{name}: local canary targets something other than the fixture: {joined}"


def test_tier_canaries_only_target_neutral_hosts(tools):
    """Tier canaries do leave the machine, so they may only name example.com or
    localhost — never a program's asset."""
    for name in MUST_HAVE_CONTRACTS:
        argv, canary_net, _ = probe_plan(tools[name])
        if canary_net != "tier":
            continue
        joined = " ".join(argv)
        assert ("example.com" in joined or "localhost" in joined), \
            f"{name}: tier canary targets a non-neutral host: {joined}"


def test_every_contract_in_the_registry_is_well_formed(tools):
    """Not just the nine: any tool that grows a health block must fill it in."""
    for name, tool in tools.items():
        health = tool.get("health")
        if not health:
            continue
        assert health.get("net_class") in VALID_NET_CLASSES, name
        assert health.get("degrade_policy") in {"block", "warn"}, name
        if (health.get("degrade_policy")) == "block":
            assert health.get("required_for"), name
        for which in CONTRACTS:
            if which in health:
                assert health_contract(tool, which), f"{name}.{which} has no expect"


def test_recon_fingerprint_triage_all_have_blocking_tools(tools):
    """The gate is pointless if no tool blocks the phases we actually run."""
    registry = list(tools.values())
    for phase in ("recon", "fingerprint", "triage"):
        assert required_tools(registry, [phase]), f"no blocking tool for {phase}"


def test_reasons_and_contracts_are_stable_vocabularies():
    assert set(CONTRACTS) == {"canary", "runtime"}
    assert "probe_error" in REASONS
