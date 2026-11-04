"""D7 (Stage-5 correction round, docs/superpowers/plans/2026-10-31-stage5-
correction-round.md): the pacer must be charged what a dispatch is actually
permitted to put on the wire, not an arbitrary smaller number. Before this
fix, `ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST=120` was less than
`KATANA_RATE_RPS(2) x katana's own tool timeout (180s) = 360`, and
`FFUF_REQUEST_BUDGET_PER_HOST=600` was described in its own comment as "the
real worst case A DISPATCH can put on the wire" and then DIVIDED across up to
FFUF_PAGE_CAP dispatches, so the real per-host total (FFUF_PAGE_CAP x 600 =
1,800) was charged as only 600 -- a 1.84x aggregate under-charge (the
review's F4/D7 finding). These tests tie the charged constants to the actual
per-tool timeouts declared in arsenal/tools.yaml (not just to each other),
so a future edit to either side alone goes red here, and prove the pacer's
cumulative per-host charge for a full dispatch set equals that honest number
exactly -- ratio 1.0, not "close"."""
from __future__ import annotations

from pathlib import Path

import yaml

from amaterasu.agent import config as config_mod
from amaterasu.agent.pacer import Pacer
from amaterasu.agent.recon_dispatch import harvest_requests

_TOOLS_YAML = Path(__file__).resolve().parents[2] / "arsenal" / "tools.yaml"


class _Res:
    def __init__(self, stdout=""):
        self.stdout = stdout


class _AllowAll:
    def allows(self, url):
        return True


def _tool_timeout(name: str) -> int:
    doc = yaml.safe_load(_TOOLS_YAML.read_text())
    for t in doc["tools"]:
        if t["name"] == name:
            return int(t["timeout"])
    raise AssertionError(f"tool {name!r} not found in arsenal/tools.yaml")


def test_katana_budget_equals_its_own_rate_times_its_own_tools_yaml_timeout():
    """The charged ceiling must equal the real wire volume katana's own
    `-rl`/timeout combination can produce -- not an arbitrary smaller number
    (this was 120 vs a real 360, the F4 defect)."""
    real_wire_max = config_mod.KATANA_RATE_RPS * _tool_timeout("katana")
    assert config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST == real_wire_max
    assert real_wire_max == 360


def test_ffuf_budget_equals_its_own_rate_times_timeout_times_page_cap():
    """Same honesty check for ffuf: FFUF_PAGE_CAP dispatches can each put
    `FFUF_RATE_RPS x timeout` requests on the wire, so the per-host TOTAL the
    pacer is charged must equal that product, not the single-dispatch figure
    (this was 600 vs a real 1,800 across 3 dispatches, the F4 defect)."""
    real_wire_max = (config_mod.FFUF_RATE_RPS * _tool_timeout("ffuf")
                      * config_mod.FFUF_PAGE_CAP)
    assert config_mod.FFUF_REQUEST_BUDGET_PER_HOST == real_wire_max
    assert real_wire_max == 1800


def test_katana_pacer_charge_equals_the_honest_budget_exactly(tmp_path):
    """End-to-end: one katana dispatch against a host must charge the pacer
    EXACTLY ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST for that dispatch (plus the
    two one-token archive-API acquires from gau/waybackurls) -- not merely
    'close to' it. A charged/real ratio must be 1.0 here, not <1."""
    pacer = Pacer(per_host_rps=1_000_000, per_apex_rps=1_000_000, sleep_fn=lambda s: None)

    def runner_fn(tool, target, **kwargs):
        return _Res(stdout="")

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                      runner_fn=runner_fn, capture_rows=None, pacer=pacer)
    charged = pacer.stats()["per_host"].get("example.com", 0)
    # katana (the honest budget) + gau (1) + waybackurls (1).
    assert charged == config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST + 2


def test_ffuf_pacer_charge_equals_the_honest_total_when_dispatches_fill_the_page_cap(tmp_path):
    """When a destination host gets the full FFUF_PAGE_CAP dispatches (the
    common case on any host with that many distinct archive-found bases),
    the pacer's cumulative charge for ffuf alone must equal
    FFUF_REQUEST_BUDGET_PER_HOST exactly -- the per-dispatch division must
    land on the real total, not a fraction of it."""
    pacer = Pacer(per_host_rps=1_000_000, per_apex_rps=1_000_000, sleep_fn=lambda s: None)

    def runner_fn(tool, target, **kwargs):
        if tool == "gau":
            urls = "\n".join(
                f"https://example.com/p{i}?x=1" for i in range(config_mod.FFUF_PAGE_CAP))
            return _Res(stdout=urls)
        return _Res(stdout="")

    harvest_requests(["example.com"], apex_dir=tmp_path, gate=_AllowAll(),
                      runner_fn=runner_fn, capture_rows=None, fuzz_ok=True, pacer=pacer)
    total_charged = pacer.stats()["per_host"].get("example.com", 0)
    archive_charge = config_mod.ARCHIVE_CRAWL_REQUEST_BUDGET_PER_HOST + 2
    ffuf_charge = total_charged - archive_charge
    assert ffuf_charge == config_mod.FFUF_REQUEST_BUDGET_PER_HOST, (
        f"charged {ffuf_charge}, real wire max is "
        f"{config_mod.FFUF_REQUEST_BUDGET_PER_HOST} -- ratio "
        f"{ffuf_charge / config_mod.FFUF_REQUEST_BUDGET_PER_HOST:.2f}, not 1.0")


def test_tools_yaml_ffuf_invoke_default_is_not_a_higher_rate_than_the_pacer():
    """D7: the template's own bare default (used by any ffuf dispatch that
    does not pass extra_args, e.g. fingerprint.collect's single-shot call)
    must not disagree with RATE_PER_HOST_RPS -- no `-rate 60 -t 30` left for
    a future flag-precedence surprise to depend on."""
    doc = yaml.safe_load(_TOOLS_YAML.read_text())
    ffuf = next(t for t in doc["tools"] if t["name"] == "ffuf")
    invoke = ffuf["invoke"]
    assert "-rate 60" not in invoke
    assert "-t 30" not in invoke
