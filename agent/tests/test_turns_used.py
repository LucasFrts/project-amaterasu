"""Wave A: num_turns must flow provider -> run_agent -> run_hunt (summed).

Before this, `turns_used` was None on every hunt verdict: run_agent discarded
the num_turns the provider already captured, and hunt_runner only did
`setdefault("turns_used", None)`. These tests pin the end-to-end plumbing.
"""
import json

from amaterasu.agent.dispatch import run_agent
from amaterasu.agent.hunt_runner import run_hunt
from amaterasu.agent.provider import ClaudeCodeProvider, FakeProvider
from amaterasu.agent import provider as prov


# --- FakeProvider surfaces a known num_turns via complete_ex ------------------

def test_fake_provider_complete_ex_returns_known_turns():
    p = FakeProvider(["resp"], num_turns=7)
    text, turns = p.complete_ex("x", model="m", max_turns=1, timeout=1)
    assert text == "resp"
    assert turns == 7


def test_fake_provider_complete_ex_per_call_turns_list():
    # A list lets a test vary turns per call (one entry consumed per call).
    p = FakeProvider(["a", "b"], num_turns=[3, 5])
    assert p.complete_ex("x", model="m", max_turns=1, timeout=1) == ("a", 3)
    assert p.complete_ex("y", model="m", max_turns=1, timeout=1) == ("b", 5)


def test_fake_provider_complete_still_returns_str():
    # Back-compat: the 5 non-dispatch callers use complete() -> str unchanged.
    p = FakeProvider(["resp"], num_turns=7)
    assert p.complete("x", model="m", max_turns=1, timeout=1) == "resp"


def test_fake_provider_default_turns_is_none():
    p = FakeProvider(["resp"])
    _text, turns = p.complete_ex("x", model="m", max_turns=1, timeout=1)
    assert turns is None


# --- run_agent surfaces turns_used -------------------------------------------

def test_run_agent_surfaces_turns_used():
    p = FakeProvider(['```json\n[{"vuln_class":"lfi"}]\n```'], num_turns=4)
    out = run_agent("hunt", "body", ["*.t.com"], provider=p)
    assert out["turns_used"] == 4
    assert out["data"] == [{"vuln_class": "lfi"}]


def test_run_agent_turns_used_none_for_legacy_provider():
    # A provider with only complete() (e.g. an inline test double) must not crash;
    # turns_used degrades to None.
    class _LegacyOnly:
        def complete(self, prompt, *, model, max_turns, timeout, tools_on=False, thinking=None):
            return "```json\n{}\n```"

    out = run_agent("hunt", "body", ["*.t.com"], provider=_LegacyOnly())
    assert out["turns_used"] is None


# --- run_hunt sums laps -------------------------------------------------------

def test_run_hunt_single_session_passes_turns_through():
    p = FakeProvider(['```json\n[]\n```'], num_turns=6)
    res = run_hunt(lambda carry: "body", ["*.t.com"], provider=p, model="m",
                   max_turns=40, lap_turns=10, compaction=False)
    assert res["turns_used"] == 6


def test_run_hunt_sums_turns_across_laps():
    # Two laps: continue (3 turns) then candidate (5 turns) -> turns_used == 8.
    p = FakeProvider([
        '```json\n{"status":"continue","carry_forward":"next"}\n```',
        '```json\n[{"vuln_class":"ssrf","poc":"p"}]\n```',
    ], num_turns=[3, 5])
    res = run_hunt(lambda carry: "body", ["*.t.com"], provider=p, model="m",
                   max_turns=40, lap_turns=10, compaction=True)
    assert len(p.calls) == 2
    assert res["turns_used"] == 8


def test_run_hunt_turns_none_when_provider_gives_none():
    p = FakeProvider(['```json\n[]\n```'])      # default num_turns None
    res = run_hunt(lambda carry: "body", ["*.t.com"], provider=p, model="m",
                   max_turns=40, lap_turns=10, compaction=False)
    assert res["turns_used"] is None


# --- ClaudeCodeProvider.complete_ex surfaces obj num_turns -------------------

def test_claude_provider_complete_ex_surfaces_num_turns(monkeypatch):
    class _CP:
        def __init__(self, rc, out):
            self.returncode, self.stdout, self.stderr = rc, out, ""

    def fake_run(cmd, capture_output, text, timeout, **kwargs):
        return _CP(0, json.dumps({"result": "OUT", "num_turns": 9}))

    monkeypatch.setattr(prov.subprocess, "run", fake_run)
    text, turns = ClaudeCodeProvider().complete_ex("do it", model="m",
                                                   max_turns=5, timeout=30)
    assert text == "OUT"
    assert turns == 9
