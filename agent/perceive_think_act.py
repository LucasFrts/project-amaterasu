"""Perceive stage for the perceive-think-act loop (Track 1).

`_capture` snapshots what the browser currently shows: URL, DOM text, and a
tail of recent network activity. It fails safe in the same style as
lightpanda_probe.py: each backend call has its own try/except and degrades to
an empty value, and nothing is ever raised into the caller.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Capture:
    url: str
    dom: str
    network_tail: list[dict]
    step_index: int


def _capture(backend, *, step_index: int, since=None) -> Capture:
    try:
        url = backend.current_url()
    except Exception:
        url = ""
    try:
        dom = backend.snapshot_dom()
    except Exception:
        dom = ""
    try:
        network_tail = backend.observe_network(since=since)
    except Exception:
        network_tail = []
    return Capture(url=url, dom=dom, network_tail=network_tail, step_index=step_index)
