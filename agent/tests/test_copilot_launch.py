import json
from pathlib import Path

from amaterasu.agent import copilot


def test_launch_refuses_on_egress_leak():
    spawned = {}
    try:
        copilot.launch_operator_browser(
            "h.test", "/t/apex", ["h.test"], port=9301,
            spawn_fn=lambda *a, **k: spawned.setdefault("did", True),
            leak_check_fn=lambda: False)          # leak -> refuse
        assert False, "expected RuntimeError on leak"
    except RuntimeError as exc:
        assert "leak" in str(exc).lower()
    assert spawned.get("did")                     # browser was spawned before the gate ran


def test_launch_returns_port_when_clean():
    port = copilot.launch_operator_browser(
        "h.test", "/t/apex", ["h.test"], port=9302,
        spawn_fn=lambda *a, **k: None, leak_check_fn=lambda: True)
    assert port == 9302


def test_snapshot_writes_surface_and_cards_no_secrets(tmp_path):
    surface = [{"url": "https://h.test/api/orders/8", "in_scope": True,
                "method": "GET", "params": ["id"]}]
    cards = [{"vuln_class": "idor", "url": "https://h.test/api/orders/8",
              "param": "id", "impact_tier": 1, "why": "x", "confidence": "lead"}]
    p = copilot.write_copilot_snapshot(str(tmp_path), surface, cards,
                                       now_fn=lambda: "2026-07-08T00:00:00Z")
    data = json.loads(Path(p).read_text())
    assert data["surface"] == surface and data["cards"] == cards
    assert data["ts"] == "2026-07-08T00:00:00Z"
    assert "cookie" not in Path(p).read_text().lower()   # never leaks a session
