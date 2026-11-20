"""F4 (Stage-5 correction round): `_battery_phase(refresh=True)` had no
production caller — a resumed run could never re-batter a host once it had
a brief, even if the surface available to batter it grew. This pins the
wiring: a CLI flag -> run()'s own `battery_refresh` kwarg -> RunState ->
`_phase_battery` -> `_battery_phase(..., refresh=...)`.
"""
import inspect

from amaterasu.agent import orchestrator as orch
from amaterasu.agent.blackboard import Apex


def test_run_accepts_battery_refresh_defaulting_to_off():
    sig = inspect.signature(orch.run)
    assert sig.parameters["battery_refresh"].default is False


def test_cli_exposes_battery_refresh_flag():
    src = inspect.getsource(orch)
    assert '"--battery-refresh"' in src or "'--battery-refresh'" in src


def test_phase_battery_passes_runstate_battery_refresh_through(monkeypatch, tmp_path):
    """The one production call site (`_phase_battery`) must actually forward
    `rs.battery_refresh` into `_battery_phase`'s `refresh=` kwarg — a flag
    that is merely parsed but never threaded is the same dead end F4 found."""
    seen = {}

    def _fake_battery_phase(apex, *, in_scope, send_fn, elog=None, budget=None,
                             refresh=False, pacer=None, corpus_items_by_host=None,
                             write_ledger=None, collaborator=None):
        seen["refresh"] = refresh
        return 0

    monkeypatch.setattr(orch, "_battery_phase", _fake_battery_phase)

    class _RS:
        apex = Apex(tmp_path / "apex")
        in_scope = ["h"]
        elog = None
        battery_send_fn = None
        battery_refresh = True
        # corpus-pipeline rebase: `_phase_battery` also calls
        # `_build_corpus_items_by_host(rs, ...)` before `_battery_phase`; it
        # is fail-open (try/except) so a duck-typed fake missing `gate`/
        # `runner_fn`/`content_discovery_enabled` just degrades to an empty
        # corpus rather than crashing this refresh-wiring test.
        mock = True

        def set_phase(self, phase):
            pass

    orch._phase_battery(_RS())
    assert seen["refresh"] is True


def test_battery_phase_refresh_true_rebatters_an_already_battered_host():
    """End-to-end (no CLI/argparse): refresh=True must actually cause a
    second, real battery run on a host that already has a brief — the
    behavior the flag exists to unlock."""
    def _reflect(method, url, headers, body):
        return {"status": 200, "headers": {}, "body": f"<script>{url}</script>"}

    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        apex = Apex(Path(d) / "apex")
        apex.add_subdomain("h", live=True, tech=[])
        sd = apex.subdomain("h")
        sd.state["fingerprint"] = {"server": "nginx"}
        sd.state["surface"] = [{"url": "http://h/s?q=1", "param": "q", "vuln_class": "xss"}]
        sd.save()
        n1 = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
        assert n1 == 1
        n_skip = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect)
        assert n_skip == 0   # idempotent skip, unchanged default behavior
        n_refresh = orch._battery_phase(apex, in_scope=["h"], send_fn=_reflect, refresh=True)
        assert n_refresh == 1   # F4: refresh=True actually re-runs it
