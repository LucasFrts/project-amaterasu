from amaterasu.agent import browser_use_sidecar as bs
from amaterasu.agent.config import FLOW_MAX_STEPS, FLOW_MODEL


class _Proc:
    """Fake subprocess: yields canned stdout lines, records whether it was killed."""
    def __init__(self, lines, rc=0):
        self._lines = list(lines)
        self.returncode = rc
        self.killed = False
        self.stdout = self

    def __iter__(self):
        for ln in self._lines:
            yield ln

    def kill(self):
        self.killed = True

    def wait(self, timeout=None):
        return self.returncode


def _spawn(lines, rc=0):
    proc = _Proc(lines, rc)
    return (lambda argv: proc), proc


def test_completed_run_reports_steps_and_cost():
    lines = ['{"event":"step","n":1,"input_tokens":1000,"output_tokens":100}\n',
             '{"event":"step","n":2,"input_tokens":1000,"output_tokens":100}\n',
             '{"event":"done","status":"completed","why":"reached payment step"}\n']
    spawn, proc = _spawn(lines)
    out = bs.run_task("buy a thing", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed"
    assert out["steps"] == 2
    assert out["cost_usd"] > 0
    assert proc.killed is False


def test_step_cap_kills_the_process_and_keeps_the_count():
    lines = ['{"event":"step","n":%d,"input_tokens":10,"output_tokens":1}\n' % i
             for i in range(1, 10)]
    spawn, proc = _spawn(lines)
    out = bs.run_task("loop forever", cdp_port=9333, max_steps=3, spawn_fn=spawn)
    assert out["status"] == "cap_reached"
    assert out["steps"] == 3
    assert proc.killed is True
    assert "step" in out["why"].lower()


def test_cost_cap_kills_the_process():
    lines = ['{"event":"step","n":%d,"input_tokens":1000000,"output_tokens":1000000}\n'
             % i for i in range(1, 10)]
    spawn, proc = _spawn(lines)
    out = bs.run_task("expensive", cdp_port=9333, max_cost_usd=0.01, spawn_fn=spawn)
    assert out["status"] == "cap_reached"
    assert proc.killed is True
    assert "cost" in out["why"].lower()


def test_driver_reporting_a_stall_is_not_an_error():
    lines = ['{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n',
             '{"event":"done","status":"stalled","why":"captcha wall"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("checkout", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "stalled"
    assert "captcha" in out["why"]
    assert out["steps"] == 1


def test_a_crashing_sidecar_returns_a_status_instead_of_raising():
    def spawn(argv):
        raise FileNotFoundError("browser-use venv missing")
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "unavailable"
    assert out["steps"] == 0
    assert out["cost_usd"] == 0.0


def test_garbage_stdout_lines_are_ignored_not_fatal():
    lines = ["not json at all\n",
             '{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n',
             "\n",
             '{"event":"done","status":"completed","why":"ok"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed" and out["steps"] == 1


def test_process_exiting_without_a_done_line_is_a_stall():
    spawn, _ = _spawn(['{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n'])
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "stalled"


def test_argv_carries_the_cdp_port_task_and_model():
    argv = bs.sidecar_argv("buy a thing", cdp_port=9333, model=FLOW_MODEL,
                           max_steps=FLOW_MAX_STEPS, driver_dir="/tmp/bu")
    joined = " ".join(argv)
    assert "9333" in joined
    assert FLOW_MODEL in joined
    assert "buy a thing" in joined


def test_entry_script_is_tracked_not_vendored():
    """The entry script path must be independent of the (gitignored, regenerable)
    venv dir — a re-vendor or wiped venv must never silently drop it."""
    argv = bs.sidecar_argv("t", cdp_port=9333, model=FLOW_MODEL,
                           max_steps=FLOW_MAX_STEPS, driver_dir="/tmp/bu")
    entry = argv[1]
    assert "audit-sources" not in entry
    assert entry == bs.DRIVER_ENTRY


def test_defaults_come_from_config():
    lines = ['{"event":"done","status":"completed","why":"ok"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed"   # no caps passed -> config defaults apply


def test_a_silent_driver_is_stalled_not_hung():
    """A driver that stays alive but stops writing must not hang the caller — Task 4's
    finally block cannot write the ledger if run_task never returns."""
    import time

    class _Silent:
        def __init__(self):
            self.killed = False
            self.stdout = self
        def __iter__(self):
            yield '{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n'
            time.sleep(3)           # alive, but silent — no EOF (cap kills first)
            yield '{"event":"done","status":"completed","why":"never reached"}\n'
        def kill(self): self.killed = True
        def wait(self, timeout=None): return 0

    proc = _Silent()
    out = bs.run_task("x", cdp_port=9333, spawn_fn=lambda argv: proc,
                      step_timeout=0.5)
    assert out["status"] == "stalled"
    assert out["steps"] == 1, "steps observed before the stall must be preserved"
    assert proc.killed is True


def test_non_dict_json_lines_are_ignored_like_any_other_chatter():
    lines = ["42\n", "null\n", "[1,2,3]\n",
             '{"event":"step","n":1,"input_tokens":10,"output_tokens":1}\n',
             '{"event":"done","status":"completed","why":"ok"}\n']
    spawn, _ = _spawn(lines)
    out = bs.run_task("x", cdp_port=9333, spawn_fn=spawn)
    assert out["status"] == "completed"
    assert out["steps"] == 1
