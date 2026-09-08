"""browser-use as a capped subprocess sidecar (S1 design, 2026-09-08).

browser-use is the HANDS: it drives the Chrome amaterasu already launched, attaching
over that Chrome's CDP port. It is never imported into amaterasu's venv — it lives in
its own, reached only as a subprocess, so its async stack and heavy deps stay out of
ours and `--mock` stays honest.

The caps are enforced HERE, not trusted to the driver: we count the steps we observe
and kill the process at the ceiling. A stalled or capped run is a normal outcome that
hands control back to the operator, never an exception.
"""
from __future__ import annotations

import json
import os
import queue
import threading

from amaterasu.agent.config import (FLOW_MAX_COST_USD, FLOW_MAX_STEPS,
                                    FLOW_MODEL, FLOW_STEP_TIMEOUT_S,
                                    llm_cost_usd)

_SENTINEL = object()   # pushed by the reader thread on EOF

# DRIVER_DIR is the throwaway browser-use venv (gitignored, regenerable pip
# install) — its interpreter is what actually runs the entry script.
DRIVER_DIR = os.environ.get("AMATERASU_BROWSER_USE_DIR",
                            "dependencies/audit-sources/tooling/browser-use")
# DRIVER_ENTRY is the TRACKED, first-party entry script (a real repo file, not
# vendored content) — deliberately NOT under DRIVER_DIR/audit-sources, so a
# re-vendor or a wiped venv can never silently drop it. Overridable for tests
# that want to point at a fake script.
DRIVER_ENTRY = os.environ.get(
    "AMATERASU_BROWSER_USE_DRIVER_ENTRY",
    "dependencies/browser-use-driver/amaterasu_flow_driver.py")


def sidecar_argv(task: str, *, cdp_port: int, model: str, max_steps: int,
                 driver_dir: str, driver_entry: str | None = None) -> list[str]:
    """argv for the browser-use entry script, run by the venv's OWN interpreter.

    `driver_dir` locates the throwaway venv (`.venv/bin/python`); `driver_entry`
    locates the tracked entry script — the two are independent paths on purpose
    (see DRIVER_DIR / DRIVER_ENTRY above).
    """
    return [os.path.join(str(driver_dir), ".venv", "bin", "python"),
            str(driver_entry or DRIVER_ENTRY),
            "--task", str(task),
            "--cdp-port", str(cdp_port),
            "--model", str(model),
            "--max-steps", str(max_steps)]


def _default_spawn(argv):
    import subprocess
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            text=True, bufsize=1)


def _pump(stdout, q: "queue.Queue"):
    """Reader thread: forward stdout lines into q, then push a sentinel on EOF.

    Runs as a daemon so a stalled driver can never block interpreter exit — the
    thread simply leaks if the process it's reading from never terminates.
    """
    try:
        for raw in stdout:
            q.put(raw)
    except Exception:
        pass
    finally:
        q.put(_SENTINEL)


def run_task(task: str, *, cdp_port: int, model: str | None = None,
             max_steps: int | None = None, max_cost_usd: float | None = None,
             step_timeout: float | None = None, spawn_fn=None,
             driver_dir: str | None = None, driver_entry: str | None = None) -> dict:
    """Drive one flow against the ALREADY-RUNNING Chrome at cdp_port.

    Returns {"status": "completed"|"stalled"|"cap_reached"|"unavailable",
             "steps": int, "cost_usd": float, "why": str} and NEVER raises into the
    caller — the recorder's ledger must survive any driver outcome.

    A per-line deadline (`step_timeout`, defaulting to FLOW_STEP_TIMEOUT_S) guards
    against a driver that stays alive but stops writing (a hung LLM call, a
    deadlocked page wait) — a blocking `for raw in proc.stdout` would otherwise
    never return, and Task 4's `finally` ledger-write depends on this returning.
    """
    model = model or FLOW_MODEL
    max_steps = FLOW_MAX_STEPS if max_steps is None else max_steps
    max_cost_usd = FLOW_MAX_COST_USD if max_cost_usd is None else max_cost_usd
    step_timeout = FLOW_STEP_TIMEOUT_S if step_timeout is None else step_timeout
    spawn_fn = spawn_fn or _default_spawn
    driver_dir = driver_dir or DRIVER_DIR
    driver_entry = driver_entry or DRIVER_ENTRY

    argv = sidecar_argv(task, cdp_port=cdp_port, model=model, max_steps=max_steps,
                        driver_dir=driver_dir, driver_entry=driver_entry)
    try:
        proc = spawn_fn(argv)
    except Exception as exc:
        return {"status": "unavailable", "steps": 0, "cost_usd": 0.0,
                "why": f"sidecar could not start: {exc!r}"[:200]}

    q: "queue.Queue" = queue.Queue()
    reader = threading.Thread(target=_pump, args=(proc.stdout, q), daemon=True)
    reader.start()

    steps = 0
    cost = 0.0
    status = None
    why = ""
    should_kill = False
    try:
        while True:
            try:
                raw = q.get(timeout=step_timeout)
            except queue.Empty:
                status = "stalled"
                why = f"no output for {step_timeout}s"
                should_kill = True
                break
            if raw is _SENTINEL:
                break                          # driver process ended (EOF)
            try:
                ev = json.loads(raw)
            except (ValueError, TypeError):
                continue                      # driver chatter, not our protocol
            if not isinstance(ev, dict):
                continue                      # valid JSON, but not our event shape
            kind = ev.get("event")
            if kind == "step":
                steps += 1
                cost += (llm_cost_usd(model, ev.get("input_tokens") or 0,
                                      ev.get("output_tokens") or 0) or 0.0)
                if steps >= max_steps:
                    status, why = "cap_reached", f"step cap {max_steps} reached"
                    should_kill = True
                    break
                if cost >= max_cost_usd:
                    status, why = "cap_reached", f"cost cap ${max_cost_usd} reached"
                    should_kill = True
                    break
            elif kind == "done":
                status = str(ev.get("status") or "completed")
                why = str(ev.get("why") or "")
                break
    except Exception as exc:                  # a broken pipe is a stall, not a crash
        status, why = "stalled", f"sidecar stream failed: {exc!r}"[:200]

    if should_kill:
        try:
            proc.kill()
        except Exception:
            pass
    if status is None:
        status, why = "stalled", "sidecar exited without reporting a result"
    try:
        proc.wait(timeout=5)
    except Exception:
        pass
    return {"status": status, "steps": steps, "cost_usd": round(cost, 6), "why": why}
