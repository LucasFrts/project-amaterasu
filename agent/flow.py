"""Flow-record CLI (S1 design, 2026-09-08) — wires Chrome, the browser-use driver,
and the ordered recorder together.

`record()` launches amaterasu's hardened, egress-proxied, WebRTC-off Chrome
(`agent.browser.chrome_launch_argv`), hands control to the browser-use sidecar
over CDP, and persists whatever the ordered recorder captured — REGARDLESS of how
the driver finished. The capture and the Chrome shutdown live in a `finally` on
purpose: a driver that stalls, cannot start, or raises must never cost the steps
already recorded, and must never leak a Chrome. That independence is the whole
point — the driver is an accelerator, not a dependency; when it gives up, the
operator finishes the flow by hand in the same window and the recording keeps
going. This repo has a documented incident where an orphaned browser kept
hitting a target after a run ended (see MEMORY: "Orphaned browser MCP on kill") —
this module exists to make that impossible for flow capture.

S1 RECORDS; it never attacks. No replay, no mutation, no payload here.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from amaterasu.agent import browser as browser_mod
from amaterasu.agent import flow_prompts
from amaterasu.agent import flow_recorder
from amaterasu.agent import scope_gate as scope_gate_mod
from amaterasu.agent.config import FLOW_CDP_PORT, FLOW_MAX_COST_USD, FLOW_MAX_STEPS, FLOW_MODEL
from amaterasu.agent.telemetry import EventLog


def record(apex, *, apex_dir, task, name, flow_type, in_patterns, out_patterns,
           backend_fn, driver_fn, chrome_fn, headless=False) -> dict:
    """Launch our hardened Chrome, let the driver work it, and record the ordered
    ledger — whatever the driver does.

    The capture and the shutdown live in a `finally` on purpose. A driver that
    stalls, cannot start, or raises must never cost the steps already captured:
    that independence is what makes operator takeover work, and an orphaned Chrome
    keeps hitting the target after the run (a real incident in this repo's history).
    """
    gate = scope_gate_mod.ScopeGate(list(in_patterns), list(out_patterns or []))
    port = FLOW_CDP_PORT
    events = EventLog(Path(apex_dir))
    try:
        events.emit("flow_record_start", detail={"name": name, "task": task,
                                                  "flow_type": flow_type,
                                                  "driver": "browser-use",
                                                  "model": FLOW_MODEL})
    except Exception as exc:
        print(f"flow: start-event emit failed ({exc!r}) — recording continues")
    argv = browser_mod.chrome_launch_argv(apex, Path(apex_dir), list(in_patterns),
                                          headless=headless, remote_debug_port=port)
    # Chrome is spawned OUTSIDE the try only because there is nothing yet to kill
    # if the spawn itself fails. From this line on, EVERYTHING — including
    # constructing the backend, which can fail to attach if Chrome has not opened
    # its CDP port yet — must run inside the guarded region below, or a failure
    # here leaks this Chrome before the `finally` ever runs (the exact orphaned-
    # browser incident this module exists to prevent).
    proc = chrome_fn(argv)
    backend = None
    result = {"status": "unavailable", "steps": 0, "cost_usd": 0.0, "why": ""}
    try:
        backend = backend_fn(port)
        raw = driver_fn(
            flow_prompts.build_task(flow_type, task, target=f"https://{apex}"),
            port)
        # A driver contract violation (anything but a result dict) must not crash
        # the recorder — keep the default "unavailable" result and carry on to the
        # finally block, which persists whatever was captured regardless.
        if isinstance(raw, dict):
            result = raw
    except Exception as exc:
        result = {"status": "stalled", "steps": 0, "cost_usd": 0.0,
                  "why": f"record failed before completion: {exc!r}"[:200]}
    finally:
        try:
            if result.get("status") in ("stalled", "unavailable"):
                events.emit("flow_driver_stall",
                            detail={"name": name, "steps": result.get("steps", 0),
                                    "why": result.get("why", "")})
        except Exception as exc:
            print(f"flow: stall-event emit failed ({exc!r}) — capture continues")
        try:
            steps = (flow_recorder.capture_ordered(backend, in_scope_fn=gate.allows)
                     if backend is not None else [])
        except Exception as exc:
            steps = []
            print(f"flow: capture failed ({exc!r}) — persisting an empty ledger")
        try:
            flow_recorder.persist_flow(
                apex_dir, name, steps,
                meta={"task": task, "flow_type": flow_type, "driver": "browser-use",
                      "model": FLOW_MODEL, "status": result.get("status"),
                      "steps": result.get("steps", 0),
                      "cost_usd": result.get("cost_usd", 0.0),
                      "why": result.get("why", ""),
                      "caps": {"max_steps": FLOW_MAX_STEPS,
                               "max_cost_usd": FLOW_MAX_COST_USD}})
        except Exception as exc:
            # Persisting is important; killing the browser below is more
            # important — a disk-full/permission failure here must not skip
            # the kill and leak a Chrome that keeps hitting the target.
            print(f"flow: persist failed ({exc!r}) — Chrome shutdown continues")
        try:
            events.emit("flow_record_stop",
                        detail={"name": name, "driver": "browser-use",
                                "steps": result.get("steps", 0),
                                "cost_usd": result.get("cost_usd", 0.0),
                                "status": result.get("status"),
                                "steps_recorded": len(steps)})
        except Exception as exc:
            # Telemetry must never cost the Chrome kill below.
            print(f"flow: stop-event emit failed ({exc!r}) — Chrome shutdown continues")
        try:
            proc.kill()
            proc.wait(timeout=5)
        except Exception:
            pass
    return result


def list_flows(apex_dir) -> list[str]:
    """Names of every persisted flow under apex_dir/flows. Never raises: an absent
    or empty flows/ dir is just an empty list."""
    d = Path(apex_dir) / "flows"
    if not d.is_dir():
        return []
    return sorted(p.name for p in d.iterdir()
                  if p.is_dir() and (p / "steps.jsonl").exists())


def show_flow(apex_dir, name: str) -> dict | None:
    """Load one persisted flow by name, or None if it does not exist."""
    return flow_recorder.load_flow(apex_dir, name)


def label_flow_cmd(apex_dir, name: str) -> dict:
    """Re-run the deterministic labeler over a persisted flow's steps, preserving
    any operator-set label, and persist the result back in place."""
    loaded = flow_recorder.load_flow(apex_dir, name)
    if loaded is None:
        return {"error": f"no such flow: {name}"}
    steps = loaded.get("steps", [])
    labeled = flow_recorder.label_flow(steps)
    meta = dict(loaded.get("meta") or {})
    flow_recorder.persist_flow(apex_dir, name, labeled, meta=meta)
    return flow_recorder.load_flow(apex_dir, name)


def _cmd_record(args) -> int:
    from amaterasu.agent import browser_backend
    from amaterasu.agent import browser_use_sidecar

    def chrome_fn(argv):
        import subprocess
        return subprocess.Popen(argv)

    def backend_fn(port):
        return browser_backend.get_browser_backend(live=True)

    def driver_fn(task, cdp_port):
        return browser_use_sidecar.run_task(task, cdp_port=cdp_port, model=args.model)

    out = record(
        args.apex, apex_dir=args.apex_dir, task=args.task, name=args.name,
        flow_type=args.flow_type,
        in_patterns=args.in_pattern or [args.apex, f"*.{args.apex}"],
        out_patterns=args.out_pattern or [], chrome_fn=chrome_fn,
        backend_fn=backend_fn, driver_fn=driver_fn, headless=args.headless)
    print(json.dumps(out, indent=2))
    return 0


def _cmd_list(args) -> int:
    print(json.dumps(list_flows(args.apex_dir), indent=2))
    return 0


def _cmd_show(args) -> int:
    out = show_flow(args.apex_dir, args.name)
    if out is None:
        print(f"no such flow: {args.name}", file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


def _cmd_label(args) -> int:
    out = label_flow_cmd(args.apex_dir, args.name)
    if out is None or "error" in out:
        print(out.get("error", "label failed") if out else "label failed",
              file=sys.stderr)
        return 1
    print(json.dumps(out, indent=2))
    return 0


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="flow", description="Record an ordered flow.")
    sub = p.add_subparsers(dest="command")

    rec = sub.add_parser("record", help="Drive and record one flow.")
    rec.add_argument("apex")
    rec.add_argument("--apex-dir", required=True)
    rec.add_argument("--task", required=True)
    rec.add_argument("--name", required=True)
    rec.add_argument("--flow-type", default=None, choices=list(flow_prompts.FLOW_TYPES),
                     dest="flow_type")
    rec.add_argument("--in-pattern", action="append", default=None)
    rec.add_argument("--out-pattern", action="append", default=None)
    rec.add_argument("--model", default=FLOW_MODEL)
    rec.add_argument("--headless", action="store_true")
    rec.set_defaults(func=_cmd_record)

    lst = sub.add_parser("list", help="List persisted flows.")
    lst.add_argument("--apex-dir", required=True)
    lst.set_defaults(func=_cmd_list)

    show = sub.add_parser("show", help="Show one persisted flow.")
    show.add_argument("--apex-dir", required=True)
    show.add_argument("name")
    show.set_defaults(func=_cmd_show)

    label = sub.add_parser("label", help="Re-run the deterministic labeler.")
    label.add_argument("--apex-dir", required=True)
    label.add_argument("name")
    label.set_defaults(func=_cmd_label)
    return p


def main(argv=None) -> int:
    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse calls sys.exit() on a bad/unknown subcommand — surface that as
        # a plain non-zero return instead of letting it propagate as an exception.
        return int(exc.code) if exc.code is not None else 2
    func = getattr(args, "func", None)
    if func is None:
        parser.print_usage(sys.stderr)
        return 2
    return func(args)


if __name__ == "__main__":
    raise SystemExit(main())
