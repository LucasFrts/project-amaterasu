#!/usr/bin/env python3
"""amaterasu's browser-use entry script — S1 flow capture (2026-09-08).

This file lives at a TRACKED path (`dependencies/browser-use-driver/`) separate
from the throwaway `browser-use` pip install it runs against — that venv lives
under the gitignored, regenerable `dependencies/audit-sources/tooling/browser-use/
.venv` (vendored/build-time corpora are not tracked; this first-party script is).
`amaterasu.agent.browser_use_sidecar.sidecar_argv` invokes this script's tracked
path with that venv's own interpreter (`DRIVER_DIR/.venv/bin/python`), so the two
paths are independent: re-vendoring or wiping the venv never touches this file.
It runs as a subprocess of `amaterasu.agent.browser_use_sidecar.run_task` and is
NEVER imported by the amaterasu package — the only contract between the two sides
is this script's stdout protocol (one JSON object per line) and argv, both
enforced by `browser_use_sidecar.sidecar_argv` / `run_task`. amaterasu already
launched and hardened the Chrome this script attaches to (egress-proxied, WebRTC
off, persistent per-apex profile, see agent/browser.py:chrome_launch_argv) — this
script must NOT launch its own browser.

Protocol (see agent/browser_use_sidecar.py for the consumer):
  - one line per driver step:  {"event":"step","n":N,"input_tokens":I,"output_tokens":O}
  - exactly one final line:    {"event":"done","status":"completed"|"stalled","why":"..."}
  - ANY exception is caught, reported as a "done"/"stalled" line, and the process
    exits 0 — a reported stall carries more information for the wrapper than a
    non-zero exit code + a stack trace on stderr the parent doesn't read.

VERIFICATION NOTE (read before trusting this file blindly):
No browser-use install exists anywhere under this checkout (`.venv/` absent,
`pip show browser-use` fails) and the repo's `requirements.txt` pins only a floor
(`browser-use>=0.1.40`), not an exact version, so there is no installed copy to
introspect as instructed by the task brief. In its absence this script was written
against the CURRENT upstream `browser-use` source on the `main` branch of
https://github.com/browser-use/browser-use, fetched and read directly
(browser_use/browser/session.py, browser_use/agent/service.py,
browser_use/llm/openai/chat.py) rather than guessed from memory. What that source
confirms, verbatim:
  - Attaching to an ALREADY-RUNNING Chrome over CDP (never launching a new one) is
    `BrowserSession(cdp_url="http://127.0.0.1:<port>", is_local=False)` — the
    `is_local=False` branch requires `cdp_url` to already be set and raises if it
    is not, so passing `cdp_url` is confirmed as the exact seam this task needs.
  - `browser_use.llm.openai.chat.ChatOpenAI` is an OpenAI-compatible client wrapper
    that takes `base_url=` (used verbatim, including as the DeepSeek hint text in
    its own error messages) and reports `self.model` / `self.name` — the pattern
    used below (`base_url="https://api.deepseek.com", api_key=..., model=...)`
    matches the constructor's own documented usage.
  - `Agent(task=..., llm=..., browser_session=...)` accepts `browser_session=`
    directly (there is also a `browser=` alias) and
    `register_new_step_callback=fn` where `fn(browser_state_summary, model_output,
    n_steps)` is invoked once per completed step — confirmed from
    `browser_use/agent/service.py`.
  - Per-step token counts are NOT exposed to that callback directly. The Agent
    keeps a `self.token_cost_service` (a `TokenCost` instance from
    `browser_use.tokens.service` in the fetched source) with a synchronous
    `get_usage_tokens_for_model(model_name) -> TokenUsageEntry` accessor carrying
    `.prompt_tokens` / `.completion_tokens`, used internally by the Agent's own
    telemetry (`browser_use/agent/service.py:_log_agent_event`). This script reads
    that CUMULATIVE counter on every step callback and reports the per-step DELTA.
    This is the one piece built by inference over the fetched source rather than
    a documented example — `browser_use.tokens.service.TokenCost` and its exact
    attribute names were not independently re-verified beyond that one call site,
    so it is wrapped below so a shape mismatch degrades to `0`/`0` tokens rather
    than crashing the run (the wrapper's own cost accounting from
    `agent/browser_use_sidecar.py::run_task` already treats 0-token steps as $0
    and keeps counting steps, so a token-reporting miss costs telemetry, never a
    stall).
  - This script has NO unit test — it cannot be imported or exercised by the
    amaterasu test suite, which never sees a browser-use venv. Its only exercised
    contract is the fake `spawn_fn` in `agent/tests/test_browser_use_sidecar.py`
    (Task 2), which fabricates this script's stdout protocol directly and never
    runs this file. Treat any change here as unverified until it is run by hand
    against a live browser-use install.
"""
from __future__ import annotations

import argparse
import json
import os
import sys


def _emit(payload: dict) -> None:
    sys.stdout.write(json.dumps(payload) + "\n")
    sys.stdout.flush()


def _parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser()
    p.add_argument("--task", required=True)
    p.add_argument("--cdp-port", required=True, type=int)
    p.add_argument("--model", required=True)
    p.add_argument("--max-steps", required=True, type=int)
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = _parse_args(argv)
    try:
        # Imports happen inside the venv this script runs in, never in amaterasu's.
        from browser_use import Agent
        from browser_use.browser.session import BrowserSession
        from browser_use.llm import ChatOpenAI

        api_key = os.environ["DEEPSEEK_API_KEY"]
        llm = ChatOpenAI(model=args.model, api_key=api_key,
                         base_url="https://api.deepseek.com")

        # Attach to the Chrome amaterasu already launched and hardened — never
        # let browser-use spawn its own (that would bypass the egress proxy and
        # the WebRTC hardening amaterasu already applied).
        session = BrowserSession(cdp_url=f"http://127.0.0.1:{args.cdp_port}",
                                 is_local=False)

        step_count = {"n": 0}
        prev_tokens = {"input": 0, "output": 0}

        def _on_step(browser_state_summary, model_output, n_steps):
            step_count["n"] = n_steps
            in_tok = out_tok = 0
            try:
                usage = agent.token_cost_service.get_usage_tokens_for_model(
                    agent.llm.model)
                cum_in = int(getattr(usage, "prompt_tokens", 0) or 0)
                cum_out = int(getattr(usage, "completion_tokens", 0) or 0)
                in_tok = max(0, cum_in - prev_tokens["input"])
                out_tok = max(0, cum_out - prev_tokens["output"])
                prev_tokens["input"], prev_tokens["output"] = cum_in, cum_out
            except Exception:
                # Token accounting is best-effort telemetry, never load-bearing:
                # a shape mismatch on an untested internal reports 0 tokens for
                # this step rather than aborting the run.
                pass
            _emit({"event": "step", "n": n_steps,
                  "input_tokens": in_tok, "output_tokens": out_tok})

        agent = Agent(task=args.task, llm=llm, browser_session=session,
                      register_new_step_callback=_on_step)

        agent.run_sync(max_steps=args.max_steps)
        _emit({"event": "done", "status": "completed", "why": ""})
        return 0
    except Exception as exc:
        # A stall is a normal, informative outcome for the wrapper — never let an
        # exception here turn into a bare non-zero exit the wrapper can't explain.
        _emit({"event": "done", "status": "stalled", "why": repr(exc)[:500]})
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
