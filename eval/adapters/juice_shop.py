"""Juice Shop — adapter #1. Reproduces the exact closures that lived in
`run_eval.main()` before the registry refactor, so a juice-shop run is
byte-for-byte unchanged. The shared helpers (`_http_json`, `_compose_env`,
`_reset_until_zero`, `_kill_orphan_agents`, `_seed_auth_contexts`) stay in
`run_eval`; this module imports them. `run_eval` imports this module only
lazily (inside `main()` / `_build_argparser()`), so there is no import cycle.
"""
from __future__ import annotations

import subprocess
import time
from pathlib import Path

from amaterasu.eval import run_eval as _re
from amaterasu.eval.adapters.base import BenchmarkAdapter

_EVAL = Path(__file__).resolve().parents[1]        # eval/
_COMPOSE = _EVAL / "targets" / "docker-compose.yml"
_DEFAULT_BASE = "http://localhost:3000"


def _up(base: str) -> None:
    subprocess.run(["docker", "compose", "-f", str(_COMPOSE), "up", "-d"],
                   check=True, env=_re._compose_env(base))


def _wait_healthy(base: str) -> None:
    for _ in range(60):
        try:
            _re._http_json(f"{base}/rest/admin/application-version")
            return
        except Exception:
            time.sleep(2)
    raise RuntimeError("Juice Shop did not become healthy")


def _compose(base: str, *args: str) -> None:
    subprocess.run(["docker", "compose", "-f", str(_COMPOSE), *args],
                   check=True, env=_re._compose_env(base))


def _reset(base: str, *, reap, fetch_solved) -> None:
    _re._reset_until_zero(
        reap=reap,
        soft=lambda: (_compose(base, "down"), _compose(base, "up", "-d")),
        hard=lambda: (_compose(base, "down", "-v"), _compose(base, "up", "-d")),
        wait=lambda: _wait_healthy(base),
        fetch_solved=fetch_solved)


def _seed(workdir: Path, base: str) -> list:
    return _re._seed_auth_contexts(workdir, base)


def _make_fetch_challenges(base: str, workdir: Path):
    return lambda: _re._http_json(f"{base}/api/Challenges")["data"]


ADAPTER = BenchmarkAdapter(
    name="juice-shop",
    spec_path=_EVAL / "specs" / "juice-shop",
    scope_file=_EVAL / "scope" / "juice-shop",
    source_clone=_EVAL / "targets" / "juice-shop",
    default_base=_DEFAULT_BASE,
    up=_up,
    wait_healthy=_wait_healthy,
    reset=_reset,
    seed_auth=_seed,
    make_fetch_challenges=_make_fetch_challenges,
)
