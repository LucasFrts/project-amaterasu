"""The target-agnostic seam of the eval harness.

`eval/run_eval.py:run_benchmark()` is already parametrized by injected functions;
a `BenchmarkAdapter` just bundles the per-target pieces so `main()` can pick one by
name. Juice Shop is adapter #1 and the reference shape every new target copies.

Design note — the oracle is the one piece that never generalizes. Juice Shop
self-scores via `GET /api/Challenges`; a new target has no such API, so its
`make_fetch_challenges` returns a *behavioral oracle* closure that probes
out-of-band and emits the SAME `[{"name":..., "solved":...}]` shape `score_run`
already consumes. The black-box wall is preserved: the oracle never hands its
probes to the hunter.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Callable


@dataclass(frozen=True)
class BenchmarkAdapter:
    """Everything `main()` needs to run one benchmark target.

    Callable fields take only what they need (a loopback `base`, the agent
    `workdir`) so a target that stands up two containers (VAmPI's vuln/secure A/B)
    or reads a marker file (Vulhub) fits the same shape without widening it.
    """
    name: str
    #: dir of per-class manifest yamls, e.g. eval/specs/<name>
    spec_path: Path
    #: the scope FILE (loopback host list); run_benchmark gets scope_file.parent
    scope_file: Path
    #: local source checkout, for the black-box containment guard (may be absent
    #: on targets with no local source — the guard only runs on the black-box arm)
    source_clone: Path
    #: loopback base the harness polls, e.g. http://localhost:3000
    default_base: str
    #: up(base) -> None  — bring the target up (docker compose up, etc.)
    up: Callable[[str], None]
    #: wait_healthy(base) -> None  — block until the target answers, else raise
    wait_healthy: Callable[[str], None]
    #: reset(base, *, reap, fetch_solved) -> None  — PROVE 0 solved before a run
    reset: Callable[..., None]
    #: seed_auth(workdir, base) -> list[str]  — provision eval auth contexts
    seed_auth: Callable[[Path, str], list]
    #: make_fetch_challenges(base, workdir) -> (() -> list[dict])  — the solved-map
    #: source: an API call (juice-shop) or a behavioral-oracle closure (others)
    make_fetch_challenges: Callable[[str, Path], Callable[[], list]]
    #: may the harness SAMPLE fetch_challenges every 30s during the run? True only
    #: when the fetch is cheap+read-only (juice-shop's API). A behavioral oracle that
    #: MUTATES the target must stay False — it scores from the final fetch only, so
    #: it never injects exploit traffic into the hunt it is measuring.
    samples_during_run: bool = True
