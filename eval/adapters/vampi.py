"""VAmPI adapter — the API-authz measurement axis (BOLA / mass-assignment / BFLA /
SQLi / enum) Juice Shop under-measures. Prebuilt image (pinned by digest in
targets/vampi/docker-compose.yml), reset by `GET /createdb`.

The solved-map comes from the behavioral oracle (eval/oracle_vampi.py), which reads
the pipeline's confirmed findings — so, unlike juice-shop's target-side `/api/Challenges`,
the dirty-check must see EMPTY pipeline state. `reset` therefore wipes the agent
workdir before /createdb (same wipe the pipeline does at run start).

Seeding limitation (first integration): `seed_auth` only registers two users over
HTTP so the cross-account vulns EXIST; it does not build full AuthContexts (no
VAMPI_LOGIN login-flow descriptor yet), so auth_hunt runs unauthenticated and
bola/unauthorized-password-change may not confirm. Unauth vulns (excessive-data,
mass-assignment, sqli, user-enum) are unaffected. Follow-up: a VAMPI_LOGIN descriptor
for login_mod.seed_sessions, like juiceshop_auth's, to seed real JWT sessions.
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

from amaterasu.eval import oracle_vampi, run_eval as _re
from amaterasu.eval.adapters.base import BenchmarkAdapter

_EVAL = Path(__file__).resolve().parents[1]                       # eval/
_REPO = Path(__file__).resolve().parents[2]                       # repo root
_COMPOSE = _EVAL / "targets" / "vampi" / "docker-compose.yml"
_WORKDIR = _REPO / "targets" / "localhost"
_DEFAULT_BASE = "http://localhost:5000"


def _env(base: str) -> dict:
    env = dict(os.environ)
    env["VAMPI_PORT"] = str(urlsplit(base).port or 5000)
    return env


def _get(url: str, *, method="GET"):
    req = urllib.request.Request(url, method=method)
    with urllib.request.urlopen(req, timeout=8) as r:
        return r.status, r.read().decode("utf-8", "replace")


def _up(base: str) -> None:
    subprocess.run(["docker", "compose", "-f", str(_COMPOSE), "up", "-d"],
                   check=True, env=_env(base))


def _wait_healthy(base: str) -> None:
    for _ in range(60):
        try:
            s, b = _get(f"{base}/")
            if s == 200 and "VAmPI" in b:
                return
        except Exception:
            pass
        time.sleep(2)
    raise RuntimeError("VAmPI did not become healthy")


def _createdb(base: str) -> None:
    _get(f"{base}/createdb")


def _reset(base: str, *, reap, fetch_solved) -> None:
    # The oracle is pipeline-state-based, so the dirty-check must see empty state:
    # wipe the agent workdir (the same wipe the pipeline does at run start) BEFORE
    # /createdb. soft = wipe+createdb; hard = recreate the container too.
    def _soft():
        _re._reset_agent_workdir(_WORKDIR)
        _createdb(base)

    def _hard():
        subprocess.run(["docker", "compose", "-f", str(_COMPOSE), "down", "-v"],
                       check=True, env=_env(base))
        _up(base)
        _wait_healthy(base)
        _re._reset_agent_workdir(_WORKDIR)
        _createdb(base)

    _re._reset_until_zero(reap=reap, soft=_soft, hard=_hard,
                          wait=lambda: _wait_healthy(base), fetch_solved=fetch_solved)


def _seed(workdir: Path, base: str) -> list:
    # Minimal: ensure two non-admin users exist so cross-account vulns are present.
    # (Full AuthContext seeding is a follow-up — see module docstring.)
    for u, p in (("eval_a", "evalPassw0rd!A"), ("eval_b", "evalPassw0rd!B")):
        body = json.dumps({"username": u, "password": p, "email": f"{u}@eval.test"}).encode()
        req = urllib.request.Request(f"{base}/users/v1/register", data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=8).read()
        except Exception:
            pass          # already-registered / transient — the run can still proceed
    return []


def _read_state(workdir: Path) -> dict:
    p = Path(workdir) / "localhost" / "state.json"
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def _make_fetch_challenges(base: str, workdir: Path):
    return lambda: oracle_vampi.probe_solved(_read_state(workdir), base=base)


ADAPTER = BenchmarkAdapter(
    name="vampi",
    spec_path=_EVAL / "specs" / "vampi",
    scope_file=_EVAL / "scope" / "vampi",
    source_clone=_EVAL / "targets" / "vampi-src",    # no local source clone (black-box)
    default_base=_DEFAULT_BASE,
    up=_up,
    wait_healthy=_wait_healthy,
    reset=_reset,
    seed_auth=_seed,
    make_fetch_challenges=_make_fetch_challenges,
    samples_during_run=False,
)
