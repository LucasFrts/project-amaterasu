"""Per-apex credential vault: the operator's own list of >=2 users (username +
password) for a target, seeding assisted session capture (SP1 §2.5). Plaintext,
operator-local, targets/-gitignored; never committed, logged, or reported."""
from __future__ import annotations

import json
from pathlib import Path

_USER_KEYS = ("label", "username", "password", "note")


def path(apex_dir: Path) -> Path:
    return Path(apex_dir) / "credentials.json"


def load(apex_dir: Path) -> dict:
    p = path(apex_dir)
    if not p.exists():
        return {"users": []}
    return normalize(json.loads(p.read_text(encoding="utf-8")))


def save(apex_dir: Path, store: dict) -> Path:
    d = Path(apex_dir)
    d.mkdir(parents=True, exist_ok=True)
    p = path(d)
    p.write_text(json.dumps(normalize(store), indent=2), encoding="utf-8")
    return p


def normalize(store: dict) -> dict:
    users = (store or {}).get("users")
    if not isinstance(users, list):
        users = []
    out = []
    for u in users:
        u = u or {}
        out.append({k: str(u.get(k, "") or "") for k in _USER_KEYS})
    res = {"users": out}
    login = (store or {}).get("login")
    if isinstance(login, dict):
        res["login"] = login   # optional Tier-1 login descriptor, passed through untouched
    return res


def login_descriptor(store: dict) -> dict | None:
    """The optional `login` block (agent/login.py Tier-1 descriptor), or None."""
    login = normalize(store).get("login")
    return login if isinstance(login, dict) and login else None


def pick(store: dict, label: str | None = None) -> dict | None:
    """The user dict whose label matches `label`; falls back to the first user when
    no label is given or none matches; None when there are no users at all."""
    users = normalize(store)["users"]
    if not users:
        return None
    if label:
        for u in users:
            if u["label"] == label:
                return u
    return users[0]


def validate(store: dict) -> list[str]:
    store = normalize(store)
    problems: list[str] = []
    users = store["users"]
    if len(users) < 2:
        problems.append("at least 2 users are required (user A + user B)")
    for i, u in enumerate(users):
        if not u["username"] or not u["password"]:
            problems.append(f"user {i} ({u['label'] or '?'}): username and password are required")
    return problems
