"""Make `import amaterasu` resolve when pytest runs from INSIDE this repo.

This repo IS the `amaterasu` package, so `import amaterasu` needs the repo's
PARENT directory on sys.path. We add it relative to this file (never a hardcoded
absolute path), so it works for any clone regardless of where it lives — the only
requirement is that the checkout directory is named `amaterasu` (see CLAUDE.md
"Package Rooting"). This removes the need for a `PYTHONPATH=<parent>` prefix.

A git worktree breaks that literal-name requirement: its directory is named
after the worktree, not `amaterasu`, and sibling worktrees can share a parent
whose only `amaterasu`-named entry is a symlink to a DIFFERENT worktree — so
plain parent-insertion would silently import the wrong worktree's code (or
whatever `amaterasu` a stray global editable install happens to point at,
which takes priority over sys.path since it's a meta-path finder). When this
file's own directory isn't named `amaterasu`, register THIS directory as the
`amaterasu` module directly instead, purging any `amaterasu.*` modules an
earlier import in the same process may have cached under a different
identity first (the split-brain risk a naive override would otherwise
create).
"""
import sys
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_PARENT = str(_THIS_DIR.parent)

if _THIS_DIR.name == "amaterasu":
    if _PARENT not in sys.path:
        sys.path.insert(0, _PARENT)
else:
    for _name in list(sys.modules):
        if _name == "amaterasu" or _name.startswith("amaterasu."):
            del sys.modules[_name]
    import importlib.util

    _spec = importlib.util.spec_from_file_location(
        "amaterasu", _THIS_DIR / "__init__.py",
        submodule_search_locations=[str(_THIS_DIR)])
    _module = importlib.util.module_from_spec(_spec)
    sys.modules["amaterasu"] = _module
    _spec.loader.exec_module(_module)
