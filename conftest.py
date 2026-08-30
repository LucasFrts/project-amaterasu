"""Make `import amaterasu` resolve when pytest runs from INSIDE this repo.

This repo IS the `amaterasu` package, so `import amaterasu` needs the repo's
PARENT directory on sys.path. We add it relative to this file (never a hardcoded
absolute path), so it works for any clone regardless of where it lives — the only
requirement is that the checkout directory is named `amaterasu` (see CLAUDE.md
"Package Rooting"). This removes the need for a `PYTHONPATH=<parent>` prefix.

In a worktree setup where this directory IS amaterasu but is not named "amaterasu":
we add this directory itself to sys.path BEFORE the parent, then override sys.modules
to point "amaterasu" to this directory.
"""
import sys
from pathlib import Path
import importlib.util

_THIS_DIR = Path(__file__).resolve().parent
_PARENT = _THIS_DIR.parent
_THIS_NAME = _THIS_DIR.name

# If this directory is the amaterasu package (has __init__.py), prefer it
if (_THIS_DIR / "__init__.py").exists() and _THIS_NAME != "amaterasu":
    # Add this directory to sys.path FIRST so its modules are found
    if str(_THIS_DIR) not in sys.path:
        sys.path.insert(0, str(_THIS_DIR))
    # Then add the parent for other imports
    if str(_PARENT) not in sys.path:
        sys.path.insert(0, str(_PARENT))
    # Force Python to use this directory's modules when "amaterasu" is imported
    spec = importlib.util.spec_from_file_location("amaterasu", _THIS_DIR / "__init__.py")
    if spec and spec.loader:
        amaterasu_module = importlib.util.module_from_spec(spec)
        sys.modules["amaterasu"] = amaterasu_module
        spec.loader.exec_module(amaterasu_module)
else:
    # Normal case: add parent to path
    if str(_PARENT) not in sys.path:
        sys.path.insert(0, str(_PARENT))
