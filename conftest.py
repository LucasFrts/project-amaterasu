"""Make `import amaterasu` resolve when pytest runs from INSIDE this repo.

This repo IS the `amaterasu` package, so `import amaterasu` needs the repo's
PARENT directory on sys.path. We add it relative to this file (never a hardcoded
absolute path), so it works for any clone regardless of where it lives — the only
requirement is that the checkout directory is named `amaterasu` (see CLAUDE.md
"Package Rooting"). This removes the need for a `PYTHONPATH=<parent>` prefix.
"""
import sys
from pathlib import Path

_PARENT = str(Path(__file__).resolve().parent.parent)
if _PARENT not in sys.path:
    sys.path.insert(0, _PARENT)
