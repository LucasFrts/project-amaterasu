"""Pytest configuration for dashboard backend tests."""
import sys
import types
from pathlib import Path

# This worktree IS the amaterasu package (has __init__.py at root).
# To make imports like "from amaterasu.dashboard..." work, we create
# a virtual 'amaterasu' module that points to this worktree.
worktree_root = Path(__file__).parent

# Create amaterasu module that points to worktree_root
amaterasu = types.ModuleType('amaterasu')
amaterasu.__path__ = [str(worktree_root)]
amaterasu.__file__ = str(worktree_root / '__init__.py')

# Add worktree contents to amaterasu namespace
import importlib.util
spec = importlib.util.spec_from_file_location("amaterasu", str(worktree_root / '__init__.py'))
if spec and spec.loader:
    spec.loader.exec_module(amaterasu)

sys.modules['amaterasu'] = amaterasu
