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


# ---------------------------------------------------------------------------
# Test-suite embedding guard.
#
# The real `BAAI/bge-small-en-v1.5` load (rag/embed.py) does two things that
# hang or OOM the suite on CI / a contended box:
#   1. a live Hugging Face Hub check on every load -> an ssl recv that hangs
#      for the whole per-test timeout when egress is blocked or slow;
#   2. it grabs CUDA by default -> CUDA-OOM when other embedders hold the GPU.
# No test needs real embeddings (every memory/rag test injects a fake), but the
# guard is per-test and leaky: any unguarded non-mock path that reaches a
# default `Embedder().encode()` (strategist recall, orchestrator memory,
# store.py's lazy default) loads the real model. This replaces the model class
# with a deterministic stand-in for every non-`slow` test, so no real load,
# network, or GPU use can creep back in.
# ---------------------------------------------------------------------------
import os as _os

# belt-and-suspenders: even if something bypasses the patch below, no hub call.
_os.environ.setdefault("HF_HUB_OFFLINE", "1")
_os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

import pytest as _pytest


class _FakeSentenceTransformer:
    """Deterministic stand-in for sentence_transformers.SentenceTransformer.

    Returns stable vectors at the REAL bge-small width (384) with no network and
    no GPU. The width must match the persisted ChromaDB index: a test that
    queries the real index with a mismatched width fails with a dimension error.
    """

    _DIM = 384

    def __init__(self, *args, **kwargs):
        pass

    def encode(self, texts, normalize_embeddings=True, batch_size=64, **kwargs):
        rows = []
        for t in texts:
            # stable per-string (no PYTHONHASHSEED dependence), no network
            b = (str(t) or "x").encode("utf-8", "ignore")
            rows.append([float((sum(b[i::self._DIM]) % 97)) for i in range(self._DIM)])
        return rows


@_pytest.fixture(autouse=True)
def _no_real_embedding_model(request, monkeypatch):
    """Swap the real embedding model out for every non-`slow` test."""
    if request.node.get_closest_marker("slow"):
        return  # a slow/integration test may genuinely want the real model
    try:
        import amaterasu.rag.embed as _embed_mod
    except Exception:
        return  # rag deps not importable in this environment -> nothing to guard
    monkeypatch.setattr(
        _embed_mod, "SentenceTransformer", _FakeSentenceTransformer, raising=False)


# ---------------------------------------------------------------------------
# Test-suite real-DeepSeek-spend guard.
#
# Unlike the embedding model above, every DeepSeekProvider/HybridProvider/
# OllamaProvider test already disciplines itself to inject a fake `client=`
# (audited 2026-10-21: zero leaks found across agent/tests, eval/tests) — but
# that discipline had NO backstop, the same shape of gap the embedding guard
# closes above. `_build_client()` (agent/deepseek/provider.py) is the ONLY
# place that constructs a real, billable OpenAI-compatible client; nothing
# legitimate in a non-`slow` test should ever reach it. Rather than silently
# substituting a fake (which could mask a real leak), this guard makes the
# leak FAIL LOUD: a test that reaches `_build_client()` without a `slow`
# marker gets a RuntimeError naming exactly what to fix, not a real API call.
# ---------------------------------------------------------------------------
class _RealDeepSeekClientBuiltInTest(RuntimeError):
    pass


def _raise_real_deepseek_client_guard():
    raise _RealDeepSeekClientBuiltInTest(
        "A test tried to build a REAL DeepSeek client (agent/deepseek/provider.py's "
        "_build_client()) without a @pytest.mark.slow marker. This guard exists "
        "because the test suite runs dozens of times per session and a leaked real "
        "call here is real, repeated money spend, not just a hang/OOM risk. Inject "
        "a fake `client=` into DeepSeekProvider/HybridProvider/OllamaProvider "
        "instead, or mark this test `slow` if it genuinely needs the real API.")


@_pytest.fixture(autouse=True)
def _no_real_deepseek_client(request, monkeypatch):
    """Make a real DeepSeekProvider client construction a loud test failure,
    not a silent billable API call, for every non-`slow` test."""
    if request.node.get_closest_marker("slow"):
        return  # a slow/integration test may genuinely want the real client
    if request.node.get_closest_marker("builds_client"):
        # A test OF `_build_client()` itself (it fakes `openai.OpenAI` and
        # asserts on the kwargs the builder passes). Replacing the function
        # under test with a raise made those tests fail on the guard instead
        # of on their own assertion -- a false positive, since a faked
        # `openai.OpenAI` cannot spend anything. The marker is the narrow
        # opt-out: only the builder's own tests carry it.
        return
    try:
        import amaterasu.agent.deepseek.provider as _ds_provider_mod
    except Exception:
        return  # deepseek provider module not importable -> nothing to guard
    monkeypatch.setattr(
        _ds_provider_mod, "_build_client", _raise_real_deepseek_client_guard,
        raising=False)
