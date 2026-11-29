"""Benchmark target registry. `get(name)`/`names()` back the CLI `target` choices
and `main()`'s adapter selection. Register a new target by importing its module and
adding its `ADAPTER` here — the CLI choice and the harness wiring follow for free.
"""
from __future__ import annotations

from amaterasu.eval.adapters.base import BenchmarkAdapter
from amaterasu.eval.adapters import juice_shop as _juice_shop
from amaterasu.eval.adapters import vampi as _vampi
from amaterasu.eval.adapters import vulhub as _vulhub

REGISTRY: dict[str, BenchmarkAdapter] = {
    _juice_shop.ADAPTER.name: _juice_shop.ADAPTER,
    _vampi.ADAPTER.name: _vampi.ADAPTER,
    _vulhub.CVE_2021_41773.name: _vulhub.CVE_2021_41773,
}


def get(name: str) -> BenchmarkAdapter:
    try:
        return REGISTRY[name]
    except KeyError:
        raise KeyError(f"no benchmark adapter {name!r}; known: {names()}") from None


def names() -> list[str]:
    return list(REGISTRY)
