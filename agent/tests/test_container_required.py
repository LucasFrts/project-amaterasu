"""A loopback target with egress off already runs every tool on the HOST
(runner.py switches the container to HOST_EXEC), so demanding the Kali arsenal
container before such a run blocks a run that provably never execs into it —
which is what aborted the eval with exit 3."""
from __future__ import annotations

from amaterasu.arsenal.runner import container_required


def test_loopback_with_egress_off_does_not_need_the_container():
    assert container_required("off", "http://localhost:3000") is False
    assert container_required("off", "http://127.0.0.1:3000") is False


def test_real_target_always_needs_the_container():
    assert container_required("off", "https://example.com") is True
    assert container_required("off", None) is True


def test_loopback_still_needs_it_when_egress_is_on():
    # egress != off means tools go through the container's proxy tiers, so the
    # container is load-bearing regardless of the target.
    assert container_required("proxy", "http://localhost:3000") is True
    assert container_required("direct", "http://localhost:3000") is True
