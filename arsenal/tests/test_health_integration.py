"""Real docker, real canary fixture. Excluded from the default suite: it needs
the arsenal image built. Run it explicitly with -m slow."""
import shutil
import subprocess

import pytest

from amaterasu.arsenal.config import CONTAINER
from amaterasu.arsenal.registry import load_registry
from amaterasu.arsenal.runner import probe_all

pytestmark = pytest.mark.slow


def _container_up() -> bool:
    if not shutil.which("docker"):
        return False
    q = subprocess.run(["docker", "ps", "--filter", f"name={CONTAINER}",
                        "--format", "{{.Names}}"], capture_output=True, text=True)
    return CONTAINER in q.stdout.split()


@pytest.mark.skipif(not _container_up(), reason="arsenal container not running")
def test_every_declared_canary_passes_against_the_real_fixture():
    report = probe_all(load_registry(), egress="proxy")
    assert report.verdicts, "no tool declared a canary"
    assert report.ok, "\n".join(report.lines())
