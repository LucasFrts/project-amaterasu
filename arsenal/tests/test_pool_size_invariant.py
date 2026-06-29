"""POOL_SIZE must equal the number of egress-N services in docker-compose.yml.
CLAUDE.md states this invariant; this guard makes the drift fail loudly."""
import re
from pathlib import Path

from amaterasu.arsenal.egress.config import POOL_SIZE

_COMPOSE = Path(__file__).resolve().parents[1] / "docker" / "docker-compose.yml"


def test_pool_size_matches_egress_service_count():
    text = _COMPOSE.read_text()
    # service keys are 2-space-indented under `services:`; match `  egress-<n>:`
    services = set(re.findall(r"^\s{2}(egress-\d+):", text, flags=re.MULTILINE))
    assert services, "no egress-N services found in docker-compose.yml"
    assert len(services) == POOL_SIZE, (
        f"POOL_SIZE={POOL_SIZE} but compose has {len(services)} egress services "
        f"({sorted(services)}) — keep them in sync (CLAUDE.md invariant)")
