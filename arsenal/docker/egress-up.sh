#!/usr/bin/env bash
# Canonical egress bring-up. Run this instead of a bare `docker compose up` — it
# fixes the two things a bare compose call gets wrong:
#   1. refreshes the VPNGate pool (.ovpn + haproxy.cfg) the compose file mounts;
#      without it, compose fails to mount non-existent relay files.
#   2. points compose at the repo-root .env (compose otherwise reads .env from
#      its OWN dir, so PROTONVPN_WIREGUARD_PRIVATE_KEY never reaches the
#      proton-egress container).
# After it's up, run the leak test in docs/egress-bringup.md §4 BEFORE hunting.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"   # the amaterasu repo (package dir)
IMPORT_ROOT="$(cd "$REPO_ROOT/.." && pwd)"     # parent = python import root + compose /workspace mount
ENV_FILE="$REPO_ROOT/.env"
COMPOSE="$SCRIPT_DIR/docker-compose.yml"

if [ ! -f "$ENV_FILE" ]; then
    echo "ERROR: $ENV_FILE not found. cp $REPO_ROOT/.env.example $ENV_FILE and fill it in." >&2
    exit 1
fi
if ! grep -qE '^PROTONVPN_WIREGUARD_PRIVATE_KEY=.{40,}' "$ENV_FILE"; then
    echo "WARNING: PROTONVPN_WIREGUARD_PRIVATE_KEY in $ENV_FILE looks unset/short" >&2
    echo "  (a real WireGuard key is ~44 chars). The proxy tier will still work;" >&2
    echo "  the --egress direct tier + raw-SYN scanner will fail-closed until set." >&2
fi

echo ">> refreshing VPNGate pool + haproxy.cfg"
PYTHONPATH="$IMPORT_ROOT" python3 -m amaterasu.arsenal.egress.build_pool

echo ">> bringing up egress mesh"
AMATERASU_DIR="$IMPORT_ROOT" docker compose --env-file "$ENV_FILE" -f "$COMPOSE" up -d "$@"

cat <<EOF

egress mesh starting. Wait for healthy:
    docker compose -f "$COMPOSE" ps
Then LEAK TEST before hunting (host runs no VPN — this layer is the only cover):
    see docs/egress-bringup.md §4   (the bypass check MUST fail-closed)
EOF
