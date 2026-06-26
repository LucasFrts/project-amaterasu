#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND_DIR="$SCRIPT_DIR/backend"
IMPORT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

cd "$BACKEND_DIR"
PYTHONPATH="$IMPORT_ROOT" exec uvicorn main:app --reload --port 8000
