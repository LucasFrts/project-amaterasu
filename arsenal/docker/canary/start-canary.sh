#!/bin/sh
# Start the loopback canary fixture if it is not already listening. Idempotent:
# probe_tool may be called many times per run, and docker exec gets a fresh
# process each time. Never fails the caller -- a dead fixture surfaces as a
# probe_error verdict, which is the honest signal.
set -e
if ! curl -sf -o /dev/null http://127.0.0.1:9901/ 2>/dev/null; then
    nginx -c /etc/nginx/canary.conf 2>/dev/null || true
fi
exit 0
