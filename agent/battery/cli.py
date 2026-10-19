"""Standalone battery CLI — run the deterministic exploit battery against one
host with no orchestrator, no LLM by default.

    python3 -m amaterasu.agent.battery <host> --scope <dir> \
        [--egress proxy|direct|off] [--forge on|off] [--template-root P] \
        [--json OUT] [--mock]

Sends only through a scope-gated, egress-routed send_fn (same plumbing as
`replay`); a refused (bare-IP) send is reported, never retried bare.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import report
from .assemble import assemble
from .executor import run


def _scope_lines(scope: str) -> list[str]:
    p = Path(scope)
    if p.is_dir():
        p = p / "program.txt"
    if not p.exists():
        return []
    return [ln.strip() for ln in p.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.startswith("#")]


def _in_scope(scope: str) -> list[str]:
    return [ln for ln in _scope_lines(scope) if not ln.startswith("!")]


def _default_send_fn(egress: str):
    # Lazy import: keep the standalone CLI importable without the egress stack
    # present (e.g. under test, where send_fn is injected).
    from amaterasu.agent import replay
    proxy = None if egress in ("off", "direct") else None  # proxy wiring owned by replay
    return replay.build_send_fn(proxy_url=proxy)


def _load_fingerprint(host: str) -> dict:
    # Best-effort: reuse a prior run's fingerprint if present; else empty.
    try:
        apex = host.split("://")[-1].split("/")[0]
        sj = Path("targets") / apex / apex / "state.json"
        if sj.exists():
            return (json.loads(sj.read_text()) or {}).get("fingerprint", {}) or {}
    except Exception:
        pass
    return {}


def main(argv: list[str] | None = None, *, send_fn=None, endpoints=None,
         fingerprint=None) -> int:
    ap = argparse.ArgumentParser(prog="amaterasu.agent.battery",
                                 description="Deterministic exploit battery (standalone)")
    ap.add_argument("host", help="target host (apex or host[:port], optional scheme)")
    ap.add_argument("--scope", required=True, help="program dir / file with in-scope patterns")
    ap.add_argument("--egress", default="proxy", choices=["proxy", "direct", "off"])
    ap.add_argument("--forge", default="off", choices=["on", "off"],
                    help="fill uncovered classes via payload_forge (needs a provider; off by default)")
    ap.add_argument("--template-root", default=None)
    ap.add_argument("--json", default=None, help="write results JSON here")
    ap.add_argument("--mock", action="store_true", help="offline stub send_fn")
    args = ap.parse_args(argv)

    in_scope = _in_scope(args.scope)
    fp = fingerprint if fingerprint is not None else _load_fingerprint(args.host)
    base = args.host if "://" in args.host else f"https://{args.host}"
    eps = endpoints if endpoints is not None else [
        {"method": "GET", "path": "/", "params": [], "url": base},
    ]

    if send_fn is None:
        if args.mock:
            def send_fn(method, url, headers, body):  # noqa: E306
                return {"status": 200, "headers": {}, "body": ""}
        else:
            send_fn = _default_send_fn(args.egress)

    template_root = Path(args.template_root) if args.template_root else None
    # Standalone stays seed-only (zero-LLM); --forge needs a provider the
    # orchestrator supplies — the integration phase wires forge_ctx.
    scenarios = assemble(host=args.host, fingerprint=fp, endpoints=eps,
                         suspected=[], in_scope=in_scope, forge_ctx=None,
                         template_root=template_root)
    results = run(scenarios, send_fn=send_fn, in_scope=in_scope)

    print(report.render(results))
    if args.json:
        Path(args.json).write_text(json.dumps(report.to_json(results), indent=2))
    return 0
