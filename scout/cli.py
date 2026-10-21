"""Scout CLI: rank | apexes | hypothesize.

    python3 -m amaterasu.scout.cli rank --programs privy acme [--ledger-path P]
    python3 -m amaterasu.scout.cli apexes privy
    python3 -m amaterasu.scout.cli hypothesize privy privy.io [--targets-dir P]
"""
from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.ledger.store import load_ledger
from amaterasu.rag.mcp_server import search_core
from amaterasu.scout.apex_list import list_apexes
from amaterasu.scout.h1_client import RealHackerOneClient
from amaterasu.scout.ranker import rank_programs
from amaterasu.scout.roles import broad_hypothesis, specific_hypothesis

_DEFAULT_LEDGER_PATH = Path(__file__).resolve().parents[1] / "ledger" / "ledger.json"
_DEFAULT_TARGETS_DIR = Path(__file__).resolve().parents[1] / "targets"


def _build_client():
    return RealHackerOneClient()


def _build_provider():
    from amaterasu.agent.provider import ClaudeCodeProvider
    return ClaudeCodeProvider()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scout")
    sub = parser.add_subparsers(dest="command", required=True)

    rank_p = sub.add_parser("rank")
    rank_p.add_argument("--programs", nargs="+", required=True)
    rank_p.add_argument("--ledger-path", default=str(_DEFAULT_LEDGER_PATH),
                         dest="ledger_path")

    apexes_p = sub.add_parser("apexes")
    apexes_p.add_argument("program")

    hyp_p = sub.add_parser("hypothesize")
    hyp_p.add_argument("program")
    hyp_p.add_argument("apex")
    hyp_p.add_argument("--targets-dir", default=str(_DEFAULT_TARGETS_DIR),
                        dest="targets_dir")

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "rank":
        ledger_records = load_ledger(Path(args.ledger_path))
        results = rank_programs(
            args.programs,
            client=_build_client(),
            ledger_records=ledger_records,
            rag_query_fn=search_core,
        )
        for r in results:
            print(f"{r['program']}\t{r['combined_score']:.3f}\t"
                  f"payout={r['payout_score']:.3f}\t"
                  f"under_scanned={r['under_scanned_score']:.3f}\t"
                  f"error={r['error']}")
    elif args.command == "apexes":
        for a in list_apexes(args.program, client=_build_client()):
            print(f"{a['identifier']}\t{a['asset_type']}\t{a['bounty_eligible']}")
    elif args.command == "hypothesize":
        provider = _build_provider()
        context: dict = {}
        broad = broad_hypothesis(args.program, provider=provider, context=context)
        specific = specific_hypothesis(args.program, provider=provider, context=context)
        apex_dir = Path(args.targets_dir) / args.apex
        apex_dir.mkdir(parents=True, exist_ok=True)
        out = {
            "program": args.program,
            "apex": args.apex,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "hypotheses": [asdict(h) for h in broad + specific],
        }
        (apex_dir / "hypothesis.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
