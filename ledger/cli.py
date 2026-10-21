"""Findings ledger CLI: add | update | list | stale.

    python3 -m amaterasu.ledger.cli add --id ... --program ... --apex ... \
        --vuln-class ... --finding-path ... [--severity ...] [--status ...]
    python3 -m amaterasu.ledger.cli update --id ... --status ... [--note ...]
    python3 -m amaterasu.ledger.cli list
    python3 -m amaterasu.ledger.cli stale --days N
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from amaterasu.ledger.store import (
    STATUSES,
    add_record,
    load_ledger,
    save_ledger,
    stale_records,
    update_status,
)

_DEFAULT_PATH = Path(__file__).parent / "ledger.json"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ledger")
    parser.add_argument("--path", default=str(_DEFAULT_PATH))
    sub = parser.add_subparsers(dest="command", required=True)

    add_p = sub.add_parser("add")
    add_p.add_argument("--id", required=True)
    add_p.add_argument("--program", required=True)
    add_p.add_argument("--apex", required=True)
    add_p.add_argument("--vuln-class", required=True, dest="vuln_class")
    add_p.add_argument("--finding-path", required=True, dest="finding_path")
    add_p.add_argument("--severity", default=None)
    add_p.add_argument("--status", default="confirmed", choices=STATUSES)

    update_p = sub.add_parser("update")
    update_p.add_argument("--id", required=True)
    update_p.add_argument("--status", required=True, choices=STATUSES)
    update_p.add_argument("--note", default=None)

    sub.add_parser("list")

    stale_p = sub.add_parser("stale")
    stale_p.add_argument("--days", type=int, required=True)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _build_parser()
    args = parser.parse_args(argv)
    path = Path(args.path)
    records = load_ledger(path)

    if args.command == "add":
        add_record(
            records,
            id=args.id,
            program=args.program,
            apex=args.apex,
            vuln_class_raw=args.vuln_class,
            finding_path=args.finding_path,
            severity=args.severity,
            status=args.status,
        )
        save_ledger(path, records)
    elif args.command == "update":
        update_status(records, args.id, args.status, note=args.note)
        save_ledger(path, records)
    elif args.command == "list":
        for r in records:
            print(f"{r['id']}\t{r['program']}\t{r['vuln_class']}\t{r['status']}")
    elif args.command == "stale":
        now = datetime.now(timezone.utc)
        for r in stale_records(records, days=args.days, now=now):
            last_at = datetime.fromisoformat(r["history"][-1]["at"])
            age_days = (now - last_at).days
            print(f"{r['id']}\t{r['program']}\t{r['vuln_class']}\t{age_days}d")


if __name__ == "__main__":
    main()
