"""Command-line entrypoint for iam-rbac-auditor."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from .auditor import AuditConfig, audit_accounts, load_accounts
from .reporter import format_json, format_markdown, format_text
from .rules import SEVERITY_RANK, parse_iso_utc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="iam-rbac-auditor",
        description="Audit IAM/Active Directory exports for MFA gaps, stale accounts, SoD conflicts, and excess privilege.",
    )
    parser.add_argument("input_file", help="Path to IAM/AD account export JSON file.")
    parser.add_argument("--stale-days", type=int, default=90, help="Days of inactivity before flagging enabled accounts (default: 90).")
    parser.add_argument("--as-of", default=None, help="Optional ISO-8601 UTC timestamp for deterministic evaluation.")
    parser.add_argument("--format", choices=("text", "json", "markdown"), default="text", help="Output format.")
    parser.add_argument("--out", default=None, help="Optional output file path.")
    parser.add_argument(
        "--fail-on",
        choices=("none", "low", "medium", "high", "critical"),
        default="none",
        help="Exit non-zero (code 2) if any finding meets or exceeds this severity.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    ref_time = parse_iso_utc(args.as_of) if args.as_of else None
    cfg = AuditConfig(stale_days=args.stale_days, reference_time=ref_time)
    accounts = load_accounts(args.input_file)
    report = audit_accounts(accounts, cfg)

    formatters = {"text": format_text, "json": format_json, "markdown": format_markdown}
    rendered = formatters[args.format](report)

    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on != "none":
        threshold = SEVERITY_RANK[args.fail_on.upper()]
        if report.max_severity_rank() >= threshold:
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
