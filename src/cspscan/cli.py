"""Command line interface.

Exit codes: 0 = ok, 1 = findings at or above --fail-on, 2 = could not scan.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .checks import run_checks
from .models import Finding, Severity
from .report import build_summary, to_html, to_json


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cspscan",
        description="Scan an AWS account for common security misconfigurations (read-only).",
    )
    parser.add_argument("--profile", help="AWS profile name (default: standard credential chain)")
    parser.add_argument("--region", help="Region for regional checks like EC2 (default: from config)")
    parser.add_argument(
        "--format",
        choices=["json", "html", "both", "none"],
        default="both",
        help="Report file format to write (default: both)",
    )
    parser.add_argument("--output-dir", default="reports", help="Where to write reports (default: ./reports)")
    parser.add_argument(
        "--fail-on",
        default="high",
        help="Exit with code 1 if any finding is at or above this severity: "
        "low, medium, high, critical (default: high)",
    )
    parser.add_argument("--version", action="version", version=f"cspscan {__version__}")
    return parser


def _print_console(findings: list[Finding], summary: dict) -> None:
    print(f"\nSecurity score: {summary['score']}/100 (grade {summary['grade']})")
    print("Findings: " + ", ".join(f"{k.lower()}={v}" for k, v in summary["counts"].items()))
    for f in findings:
        print(f"  [{f.severity.name:<8}] {f.check_id}  {f.resource}\n             {f.title}")


def write_reports(findings: list[Finding], fmt: str, out_dir: str, meta: dict) -> list[Path]:
    if fmt == "none":
        return []
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    if fmt in ("json", "both"):
        path = out / "report.json"
        path.write_text(to_json(findings, meta), encoding="utf-8")
        written.append(path)
    if fmt in ("html", "both"):
        path = out / "report.html"
        path.write_text(to_html(findings, meta), encoding="utf-8")
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        threshold = Severity.parse(args.fail_on)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Imported here so `--help` and `--version` work even if boto3 isn't installed.
    try:
        from botocore.exceptions import BotoCoreError, ClientError

        from .collectors import collect_all
    except ImportError:
        print("error: boto3 is required. Install it with: pip install boto3", file=sys.stderr)
        return 2

    try:
        inventory, warnings = collect_all(profile=args.profile, region=args.region)
    except (BotoCoreError, ClientError) as exc:
        print(f"error: could not scan AWS account: {exc}", file=sys.stderr)
        return 2

    for warning in warnings:
        print(f"warning: {warning}", file=sys.stderr)

    findings = run_checks(inventory)
    meta = {"profile": args.profile or "default", "region": args.region or "default"}
    summary = build_summary(findings, meta)
    _print_console(findings, summary)

    for path in write_reports(findings, args.format, args.output_dir, meta):
        print(f"Wrote {path}")

    return 1 if any(f.severity >= threshold for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
