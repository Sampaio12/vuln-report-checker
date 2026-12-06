"""Command-line interface for vuln-report-checker.

Usage:
    python -m report_checker validate report.json [--allowlist allow.txt]
    python -m report_checker score report.json [--allowlist allow.txt]
    python -m report_checker template [--output report.md]
    python -m report_checker demo
    python -m report_checker classes

This tool only reads report documents. It never contacts, scans or
tests any target.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .classes import list_classes
from .scoring import score_report
from .template import render_template, report_to_markdown
from .validator import load_allowlist, load_report, validate

EXIT_OK = 0
EXIT_INVALID = 1
EXIT_ERROR = 2


def _print_result(result: dict, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    status = "VALID" if result["valid"] else "INVALID"
    print(f"Result: {status}")
    for err in result["errors"]:
        print(f"  [ERROR] {err}")
    for warn in result["warnings"]:
        print(f"  [WARN] {warn}")
    if result["valid"] and not result["warnings"]:
        print("  All required sections are present and scope is confirmed.")


def _print_score(result: dict, as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return
    print(f"Score: {result['total']}/100 — {result['grade']}")
    if result["capped"]:
        print("  (capped at 49 because validation failed — fix the errors first)")
    for field, sec in result["sections"].items():
        print(f"  {field:22s} {sec['points']:>2}/{sec['max']:<2}  {sec['feedback']}")
    for err in result["errors"]:
        print(f"  [ERROR] {err}")
    for warn in result["warnings"]:
        print(f"  [WARN] {warn}")


def cmd_validate(args) -> int:
    try:
        report = load_report(args.report)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    allowlist = load_allowlist(args.allowlist)
    result = validate(report, allowlist=allowlist)
    _print_result(result, as_json=args.json)
    return EXIT_OK if result["valid"] else EXIT_INVALID


def cmd_score(args) -> int:
    try:
        report = load_report(args.report)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    allowlist = load_allowlist(args.allowlist)
    result = score_report(report, allowlist=allowlist)
    _print_score(result, as_json=args.json)
    return EXIT_OK if result["valid"] else EXIT_INVALID


def cmd_template(args) -> int:
    text = render_template()
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Template written to {args.output}")
    else:
        print(text)
    return EXIT_OK


def cmd_classes(_args) -> int:
    for c in list_classes():
        print(f"{c['slug']:28s} {c['name']} ({c['cwe']})")
    print(f"\nTotal: {len(list_classes())} classes")
    return EXIT_OK


def cmd_demo(_args) -> int:
    from examples.demo import main as demo_main
    return demo_main()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vuln-report-checker",
        description="Validate and score vulnerability disclosure reports (defensive, offline).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("validate", help="Validate a JSON report (fail-closed).")
    p.add_argument("report", help="Path to a JSON report file.")
    p.add_argument("--allowlist", help="Path to an allowlist file (one target per line).")
    p.add_argument("--json", action="store_true", help="Print the result as JSON.")
    p.set_defaults(func=cmd_validate)

    p = sub.add_parser("score", help="Score a JSON report 0-100 with per-section feedback.")
    p.add_argument("report", help="Path to a JSON report file.")
    p.add_argument("--allowlist", help="Path to an allowlist file (one target per line).")
    p.add_argument("--json", action="store_true", help="Print the result as JSON.")
    p.set_defaults(func=cmd_score)

    p = sub.add_parser("template", help="Print (or write) a blank Markdown report template.")
    p.add_argument("--output", "-o", help="Write the template to this file.")
    p.set_defaults(func=cmd_template)

    p = sub.add_parser("classes", help="List the 24 built-in vulnerability classes.")
    p.set_defaults(func=cmd_classes)

    p = sub.add_parser("demo", help="Run the built-in demo (good vs bad report).")
    p.set_defaults(func=cmd_demo)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
