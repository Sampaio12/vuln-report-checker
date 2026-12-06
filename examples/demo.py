"""Demo: validate + score the good and bad example reports.

Run:  python examples/demo.py        (from the project root)
  or: python -m report_checker demo
Offline only — nothing is contacted or tested.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Allow running as a script from the project root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from report_checker import score_report, validate  # noqa: E402
from report_checker.validator import load_allowlist  # noqa: E402


def main() -> int:
    here = Path(__file__).resolve().parent
    allowlist = load_allowlist(here / "allowlist.txt")
    print("vuln-report-checker — demo")
    print(f"Allowlist: {allowlist}\n")
    for name in ("good_report.json", "bad_report.json"):
        report = json.loads((here / name).read_text(encoding="utf-8"))
        result = validate(report, allowlist=allowlist)
        score = score_report(report, allowlist=allowlist)
        print(f"== {name} ==")
        print(f"Valid: {result['valid']}   Score: {score['total']}/100 — {score['grade']}")
        for err in result["errors"]:
            print(f"  [ERROR] {err}")
        for warn in result["warnings"]:
            print(f"  [WARN] {warn}")
        for field, sec in score["sections"].items():
            print(f"  {field:22s} {sec['points']:>2}/{sec['max']:<2}")
        print()
    print("Demo done. The good report passes; the bad report fails fail-closed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
