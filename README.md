# vuln-report-checker

A defensive validator and scorer for vulnerability disclosure reports —
for defenders and junior bug-bounty reporters. It turns a loose list of
vulnerability ideas into a **checkable quality gate**: a report only
passes when it is complete, reproducible, and proves it was authorized
and in scope.

> **Credit / inspiration:** Inspired by
> [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter)
> by elementalsouls / Sachin Sharma — a Claude Code skill bundle for bug
> hunting and external red-team work, with 85 skills and 681
> disclosed-report patterns across 24 core vulnerability classes.
> Original idea by Sachin Sharma. This is an **independent, defensive
> re-implementation** by Marcelo Sampaio — no code or report text was
> copied from Claude-BugHunter.

## What it does

- **Validates completeness** — title, vulnerability class, affected
  asset, steps to reproduce, impact, evidence, remediation and scope
  are all required.
- **Fails closed on authorization** — a report without a checkable
  authorization proof (program name + policy URL / ticket / ID / date)
  is rejected. Phrases like "without permission" are hard failures.
- **Checks scope against an allowlist** — only authorized targets are
  allowed. Anything outside the allowlist is flagged and **never
  tested**. This tool has no network code at all: it only reads the
  report file.
- **Scores report quality 0–100** with per-section feedback, so junior
  reporters learn exactly what to improve instead of getting a list of
  patterns.
- **Generates a clean Markdown template** for a disclosure report.
- **24 built-in vulnerability classes** (XSS, SQLi, SSRF, IDOR, …),
  each with a CWE reference.

## What it does NOT do

No scanning, no exploitation, no payloads, no requests to any target.
If you want to test something, do it only inside an authorized bug
bounty / VDP program, on in-scope assets, through the program's
official channel.

## Install

Requires Python 3.10+, no dependencies (stdlib only).

```bash
git clone https://github.com/Sampaio12/vuln-report-checker.git
cd vuln-report-checker
python -m unittest discover -s tests -v
```

## Usage

```bash
# Validate a report (exit 0 = valid, 1 = invalid, 2 = error)
python -m report_checker validate examples/good_report.json --allowlist examples/allowlist.txt

# Score a report 0-100 with per-section feedback
python -m report_checker score examples/good_report.json --allowlist examples/allowlist.txt

# Print a blank Markdown template (or write it with -o report.md)
python -m report_checker template

# List the 24 vulnerability classes
python -m report_checker classes

# Run the demo (good vs bad report)
python -m report_checker demo
```

`--json` prints machine-readable output for `validate` and `score`.

## Report format

A report is a JSON object:

```json
{
  "title": "Stored XSS in the comment field of https://example.com/blog",
  "vulnerability_class": "xss",
  "affected_asset": "https://example.com/blog",
  "steps_to_reproduce": ["1. ...", "2. ...", "3. ..."],
  "impact": "Any visitor who views a poisoned comment ...",
  "evidence": ["Screenshot: ...", "HTTP excerpt: ..."],
  "remediation": "Encode all user-supplied output ...",
  "scope": "Bug bounty program 'Example VDP' at https://example.com/security — authorized testing on *.example.com, program ID VDP-2026-014, tested 2026-12-05."
}
```

See `examples/good_report.json` (passes) and
`examples/bad_report.json` (fails on purpose).

## Allowlist

One target per line, `#` for comments (see
`examples/allowlist.txt`). Add a target **only** with written
authorization. Without an allowlist, scope cannot be confirmed and a
warning is emitted.

## Scoring

| Section | Weight |
|---|---|
| Steps to reproduce | 25 |
| Impact | 20 |
| Evidence | 15 |
| Affected asset | 10 |
| Remediation | 10 |
| Scope / authorization | 10 |
| Title | 5 |
| Vulnerability class | 5 |

Grades: A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, F < 40. A report that fails
validation is **capped at 49**, so it can never look "good".

## Project layout

```text
report_checker/   cli.py, validator.py, scoring.py, classes.py, template.py
examples/         good_report.json, bad_report.json, allowlist.txt, demo.py
tests/            test_report_checker.py
```

## What was improved vs the original concept

- **From patterns to a gate:** 681 loose report patterns become a
  checkable validator — a report either passes or it doesn't.
- **Authorization first:** scope/authorization is a hard, fail-closed
  requirement, not an afterthought.
- **Scope allowlist:** out-of-scope targets are flagged, never tested
  (and this tool cannot test anything — it is offline by design).
- **Concrete feedback:** a 0–100 score with per-section guidance for
  junior reporters, instead of just examples to imitate.
- **Stdlib only, offline:** no dependencies, no network, no secrets.

## Contributing / Security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

MIT — see [LICENSE](LICENSE). The original Claude-BugHunter is also
MIT licensed.
