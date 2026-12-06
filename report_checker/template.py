"""Markdown report template generator (original wording)."""

from __future__ import annotations

from .classes import list_classes

TEMPLATE = """# Vulnerability Disclosure Report

> Fill in every section. A report missing scope/authorization,
> steps, impact or evidence will be rejected (fail-closed).

## Title

<!-- One line: vulnerability + asset, e.g. "Stored XSS in the comment field of https://example.com" -->


## Vulnerability class

<!-- Pick exactly one of the 24 classes below: -->


## Affected asset

<!-- Full URL / host / app version. Must be on the program allowlist. -->


## Scope and authorization

<!-- Program name, policy URL, ticket/ID or date that proves you were
authorized to test this target. Do NOT test anything outside scope. -->


## Steps to reproduce

1.
2.
3.

<!-- Numbered, concrete steps a stranger can follow. Include
request/response excerpts where useful. -->

## Impact

<!-- Who is affected, what an attacker could do, and why it matters.
Be specific: data, users, money, trust. -->

## Evidence

- <!-- screenshot / log excerpt / request-response / video link -->

## Remediation

<!-- A concrete fix: e.g. parameterised queries, output encoding,
anti-CSRF token, allowlist validation. -->

## Severity (reporter suggestion)

<!-- Low / Medium / High / Critical — with one sentence of reasoning.
The triage team makes the final call. -->

## Reporter

- Name:
- Contact:
- Date:
"""


def render_template() -> str:
    """Return the blank template plus the 24-class reference list."""
    classes = "\n".join(
        f"- `{c['slug']}` — {c['name']} ({c['cwe']})" for c in list_classes()
    )
    return TEMPLATE + "\n## Vulnerability classes (24)\n\n" + classes + "\n"


def report_to_markdown(report: dict, score: dict | None = None) -> str:
    """Render a filled report dict as clean Markdown."""
    def steps_md(value):
        if isinstance(value, list):
            return "\n".join(f"{i}. {s}" for i, s in enumerate(value, 1))
        return str(value or "")

    def evidence_md(value):
        if isinstance(value, list):
            return "\n".join(f"- {item}" for item in value)
        return f"- {value}" if value else "- (none)"

    scope = report.get("scope")
    scope_text = scope if isinstance(scope, str) else str(scope or "")
    header = ""
    if score is not None:
        header = f"\n> Quality score: **{score['total']}/100** — {score['grade']}\n"
    return f"""# {report.get('title', '(untitled)')}{header}
## Vulnerability class

{report.get('vulnerability_class', '')}

## Affected asset

{report.get('affected_asset', '')}

## Scope and authorization

{scope_text}

## Steps to reproduce

{steps_md(report.get('steps_to_reproduce'))}

## Impact

{report.get('impact', '')}

## Evidence

{evidence_md(report.get('evidence'))}

## Remediation

{report.get('remediation', '')}
"""
