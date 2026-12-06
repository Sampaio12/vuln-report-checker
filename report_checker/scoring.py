"""Quality scoring for vulnerability disclosure reports (0-100).

Each section is scored independently so a junior reporter gets
concrete feedback instead of a single opaque number. Weights sum
to 100. A report that fails validation (fail-closed) still gets a
score, but it is capped at 49 so it can never look "good".
"""

from __future__ import annotations

from .validator import validate

# section -> (weight, feedback when weak)
WEIGHTS = {
    "title": 5,
    "vulnerability_class": 5,
    "affected_asset": 10,
    "steps_to_reproduce": 25,
    "impact": 20,
    "evidence": 15,
    "remediation": 10,
    "scope": 10,
}


def _section_score(field: str, report: dict, validation: dict) -> tuple[int, str]:
    """Return (points earned, feedback) for one section."""
    weight = WEIGHTS[field]
    status = validation["field_status"].get(field, "missing")
    value = report.get(field)

    if status == "missing":
        return 0, f"{field}: missing — add this section before submitting."
    if status == "weak":
        return weight // 2, f"{field}: present but too thin — expand it with specifics."

    # Full marks by default; small bonuses/penalties for depth.
    if field == "steps_to_reproduce":
        steps = value if isinstance(value, list) else str(value).splitlines()
        n = len([s for s in steps if str(s).strip()])
        if n >= 5:
            return weight, "steps_to_reproduce: clear, reproducible, 5+ steps. Excellent."
        return weight, "steps_to_reproduce: clear and reproducible."
    if field == "impact":
        text = str(value)
        if len(text) >= 200:
            return weight, "impact: thorough — who is affected and how is clear."
        return weight, "impact: adequate — consider adding affected users/data."
    if field == "evidence":
        items = value if isinstance(value, list) else [value]
        if len(items) >= 2:
            return weight, "evidence: multiple items (screenshots/logs/requests). Strong."
        return weight, "evidence: present — a second item would strengthen it."
    if field == "scope":
        return weight, "scope: authorization is stated with a checkable reference."
    return weight, f"{field}: complete."


def grade(total: int) -> str:
    if total >= 90:
        return "A — submission-ready"
    if total >= 75:
        return "B — good, minor fixes"
    if total >= 60:
        return "C — needs work"
    if total >= 40:
        return "D — incomplete"
    return "F — not submittable"


def score_report(report: dict, allowlist: list[str] | None = None) -> dict:
    """Score a report. Returns total, grade, per-section breakdown."""
    validation = validate(report, allowlist=allowlist)
    sections = {}
    total = 0
    for field in WEIGHTS:
        points, feedback = _section_score(field, report, validation)
        sections[field] = {"points": points, "max": WEIGHTS[field], "feedback": feedback}
        total += points
    capped = False
    if not validation["valid"] and total > 49:
        total = 49
        capped = True
    return {
        "total": total,
        "grade": grade(total),
        "valid": validation["valid"],
        "capped": capped,
        "errors": validation["errors"],
        "warnings": validation["warnings"],
        "sections": sections,
    }
