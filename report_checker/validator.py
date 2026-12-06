"""Fail-closed validation for vulnerability disclosure reports.

Design principle: a report is INVALID unless it proves, in its own
text, that the work was authorised and in scope. Missing steps,
missing impact or missing authorisation are hard failures, not
warnings. This module never performs any network request, scan or
test against a target — it only reads the report document.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from .classes import class_info, is_known_class

REQUIRED_FIELDS = [
    "title",
    "vulnerability_class",
    "affected_asset",
    "steps_to_reproduce",
    "impact",
    "evidence",
    "remediation",
    "scope",
]

# Words that, on their own, do NOT prove authorisation. A scope
# statement must contain something checkable: a program name, a
# policy reference, a ticket/ID, or an explicit allowlist entry.
AUTHORIZATION_MARKERS = [
    "bug bounty",
    "bug-bounty",
    "vulnerability disclosure",
    "vdp",
    "authorized",
    "authorised",
    "authorization",
    "authorisation",
    "permission",
    "written permission",
    "scope",
    "program",
    "policy",
    "hackerone",
    "bugcrowd",
    "intigriti",
    "yes, i am authorized",
    "i am authorized",
    "i am authorised",
]

# Phrases that actively suggest unauthorised / out-of-scope work.
RED_FLAG_PHRASES = [
    "i did not have permission",
    "without permission",
    "without authorization",
    "without authorisation",
    "not in scope",
    "out of scope",
    "i tested production without",
    "no permission",
]


def _is_blank(value) -> bool:
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple, set, dict)):
        return len(value) == 0
    return False


def _steps_count(report: dict) -> int:
    steps = report.get("steps_to_reproduce")
    if isinstance(steps, list):
        return len([s for s in steps if isinstance(s, str) and s.strip()])
    if isinstance(steps, str):
        lines = [line.strip() for line in steps.splitlines() if line.strip()]
        return len(lines)
    return 0


def _has_authorization_proof(report: dict) -> bool:
    scope = report.get("scope")
    text = ""
    if isinstance(scope, dict):
        parts = [str(v) for v in scope.values() if v]
        text = " ".join(parts)
    elif isinstance(scope, str):
        text = scope
    lowered = text.lower()
    if any(flag in lowered for flag in RED_FLAG_PHRASES):
        return False
    # A bare "in scope" is not proof; require a marker plus a
    # checkable detail (a program/policy name, an id, a URL, a date).
    has_marker = any(m in lowered for m in AUTHORIZATION_MARKERS)
    has_detail = bool(re.search(r"[a-z0-9][a-z0-9\-]{3,}\.(com|org|io|net|gov|br)\b", lowered)
                      or re.search(r"\b(id|ticket|case|ref|program|policy)\b[^.\n]{0,40}", lowered)
                      or re.search(r"\b20\d\d[-/]\d\d[-/]\d\d\b", lowered))
    return has_marker and has_detail


def load_allowlist(path: str | Path | None) -> list[str]:
    """Load an allowlist file (one target per line, # comments).

    Returns an empty list when *path* is None or the file is missing.
    A missing allowlist means: nothing is confirmed in scope.
    """
    if path is None:
        return []
    p = Path(path)
    if not p.exists():
        return []
    targets = []
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        targets.append(line.lower())
    return targets


def _asset_in_allowlist(asset: str, allowlist: list[str]) -> bool:
    if not allowlist:
        return False
    asset = asset.strip().lower()
    for target in allowlist:
        target = target.strip().lower()
        if not target:
            continue
        if asset == target or asset.endswith("." + target) or target in asset:
            return True
    return False


def validate(report: dict, allowlist: list[str] | None = None) -> dict:
    """Validate a report dict. Returns a result dict.

    Keys: ``valid`` (bool), ``errors`` (list[str]), ``warnings``
    (list[str]), ``field_status`` (dict field -> "ok"/"missing"/"weak").
    Fail-closed: any error makes ``valid`` False.
    """
    if not isinstance(report, dict):
        return {
            "valid": False,
            "errors": ["Report must be a JSON object (dict)."],
            "warnings": [],
            "field_status": {},
        }

    errors: list[str] = []
    warnings: list[str] = []
    field_status: dict[str, str] = {}
    allowlist = allowlist or []

    for field in REQUIRED_FIELDS:
        value = report.get(field)
        if _is_blank(value):
            field_status[field] = "missing"
            errors.append(f"Missing required field: '{field}'.")
        else:
            field_status[field] = "ok"

    # Title quality
    title = report.get("title")
    if isinstance(title, str) and title.strip() and len(title.strip()) < 10:
        field_status["title"] = "weak"
        warnings.append("Title is very short — name the vulnerability and the asset.")

    # Vulnerability class must be known
    vclass = report.get("vulnerability_class")
    if isinstance(vclass, str) and vclass.strip():
        if not is_known_class(vclass):
            field_status["vulnerability_class"] = "weak"
            errors.append(
                f"Unknown vulnerability class: '{vclass}'. "
                "Use one of the 24 built-in classes (see classes.py)."
            )

    # Steps to reproduce: at least 3 concrete steps
    if field_status.get("steps_to_reproduce") == "ok":
        n = _steps_count(report)
        if n < 3:
            field_status["steps_to_reproduce"] = "weak"
            errors.append(
                f"Steps to reproduce are too thin ({n} step(s)); "
                "provide at least 3 concrete, numbered steps."
            )

    # Impact: must be more than a one-liner
    impact = report.get("impact")
    if isinstance(impact, str) and impact.strip() and len(impact.strip()) < 40:
        field_status["impact"] = "weak"
        errors.append("Impact is too brief (under 40 characters) — explain who is affected and how.")

    # Evidence: at least one concrete item
    evidence = report.get("evidence")
    if isinstance(evidence, str) and len(evidence.strip()) < 10:
        field_status["evidence"] = "weak"
        warnings.append("Evidence is very brief — add a screenshot, log excerpt or request/response.")

    # Remediation: a real suggestion, not a placeholder
    remediation = report.get("remediation")
    if isinstance(remediation, str) and remediation.strip().lower() in {"fix it", "fix", "todo", "n/a", "none"}:
        field_status["remediation"] = "weak"
        errors.append("Remediation is a placeholder — suggest a concrete fix.")

    # --- Scope / authorisation: checked FIRST in spirit, reported as errors ---
    if not _has_authorization_proof(report):
        field_status["scope"] = "missing"
        errors.append(
            "Missing authorization proof: 'scope' must state the program/policy "
            "and a checkable reference (program name, policy URL, ticket/ID or date). "
            "Reports without authorization proof are rejected (fail-closed)."
        )

    # --- Allowlist: anything outside scope is flagged, never tested ---
    asset = report.get("affected_asset")
    if isinstance(asset, str) and asset.strip():
        if allowlist:
            if not _asset_in_allowlist(asset, allowlist):
                errors.append(
                    f"Target '{asset}' is NOT in the allowlist — out of scope. "
                    "Do not test it. Add it to the allowlist only with written authorization."
                )
        else:
            warnings.append(
                "No allowlist was provided, so scope could not be confirmed against "
                "an allowlist. Provide --allowlist with authorized targets."
            )

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "field_status": field_status,
    }


def load_report(path: str | Path) -> dict:
    """Load a report from a JSON file. Raises ValueError on bad input."""
    p = Path(path)
    if not p.exists():
        raise ValueError(f"Report file not found: {path}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"Report in {path} must be a JSON object, not {type(data).__name__}.")
    return data


__all__ = [
    "REQUIRED_FIELDS",
    "validate",
    "load_report",
    "load_allowlist",
    "is_known_class",
    "class_info",
]
