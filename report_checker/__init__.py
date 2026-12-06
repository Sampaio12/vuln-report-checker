"""vuln-report-checker — defensive validator for vulnerability disclosure reports."""

from .classes import VULNERABILITY_CLASSES, class_info, is_known_class, list_classes
from .scoring import grade, score_report
from .template import render_template, report_to_markdown
from .validator import REQUIRED_FIELDS, load_allowlist, load_report, validate

__version__ = "1.0.0"
__all__ = [
    "VULNERABILITY_CLASSES", "class_info", "is_known_class", "list_classes",
    "grade", "score_report", "render_template", "report_to_markdown",
    "REQUIRED_FIELDS", "load_allowlist", "load_report", "validate",
    "__version__",
]
