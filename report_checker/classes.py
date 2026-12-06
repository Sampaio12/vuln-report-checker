"""Built-in catalogue of 24 vulnerability classes.

The class names are generic, industry-standard vulnerability
categories (OWASP / CWE style). They are listed here so a report
can be checked against a known vocabulary instead of free text.
No content is taken from any other project.
"""

from __future__ import annotations

# (slug, display name, short defensive description, typical CWE hint)
VULNERABILITY_CLASSES = [
    ("sql-injection", "SQL Injection", "Untrusted input reaches a SQL query without parameterisation.", "CWE-89"),
    ("xss", "Cross-Site Scripting (XSS)", "Untrusted input is reflected or stored and executed as script in a victim browser.", "CWE-79"),
    ("csrf", "Cross-Site Request Forgery (CSRF)", "A state-changing request can be triggered from another origin without an anti-CSRF token.", "CWE-352"),
    ("ssrf", "Server-Side Request Forgery (SSRF)", "The server can be made to request internal or attacker-controlled URLs.", "CWE-918"),
    ("idor", "Insecure Direct Object Reference (IDOR)", "An object identifier can be changed to access another user's data.", "CWE-639"),
    ("broken-access-control", "Broken Access Control", "Authorisation checks are missing or can be bypassed for a function or resource.", "CWE-862"),
    ("authentication-bypass", "Authentication Bypass", "Login or session checks can be bypassed without valid credentials.", "CWE-287"),
    ("session-management", "Broken Session Management", "Session tokens are predictable, not invalidated, or exposed.", "CWE-384"),
    ("sensitive-data-exposure", "Sensitive Data Exposure", "Sensitive data is transmitted or stored without adequate protection.", "CWE-200"),
    ("xxe", "XML External Entity (XXE)", "XML parsing resolves external entities, leaking files or enabling SSRF.", "CWE-611"),
    ("security-misconfiguration", "Security Misconfiguration", "Default credentials, verbose errors, open admin panels or unsafe defaults.", "CWE-16"),
    ("insecure-deserialization", "Insecure Deserialization", "Untrusted serialised data is deserialised, enabling object injection.", "CWE-502"),
    ("path-traversal", "Path Traversal", "User input controls a file path and escapes the intended directory.", "CWE-22"),
    ("command-injection", "Command Injection", "Untrusted input reaches an OS command without proper escaping.", "CWE-78"),
    ("file-upload", "Unrestricted File Upload", "Uploaded files are not validated by type, content or location.", "CWE-434"),
    ("open-redirect", "Open Redirect", "A redirect parameter sends users to an attacker-controlled site.", "CWE-601"),
    ("business-logic", "Business Logic Flaw", "Application workflow rules (price, quantity, state) can be abused as designed.", "CWE-840"),
    ("rate-limiting", "Missing Rate Limiting / Brute Force", "No throttling on login, OTP or sensitive endpoints.", "CWE-307"),
    ("information-disclosure", "Information Disclosure", "Verbose errors, debug pages or metadata leak internal details.", "CWE-209"),
    ("crypto-failure", "Cryptographic Failure", "Weak, outdated or misused cryptography protects sensitive data.", "CWE-327"),
    ("api-abuse", "API Abuse / Excessive Data Exposure", "An API returns more data than the client needs or lacks object-level checks.", "CWE-200"),
    ("subdomain-takeover", "Subdomain Takeover", "A dangling DNS record points to an unclaimed external service.", "CWE-350"),
    ("race-condition", "Race Condition", "Concurrent requests bypass a check that assumes sequential execution.", "CWE-362"),
    ("denial-of-service", "Denial of Service (DoS)", "A low-cost request exhausts server resources.", "CWE-400"),
]

CLASSES_BY_SLUG = {slug: (name, desc, cwe) for slug, name, desc, cwe in VULNERABILITY_CLASSES}


def is_known_class(slug: str) -> bool:
    """Return True when *slug* is one of the 24 built-in classes."""
    return isinstance(slug, str) and slug.strip().lower() in CLASSES_BY_SLUG


def class_info(slug: str) -> dict | None:
    """Return metadata for a class slug, or None when unknown."""
    if not isinstance(slug, str):
        return None
    entry = CLASSES_BY_SLUG.get(slug.strip().lower())
    if entry is None:
        return None
    name, description, cwe = entry
    return {"slug": slug.strip().lower(), "name": name, "description": description, "cwe": cwe}


def list_classes() -> list[dict]:
    """Return the full catalogue as a list of dicts."""
    return [
        {"slug": slug, "name": name, "description": desc, "cwe": cwe}
        for slug, name, desc, cwe in VULNERABILITY_CLASSES
    ]
