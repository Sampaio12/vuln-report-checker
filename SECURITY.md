# Security Policy

## What this tool does — and does not do

`vuln-report-checker` is a **defensive, offline** validator. It reads a
JSON report file and checks completeness, quality, scope and
authorization statements. It:

- never contacts, scans, probes or tests any target;
- never sends data anywhere;
- has no network code and no third-party dependencies (stdlib only).

If you find a feature that could be used offensively, please report it
— it does not belong in this project.

## Reporting a vulnerability in this project

If you find a security issue in this repository itself, please open a
GitHub issue (for non-sensitive issues) or contact the maintainer
through GitHub (@Sampaio12). Do not include real credentials, tokens
or personal data in any report.

## Responsible disclosure

If you use the report template produced by this tool to disclose a
real vulnerability, follow the target program's rules: test only
in-scope assets, only with authorization, and report through the
program's official channel. A high score from this tool is **not**
authorization to test anything.
