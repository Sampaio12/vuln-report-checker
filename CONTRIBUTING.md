# Contributing

Thanks for helping improve vuln-report-checker — a defensive tool for
better vulnerability disclosure reports.

## Ground rules

- **Defensive only.** This project validates *reports*. It must never
  gain scanning, exploitation, payload generation or target-testing
  features. Pull requests that add offensive capability will be closed.
- **No real targets.** Examples and tests must use `example.com` /
  `*.example` placeholder domains only. Never include real URLs,
  credentials, tokens or personal data.
- **Stdlib only.** No third-party dependencies — keep the tool usable
  anywhere Python 3.10+ runs.

## How to contribute

1. Fork the repo and create a branch (`git checkout -b fix/short-name`).
2. Make your change and add or update tests in `tests/`.
3. Run the tests: `python -m unittest discover -s tests -v`
   and the demo: `python examples/demo.py`
4. Keep code style simple and readable; run
   `python -m py_compile report_checker/*.py`.
5. Open a pull request describing what changed and why.

## What is welcome

- New validation checks (with tests) for report quality.
- More vulnerability classes, with a CWE reference.
- Better feedback wording in the scorer, in English or Portuguese.
- Documentation improvements.
