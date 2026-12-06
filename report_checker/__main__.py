"""Allow `python -m report_checker ...`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
