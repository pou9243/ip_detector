"""Module entry point for ``python3.12 -m ip_detector``."""

from __future__ import annotations

import sys

from ip_detector.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
