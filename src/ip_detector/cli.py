"""Command-line interface for ip_detector."""

from __future__ import annotations

import argparse
from collections.abc import Sequence


def build_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ip-detector",
        description="Detect public IPv4 changes and notify the server administrator.",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="Path to TOML configuration file.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run without sending real notifications or mutating the real state file.",
    )
    parser.add_argument(
        "--mock-ip",
        type=str,
        default=None,
        help="Inject a mock current IPv4 address (for dry-run testing only).",
    )
    parser.add_argument(
        "--mock-prev-ip",
        type=str,
        default=None,
        help="Inject a mock previous IPv4 address (for dry-run testing only).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point."""
    build_parser().parse_args(argv)
    raise NotImplementedError("CLI execution is not yet implemented.")
