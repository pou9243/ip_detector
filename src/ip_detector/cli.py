"""Command-line interface for ip_detector."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import contextlib
from ipaddress import IPv4Address
import os
import sys
from typing import NoReturn, TextIO

from ip_detector._validation import UNICODE_LINE_SEPARATORS as _UNICODE_LINE_SEPARATORS
from ip_detector.config import DEFAULT_CONFIG_PATH, AppConfig, default_config, load_config
from ip_detector.detector import (
    HttpsEchoIpProvider,
    StaticIpProvider,
    validate_mock_ipv4,
)
from ip_detector.exceptions import (
    EXIT_OK,
    EXIT_USAGE_ERROR,
    ConfigError,
    IpDetectorError,
    exit_code_for,
)
from ip_detector.notifiers import DryRunNotifier, SmtpNotifier
from ip_detector.service import CheckResult, IpMonitorService
from ip_detector.state import InMemoryStateStore, JsonFileStateStore, ReadOnlyStateStore


class _CliUsageError(Exception):
    """Internal signal for CLI usage/argument errors (Exit 2)."""

    def __init__(self, message: str | None = None) -> None:
        super().__init__(message or "")
        self.message = message


def _safe_ascii(text: str, *, preserve_newlines: bool = False) -> str:
    """Format text as printable 7-bit ASCII, optionally preserving LF newlines."""
    parts: list[str] = []
    for ch in text:
        if preserve_newlines and ch == "\n":
            parts.append("\n")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _UNICODE_LINE_SEPARATORS:
            parts.append(" ")
        elif ord(ch) > 0x7E:
            parts.append(ch.encode("unicode_escape").decode("ascii"))
        else:
            parts.append(ch)
    sanitized = "".join(parts)
    if preserve_newlines:
        return sanitized
    return " ".join(sanitized.split())


def _safe_write_err(stream: TextIO, line: str) -> None:
    """Write a diagnostic line to stderr without masking exit codes on I/O error."""
    with contextlib.suppress(OSError, ValueError):
        stream.write(line)


class _CliArgumentParser(argparse.ArgumentParser):
    """ArgumentParser subclass enforcing stream routing, ASCII output, and Exit 2."""

    def __init__(
        self,
        *args: object,
        stdout: TextIO | None = None,
        stderr: TextIO | None = None,
        **kwargs: object,
    ) -> None:
        self._stdout = stdout
        self._stderr = stderr
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]

    @property
    def _target_stdout(self) -> TextIO:
        return sys.stdout if self._stdout is None else self._stdout

    @property
    def _target_stderr(self) -> TextIO:
        return sys.stderr if self._stderr is None else self._stderr

    def print_help(self, file: TextIO | None = None) -> None:
        target = self._target_stdout if file is None else file
        super().print_help(target)

    def print_usage(self, file: TextIO | None = None) -> None:
        target = self._target_stderr if file is None else file
        super().print_usage(target)

    def _print_message(self, message: str, file: TextIO | None = None) -> None:
        if not message:
            return
        safe_message = _safe_ascii(message, preserve_newlines=True)
        if file is sys.stderr:
            _safe_write_err(self._target_stderr, safe_message)
        elif file is None or file is sys.stdout:
            self._target_stdout.write(safe_message)
        else:
            file.write(safe_message)

    def error(self, message: str) -> NoReturn:
        target_err = self._target_stderr
        with contextlib.suppress(OSError, ValueError):
            self.print_usage(target_err)
        _safe_write_err(
            target_err,
            f"[ERR] {self.prog}: error: {_safe_ascii(message)}\n",
        )
        raise _CliUsageError()


def build_parser(
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> argparse.ArgumentParser:
    """Build the CLI argument parser with optional injected output streams."""
    parser = _CliArgumentParser(
        prog="ip-detector",
        description="Detect public IPv4 changes and notify the server administrator.",
        allow_abbrev=False,
        stdout=stdout,
        stderr=stderr,
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        metavar="PATH",
        help="Path to TOML configuration file (default: ~/.config/ip-detector/config.toml).",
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
        metavar="IPV4",
        help="Inject a mock current IPv4 address (--dry-run only; RFC 5737 TEST-NET allowed).",
    )
    parser.add_argument(
        "--mock-prev-ip",
        type=str,
        default=None,
        metavar="IPV4",
        help="Inject a mock previous IPv4 address (--dry-run only; RFC 5737 TEST-NET allowed).",
    )
    return parser


def _validate_mock_args(
    args: argparse.Namespace,
) -> tuple[IPv4Address | None, IPv4Address | None]:
    """Enforce the --dry-run guard and validate mock IPv4 flag values."""
    if not args.dry_run and (
        args.mock_ip is not None or args.mock_prev_ip is not None
    ):
        raise _CliUsageError("--mock-ip and --mock-prev-ip require --dry-run.")

    mock_ip: IPv4Address | None = None
    if args.mock_ip is not None:
        try:
            mock_ip = validate_mock_ipv4(args.mock_ip)
        except ValueError as exc:
            raise _CliUsageError(f"Invalid --mock-ip value: {exc}") from exc

    mock_prev_ip: IPv4Address | None = None
    if args.mock_prev_ip is not None:
        try:
            mock_prev_ip = validate_mock_ipv4(args.mock_prev_ip)
        except ValueError as exc:
            raise _CliUsageError(f"Invalid --mock-prev-ip value: {exc}") from exc

    return mock_ip, mock_prev_ip


def _load_config_for_dry_run_no_config(err_stream: TextIO) -> AppConfig:
    """Load default config if present (using lstat), else return built-in defaults."""
    try:
        default_path = DEFAULT_CONFIG_PATH.expanduser()
    except (RuntimeError, ValueError) as exc:
        raise ConfigError("Failed to resolve default config path.") from exc

    try:
        os.lstat(default_path)
    except FileNotFoundError:
        return default_config()
    except OSError:
        return load_config(
            default_path,
            require_secrets=False,
            warn_stream=err_stream,
        )

    return load_config(
        default_path,
        require_secrets=False,
        warn_stream=err_stream,
    )


def _wire_service(
    *,
    config_path: str | None,
    dry_run: bool,
    mock_ip: IPv4Address | None,
    mock_prev_ip: IPv4Address | None,
    out_stream: TextIO,
    err_stream: TextIO,
) -> tuple[IpMonitorService, bool]:
    """Wire provider, state store, and notifier per the SPEC.md §5.3 matrix."""
    if dry_run:
        if config_path is None and mock_ip is not None:
            # Row 3: Zero-config offline dry-run ignores host config, state, and HOME.
            return (
                IpMonitorService(
                    provider=StaticIpProvider(mock_ip),
                    state_store=InMemoryStateStore(mock_prev_ip),
                    notifier=DryRunNotifier(stream=out_stream),
                ),
                True,
            )

        if config_path is None:
            # Row 4: --dry-run, no --config, no --mock-ip.
            cfg = _load_config_for_dry_run_no_config(err_stream)
        else:
            # Rows 5 & 6: --dry-run with explicit --config.
            cfg = load_config(
                config_path,
                require_secrets=False,
                warn_stream=err_stream,
            )

        provider = (
            StaticIpProvider(mock_ip)
            if mock_ip is not None
            else HttpsEchoIpProvider(
                cfg.detector.providers,
                cfg.detector.timeout_seconds,
                warn_stream=err_stream,
            )
        )
        state_store = (
            InMemoryStateStore(mock_prev_ip)
            if mock_prev_ip is not None
            else ReadOnlyStateStore(JsonFileStateStore(cfg.state.path))
        )
        return (
            IpMonitorService(
                provider=provider,
                state_store=state_store,
                notifier=DryRunNotifier(stream=out_stream),
            ),
            True,
        )

    # Rows 1 & 2: Live execution (backend = "smtp" or backend = "dry_run").
    target_config = config_path if config_path is not None else DEFAULT_CONFIG_PATH
    cfg = load_config(
        target_config,
        require_secrets=True,
        warn_stream=err_stream,
    )
    provider = HttpsEchoIpProvider(
        cfg.detector.providers,
        cfg.detector.timeout_seconds,
        warn_stream=err_stream,
    )
    if cfg.notifier.backend == "smtp":
        if cfg.notifier.smtp is None:
            raise ConfigError(
                "Missing required [notifier.smtp] section for backend 'smtp'."
            )
        return (
            IpMonitorService(
                provider=provider,
                state_store=JsonFileStateStore(cfg.state.path),
                notifier=SmtpNotifier(cfg.notifier.smtp),
            ),
            False,
        )
    if cfg.notifier.backend == "dry_run":
        return (
            IpMonitorService(
                provider=provider,
                state_store=ReadOnlyStateStore(JsonFileStateStore(cfg.state.path)),
                notifier=DryRunNotifier(stream=out_stream),
            ),
            True,
        )
    raise ConfigError(
        f"Unsupported notifier backend: {_safe_ascii(str(cfg.notifier.backend))}"
    )


def _format_result_line(result: CheckResult, *, dry_run: bool) -> str:
    """Format a pure 7-bit ASCII single-line execution summary for stdout."""
    mode = "dry-run" if dry_run else "live"
    if result.changed:
        if result.previous_ip is None:
            return (
                f"[OK] Initial public IPv4 detected: "
                f"{result.current_ip} (mode={mode})\n"
            )
        return (
            f"[OK] Public IPv4 changed: "
            f"{result.previous_ip} -> {result.current_ip} (mode={mode})\n"
        )
    return f"[INFO] Public IPv4 unchanged: {result.current_ip} (mode={mode})\n"


def main(
    argv: Sequence[str] | None = None,
    *,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """CLI entry point returning a deterministic exit code (0-6)."""
    out_stream = sys.stdout if stdout is None else stdout
    err_stream = sys.stderr if stderr is None else stderr
    parser = build_parser(stdout=out_stream, stderr=err_stream)

    try:
        args = parser.parse_args(argv)
    except _CliUsageError:
        return EXIT_USAGE_ERROR
    except SystemExit as exc:
        if exc.code is None:
            return EXIT_OK
        if type(exc.code) is int:
            return exc.code
        return EXIT_USAGE_ERROR
    except (OSError, ValueError) as exc:
        _safe_write_err(
            err_stream, f"[ERR] Unexpected error ({type(exc).__name__}).\n"
        )
        return exit_code_for(exc)

    try:
        mock_ip, mock_prev_ip = _validate_mock_args(args)
    except _CliUsageError as exc:
        if exc.message:
            _safe_write_err(err_stream, f"[ERR] {_safe_ascii(exc.message)}\n")
        return EXIT_USAGE_ERROR

    try:
        service, is_dry_run = _wire_service(
            config_path=args.config,
            dry_run=args.dry_run,
            mock_ip=mock_ip,
            mock_prev_ip=mock_prev_ip,
            out_stream=out_stream,
            err_stream=err_stream,
        )
        result = service.run_once()
        out_stream.write(_format_result_line(result, dry_run=is_dry_run))
        return EXIT_OK
    except IpDetectorError as exc:
        detail = _safe_ascii(str(exc)) or type(exc).__name__
        _safe_write_err(err_stream, f"[ERR] {detail}\n")
        return exit_code_for(exc)
    except Exception as exc:
        _safe_write_err(
            err_stream, f"[ERR] Unexpected error ({type(exc).__name__}).\n"
        )
        return exit_code_for(exc)


__all__ = ["build_parser", "main"]
