"""TOML configuration loading, validation, and permission safeguards."""

from __future__ import annotations

import contextlib
import errno
import math
import os
import re
import stat
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final, TextIO
from urllib.parse import urlsplit

from ip_detector._validation import (
    FORBIDDEN_PASSWORD_CHARS as _FORBIDDEN_PASSWORD_CHARS,
    chmod_hint as _chmod_hint,
    errno_suffix as _errno_suffix,
    has_control_or_line_sep as _has_control_or_line_sep,
    is_valid_email_addr as _is_valid_email_addr,
    safe_label as _safe_label,
)
from ip_detector.exceptions import ConfigError

DEFAULT_CONFIG_PATH: Final[Path] = Path("~/.config/ip-detector/config.toml")
DEFAULT_STATE_PATH: Final[Path] = Path("~/.local/state/ip-detector/state.json")
DEFAULT_PROVIDERS: Final[tuple[str, ...]] = (
    "https://api.ipify.org",
    "https://checkip.amazonaws.com",
    "https://ipv4.icanhazip.com",
)
DEFAULT_DETECTOR_TIMEOUT_SECONDS: Final[float] = 5.0
DEFAULT_SMTP_TIMEOUT_SECONDS: Final[float] = 15.0
DEFAULT_NOTIFIER_BACKEND: Final[str] = "smtp"
DEFAULT_SUBJECT_PREFIX: Final[str] = "[ip-detector]"

MIN_TIMEOUT_SECONDS: Final[float] = 0.5
MAX_TIMEOUT_SECONDS: Final[float] = 60.0
MIN_PORT: Final[int] = 1
MAX_PORT: Final[int] = 65535
MAX_CONFIG_BYTES: Final[int] = 1_048_576  # 1 MiB defensive read cap

ALLOWED_TOP_LEVEL_SECTIONS: Final[frozenset[str]] = frozenset(
    {"detector", "state", "notifier"}
)
ALLOWED_DETECTOR_KEYS: Final[frozenset[str]] = frozenset(
    {"providers", "timeout_seconds"}
)
ALLOWED_STATE_KEYS: Final[frozenset[str]] = frozenset({"path"})
ALLOWED_NOTIFIER_KEYS: Final[frozenset[str]] = frozenset({"backend", "smtp"})
ALLOWED_SMTP_KEYS: Final[frozenset[str]] = frozenset(
    {
        "host",
        "port",
        "security",
        "timeout_seconds",
        "username",
        "password_env",
        "password",
        "from_addr",
        "to_addrs",
        "subject_prefix",
    }
)
ALLOWED_NOTIFIER_BACKENDS: Final[frozenset[str]] = frozenset({"smtp", "dry_run"})
ALLOWED_SMTP_SECURITY: Final[frozenset[str]] = frozenset({"starttls", "smtps"})

_ENV_VAR_NAME_RE: Final[re.Pattern[str]] = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z")
_TOML_LOCATION_RE: Final[re.Pattern[str]] = re.compile(
    r"\(at (?:line (\d+), column (\d+)|end of document)\)\Z"
)


@dataclass(frozen=True)
class DetectorConfig:
    """IPv4 detection provider and timeout settings."""

    providers: tuple[str, ...] = DEFAULT_PROVIDERS
    timeout_seconds: float = DEFAULT_DETECTOR_TIMEOUT_SECONDS


@dataclass(frozen=True)
class StateConfig:
    """State persistence path settings."""

    path: Path = field(default_factory=lambda: DEFAULT_STATE_PATH.expanduser())


@dataclass(frozen=True)
class SmtpConfig:
    """SMTP notification settings."""

    host: str
    port: int
    security: str
    username: str
    password: str = field(repr=False)
    from_addr: str
    to_addrs: tuple[str, ...]
    subject_prefix: str = DEFAULT_SUBJECT_PREFIX
    timeout_seconds: float = DEFAULT_SMTP_TIMEOUT_SECONDS


@dataclass(frozen=True)
class NotifierConfig:
    """Notification backend selection and backend-specific settings."""

    backend: str = DEFAULT_NOTIFIER_BACKEND
    smtp: SmtpConfig | None = None


@dataclass(frozen=True)
class AppConfig:
    """Top-level application configuration."""

    detector: DetectorConfig
    state: StateConfig
    notifier: NotifierConfig


def default_config() -> AppConfig:
    """Return built-in defaults for zero-config offline --dry-run execution."""
    return AppConfig(
        detector=DetectorConfig(),
        state=StateConfig(path=DEFAULT_STATE_PATH.expanduser()),
        notifier=NotifierConfig(backend="dry_run", smtp=None),
    )


def _format_toml_location(exc: tomllib.TOMLDecodeError) -> str:
    """Extract only safe parser line/column metadata from TOMLDecodeError."""
    lineno = getattr(exc, "lineno", None)
    colno = getattr(exc, "colno", None)
    if type(lineno) is int and type(colno) is int:
        return f" (line {lineno}, column {colno})"
    match = _TOML_LOCATION_RE.search(str(exc))
    if match is None:
        return ""
    if match.group(1) is not None and match.group(2) is not None:
        return f" (line {match.group(1)}, column {match.group(2)})"
    return " (at end of document)"


def _reject_unknown_keys(
    table: dict[str, Any], allowed: frozenset[str], section: str
) -> None:
    """Raise ConfigError if table contains keys outside allowed."""
    unknown = sorted(set(table) - allowed)
    if unknown:
        formatted = ", ".join(_safe_label(key) for key in unknown)
        raise ConfigError(f"Unknown key(s) in {section}: {formatted}")


def _require_table(
    parent: dict[str, Any], key: str, section: str
) -> dict[str, Any]:
    """Require parent[key] to be a TOML table (dict)."""
    value = parent[key]
    if not isinstance(value, dict):
        raise ConfigError(f"Section {section} must be a TOML table.")
    return value


def _require_int(
    value: Any, *, field_name: str, minimum: int, maximum: int
) -> int:
    """Validate an integer field, explicitly rejecting bool values."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{field_name} must be an integer.")
    if value < minimum or value > maximum:
        raise ConfigError(
            f"{field_name} must be between {minimum} and {maximum}."
        )
    return value


def _require_timeout(value: Any, *, field_name: str) -> float:
    """Validate a finite numeric timeout field, rejecting bool, NaN, and Inf."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ConfigError(f"{field_name} must be a number.")
    try:
        result = float(value)
    except OverflowError as exc:
        raise ConfigError(f"{field_name} must be a finite number.") from exc
    if not math.isfinite(result):
        raise ConfigError(f"{field_name} must be a finite number.")
    if result < MIN_TIMEOUT_SECONDS or result > MAX_TIMEOUT_SECONDS:
        raise ConfigError(
            f"{field_name} must be between {MIN_TIMEOUT_SECONDS} "
            f"and {MAX_TIMEOUT_SECONDS} seconds."
        )
    return result


def _validate_provider_url(value: Any, *, index: int) -> str:
    """Validate a single HTTPS echo provider URL."""
    field_name = f"[detector].providers[{index}]"
    if not isinstance(value, str) or not value:
        raise ConfigError(f"{field_name} must be a non-empty HTTPS URL string.")
    if _has_control_or_line_sep(value) or any(ch.isspace() for ch in value):
        raise ConfigError(
            f"{field_name} must not contain whitespace or control characters."
        )
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError as exc:
        raise ConfigError(f"{field_name} is not a valid HTTPS URL.") from exc
    _ = port
    if parsed.scheme != "https":
        raise ConfigError(f"{field_name} must use the https scheme.")
    if not parsed.hostname:
        raise ConfigError(f"{field_name} must include a non-empty hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise ConfigError(f"{field_name} must not contain URL userinfo credentials.")
    if port is not None and not (MIN_PORT <= port <= MAX_PORT):
        raise ConfigError(f"{field_name} has an invalid port.")
    return value


def _validate_email_addr(value: Any, *, field_name: str) -> str:
    """Validate a bare ASCII local@domain email address without display names or controls."""
    if not _is_valid_email_addr(value):
        raise ConfigError(
            f"{field_name} must be a bare ASCII local@domain email address "
            "without whitespace or control characters."
        )
    return value


def _read_config_bytes(path: Path | str) -> tuple[Path, bytes]:
    """Open a config file safely without following symlinks and verify ownership/0600."""
    if not isinstance(path, (Path, str)):
        raise ConfigError("Config file path must be a string or Path.")
    raw_path = str(path)
    if _has_control_or_line_sep(raw_path):
        raise ConfigError(
            "Config file path contains forbidden control characters: "
            f"{_safe_label(raw_path)}"
        )
    try:
        expanded_path = Path(raw_path).expanduser()
    except (RuntimeError, ValueError) as exc:
        raise ConfigError("Invalid config file path.") from exc

    expanded_str = str(expanded_path)
    if _has_control_or_line_sep(expanded_str):
        raise ConfigError(
            "Expanded config file path contains forbidden control characters: "
            f"{_safe_label(expanded_str)}"
        )
    label = _safe_label(expanded_str)

    # Do not call .resolve() before O_NOFOLLOW; it would follow symlinks.
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(expanded_path, flags)
    except FileNotFoundError as exc:
        raise ConfigError(f"Config file not found: {label}") from exc
    except IsADirectoryError as exc:
        raise ConfigError(
            f"Config path is a directory, not a regular file: {label}"
        ) from exc
    except PermissionError as exc:
        raise ConfigError(
            f"Permission denied reading config file: {label}"
        ) from exc
    except ValueError as exc:
        raise ConfigError("Invalid config file path.") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ConfigError(
                f"Config file must not be a symlink: {label}"
            ) from exc
        raise ConfigError(
            f"Failed to open config file: {label}{_errno_suffix(exc)}"
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ConfigError(
                f"Config path must be a regular file: {label}"
            )
        expected_uid = os.geteuid()
        if st.st_uid != expected_uid:
            raise ConfigError(
                f"Config file must be owned by current user (uid {expected_uid}): {label}"
            )
        mode = stat.S_IMODE(st.st_mode)
        if (mode & 0o077) != 0:
            raise ConfigError(
                f"Insecure permissions ({mode:04o}) on config file {label}; "
                f"run: {_chmod_hint(expanded_path, '600')}"
            )
        handle = os.fdopen(fd, "rb")
        fd = -1
        with handle:
            raw = handle.read(MAX_CONFIG_BYTES + 1)
    except ConfigError:
        raise
    except OSError as exc:
        raise ConfigError(
            f"Failed to read config file: {label}{_errno_suffix(exc)}"
        ) from exc
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)

    if len(raw) > MAX_CONFIG_BYTES:
        raise ConfigError(
            f"Config file exceeds maximum allowed size ({MAX_CONFIG_BYTES} bytes): "
            f"{label}"
        )
    return expanded_path, raw


def _parse_detector(raw: dict[str, Any]) -> DetectorConfig:
    """Parse and validate the optional [detector] section."""
    if "detector" not in raw:
        return DetectorConfig()
    table = _require_table(raw, "detector", "[detector]")
    _reject_unknown_keys(table, ALLOWED_DETECTOR_KEYS, "[detector]")

    providers = DEFAULT_PROVIDERS
    if "providers" in table:
        raw_providers = table["providers"]
        if not isinstance(raw_providers, list) or not raw_providers:
            raise ConfigError(
                "[detector].providers must be a non-empty list of HTTPS URLs."
            )
        providers = tuple(
            _validate_provider_url(item, index=idx)
            for idx, item in enumerate(raw_providers)
        )

    timeout_seconds = DEFAULT_DETECTOR_TIMEOUT_SECONDS
    if "timeout_seconds" in table:
        timeout_seconds = _require_timeout(
            table["timeout_seconds"], field_name="[detector].timeout_seconds"
        )

    return DetectorConfig(providers=providers, timeout_seconds=timeout_seconds)


def _parse_state(raw: dict[str, Any]) -> StateConfig:
    """Parse and validate the optional [state] section."""
    if "state" not in raw:
        return StateConfig(path=DEFAULT_STATE_PATH.expanduser())
    table = _require_table(raw, "state", "[state]")
    _reject_unknown_keys(table, ALLOWED_STATE_KEYS, "[state]")

    if "path" not in table:
        return StateConfig(path=DEFAULT_STATE_PATH.expanduser())

    raw_path = table["path"]
    if (
        not isinstance(raw_path, str)
        or not raw_path.strip()
        or _has_control_or_line_sep(raw_path)
    ):
        raise ConfigError(
            "[state].path must be a non-empty string without control characters."
        )
    if raw_path.endswith(os.sep) or (
        os.altsep is not None and raw_path.endswith(os.altsep)
    ):
        raise ConfigError("[state].path must name a file, not a directory.")
    try:
        state_path = Path(raw_path).expanduser()
    except (RuntimeError, ValueError) as exc:
        raise ConfigError("[state].path is not a valid file path.") from exc
    if _has_control_or_line_sep(str(state_path)):
        raise ConfigError(
            "[state].path must not expand to a path with control characters."
        )
    if (
        not state_path.name
        or state_path.name in {".", ".."}
        or os.path.basename(raw_path) in {".", ".."}
    ):
        raise ConfigError("[state].path must name a file, not a directory.")
    return StateConfig(path=state_path)


def _resolve_smtp_password(
    table: dict[str, Any],
    *,
    require_secrets: bool,
    warn_stream: TextIO | None = None,
) -> str:
    """Resolve and validate SMTP password from password_env or inline password."""
    has_password = "password" in table
    has_password_env = "password_env" in table
    if has_password and has_password_env:
        raise ConfigError(
            "Specify only one of 'password' or 'password_env' in [notifier.smtp], "
            "not both."
        )
    if not has_password and not has_password_env:
        raise ConfigError(
            "Specify exactly one of 'password' or 'password_env' in [notifier.smtp]."
        )

    if has_password_env:
        env_name = table["password_env"]
        if not isinstance(env_name, str) or not _ENV_VAR_NAME_RE.fullmatch(env_name):
            raise ConfigError(
                "[notifier.smtp].password_env must be a valid environment variable name."
            )
        env_value = os.environ.get(env_name)
        if env_value is None:
            if require_secrets:
                raise ConfigError(
                    f"Environment variable {env_name} for "
                    "[notifier.smtp].password_env is not set."
                )
            stream = sys.stderr if warn_stream is None else warn_stream
            with contextlib.suppress(OSError, ValueError):
                stream.write(
                    f"[WARN] Environment variable {env_name} is not set; "
                    "using empty SMTP password placeholder for dry-run.\n"
                )
            return ""
        if env_value == "":
            if require_secrets:
                raise ConfigError(
                    f"Environment variable {env_name} for "
                    "[notifier.smtp].password_env is empty."
                )
            stream = sys.stderr if warn_stream is None else warn_stream
            with contextlib.suppress(OSError, ValueError):
                stream.write(
                    f"[WARN] Environment variable {env_name} is empty; "
                    "using empty SMTP password placeholder for dry-run.\n"
                )
            return ""
        if any(ch in _FORBIDDEN_PASSWORD_CHARS for ch in env_value):
            raise ConfigError(
                f"Environment variable {env_name} for "
                "[notifier.smtp].password_env contains forbidden control characters."
            )
        return env_value

    inline_value = table["password"]
    if not isinstance(inline_value, str) or inline_value == "":
        raise ConfigError("[notifier.smtp].password must be a non-empty string.")
    if any(ch in _FORBIDDEN_PASSWORD_CHARS for ch in inline_value):
        raise ConfigError(
            "[notifier.smtp].password contains forbidden control characters."
        )
    return inline_value


def _parse_smtp(
    table: dict[str, Any],
    *,
    require_secrets: bool,
    warn_stream: TextIO | None = None,
) -> SmtpConfig:
    """Parse and validate the [notifier.smtp] section."""
    _reject_unknown_keys(table, ALLOWED_SMTP_KEYS, "[notifier.smtp]")

    if "host" not in table:
        raise ConfigError("Missing required key [notifier.smtp].host.")
    host = table["host"]
    if (
        not isinstance(host, str)
        or not host
        or _has_control_or_line_sep(host)
        or any(ch.isspace() for ch in host)
    ):
        raise ConfigError(
            "[notifier.smtp].host must be a non-empty hostname or IP "
            "without whitespace or control characters."
        )

    if "port" not in table:
        raise ConfigError("Missing required key [notifier.smtp].port.")
    port = _require_int(
        table["port"],
        field_name="[notifier.smtp].port",
        minimum=MIN_PORT,
        maximum=MAX_PORT,
    )

    if "security" not in table:
        raise ConfigError("Missing required key [notifier.smtp].security.")
    security = table["security"]
    if not isinstance(security, str) or security not in ALLOWED_SMTP_SECURITY:
        raise ConfigError(
            "[notifier.smtp].security must be 'starttls' or 'smtps'."
        )

    timeout_seconds = DEFAULT_SMTP_TIMEOUT_SECONDS
    if "timeout_seconds" in table:
        timeout_seconds = _require_timeout(
            table["timeout_seconds"],
            field_name="[notifier.smtp].timeout_seconds",
        )

    if "username" not in table:
        raise ConfigError("Missing required key [notifier.smtp].username.")
    username = table["username"]
    if (
        not isinstance(username, str)
        or not username.strip()
        or _has_control_or_line_sep(username)
    ):
        raise ConfigError(
            "[notifier.smtp].username must be a non-empty string "
            "without control characters."
        )

    password = _resolve_smtp_password(
        table, require_secrets=require_secrets, warn_stream=warn_stream
    )

    if "from_addr" not in table:
        raise ConfigError("Missing required key [notifier.smtp].from_addr.")
    from_addr = _validate_email_addr(
        table["from_addr"], field_name="[notifier.smtp].from_addr"
    )

    if "to_addrs" not in table:
        raise ConfigError("Missing required key [notifier.smtp].to_addrs.")
    raw_to_addrs = table["to_addrs"]
    if not isinstance(raw_to_addrs, list) or not raw_to_addrs:
        raise ConfigError(
            "[notifier.smtp].to_addrs must be a non-empty list of email addresses."
        )
    to_addrs = tuple(
        _validate_email_addr(item, field_name=f"[notifier.smtp].to_addrs[{idx}]")
        for idx, item in enumerate(raw_to_addrs)
    )

    subject_prefix = DEFAULT_SUBJECT_PREFIX
    if "subject_prefix" in table:
        raw_prefix = table["subject_prefix"]
        if (
            not isinstance(raw_prefix, str)
            or not raw_prefix.isascii()
            or _has_control_or_line_sep(raw_prefix)
        ):
            raise ConfigError(
                "[notifier.smtp].subject_prefix must be a single-line ASCII string "
                "without control characters."
            )
        subject_prefix = raw_prefix

    return SmtpConfig(
        host=host,
        port=port,
        security=security,
        username=username,
        password=password,
        from_addr=from_addr,
        to_addrs=to_addrs,
        subject_prefix=subject_prefix,
        timeout_seconds=timeout_seconds,
    )


def _parse_notifier(
    raw: dict[str, Any],
    *,
    require_secrets: bool,
    warn_stream: TextIO | None = None,
) -> NotifierConfig:
    """Parse and validate the [notifier] section."""
    if "notifier" not in raw:
        raise ConfigError(
            "Missing required [notifier.smtp] section for backend 'smtp'."
        )
    table = _require_table(raw, "notifier", "[notifier]")
    _reject_unknown_keys(table, ALLOWED_NOTIFIER_KEYS, "[notifier]")

    backend = table.get("backend", DEFAULT_NOTIFIER_BACKEND)
    if not isinstance(backend, str) or backend not in ALLOWED_NOTIFIER_BACKENDS:
        raise ConfigError("[notifier].backend must be 'smtp' or 'dry_run'.")

    if backend == "dry_run":
        if "smtp" in table:
            smtp_table = _require_table(table, "smtp", "[notifier.smtp]")
            _reject_unknown_keys(smtp_table, ALLOWED_SMTP_KEYS, "[notifier.smtp]")
        return NotifierConfig(backend="dry_run", smtp=None)

    if "smtp" not in table:
        raise ConfigError(
            "Missing required [notifier.smtp] section for backend 'smtp'."
        )
    smtp_table = _require_table(table, "smtp", "[notifier.smtp]")
    smtp_cfg = _parse_smtp(
        smtp_table, require_secrets=require_secrets, warn_stream=warn_stream
    )
    return NotifierConfig(backend="smtp", smtp=smtp_cfg)


def load_config(
    path: Path | str,
    *,
    require_secrets: bool = True,
    warn_stream: TextIO | None = None,
) -> AppConfig:
    """Load and validate application configuration from a TOML file.

    Args:
        path: Path to the TOML configuration file (leading ``~`` is expanded
            without resolving symlinks on the target file).
        require_secrets: When False (used by ``--dry-run --config``), an unset
            or empty ``[notifier.smtp].password_env`` emits a ``[WARN]`` line
            to ``warn_stream`` (defaulting to ``sys.stderr`` at call time) and
            substitutes ``""`` instead of raising ``ConfigError``. All other
            schema, permission, and inline-password checks remain strict.
        warn_stream: Optional writable text stream receiving ``[WARN]`` lines.
            When ``None``, ``sys.stderr`` is resolved lazily at call time.

    Raises:
        ConfigError: On missing or unreadable file, symlink, non-regular file,
            insecure permissions (``mode & 0o077 != 0``), oversized file,
            invalid UTF-8 or TOML, unknown sections or keys, invalid field
            values, or missing required secrets when ``require_secrets=True``.
    """
    expanded_path, raw_bytes = _read_config_bytes(path)
    label = _safe_label(str(expanded_path))
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError(
            f"Config file is not valid UTF-8: {label}"
        ) from None

    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        location = _format_toml_location(exc)
        raise ConfigError(
            f"Invalid TOML syntax in {label}{location}."
        ) from None
    except RecursionError:
        raise ConfigError(
            f"Config file nesting exceeds recursion limit: {label}"
        ) from None

    _reject_unknown_keys(parsed, ALLOWED_TOP_LEVEL_SECTIONS, "top-level config")

    detector_cfg = _parse_detector(parsed)
    state_cfg = _parse_state(parsed)
    notifier_cfg = _parse_notifier(
        parsed, require_secrets=require_secrets, warn_stream=warn_stream
    )
    return AppConfig(
        detector=detector_cfg,
        state=state_cfg,
        notifier=notifier_cfg,
    )


__all__ = [
    "DEFAULT_CONFIG_PATH",
    "DEFAULT_STATE_PATH",
    "DEFAULT_PROVIDERS",
    "DEFAULT_DETECTOR_TIMEOUT_SECONDS",
    "DEFAULT_SMTP_TIMEOUT_SECONDS",
    "DEFAULT_NOTIFIER_BACKEND",
    "DEFAULT_SUBJECT_PREFIX",
    "MIN_TIMEOUT_SECONDS",
    "MAX_TIMEOUT_SECONDS",
    "MIN_PORT",
    "MAX_PORT",
    "MAX_CONFIG_BYTES",
    "ALLOWED_TOP_LEVEL_SECTIONS",
    "ALLOWED_DETECTOR_KEYS",
    "ALLOWED_STATE_KEYS",
    "ALLOWED_NOTIFIER_KEYS",
    "ALLOWED_SMTP_KEYS",
    "ALLOWED_NOTIFIER_BACKENDS",
    "ALLOWED_SMTP_SECURITY",
    "DetectorConfig",
    "StateConfig",
    "SmtpConfig",
    "NotifierConfig",
    "AppConfig",
    "default_config",
    "load_config",
]
