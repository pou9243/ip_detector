"""Shared internal validation and ASCII sanitization helpers."""

from __future__ import annotations

from pathlib import Path
import shlex
from typing import Final

UNICODE_LINE_SEPARATORS: Final[frozenset[str]] = frozenset({"\u2028", "\u2029"})
FORBIDDEN_EMAIL_CHARS: Final[frozenset[str]] = frozenset(
    {",", "<", ">", ";", '"', "\\", "(", ")", ":"}
)
FORBIDDEN_PASSWORD_CHARS: Final[frozenset[str]] = frozenset({"\r", "\n", "\x00"})

UNKNOWN_HOSTNAME: Final[str] = "unknown-host"
MAX_HOSTNAME_CHARS: Final[int] = 255


def has_control_or_line_sep(value: str) -> bool:
    """Return True if value contains ASCII control chars or Unicode line separators."""
    return any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or ch in UNICODE_LINE_SEPARATORS
        for ch in value
    )


def safe_label(text: str, *, max_len: int | None = None) -> str:
    """Format text as printable 7-bit ASCII, optionally bounded in length."""
    if max_len is not None and len(text) > max_len:
        text = f"{text[:max_len]}..."
    if text.isascii() and text.isprintable():
        return text
    return ascii(text)


def chmod_hint(path: Path, mode_str: str) -> str:
    """Build a pure 7-bit ASCII chmod remediation hint for path."""
    raw = str(path)
    if raw.isascii() and raw.isprintable():
        return f"chmod {mode_str} {shlex.quote(raw)}"
    return f"chmod {mode_str} <path>"


def errno_suffix(exc: OSError) -> str:
    """Return a formatted errno suffix when present on an OSError."""
    return f" (errno {exc.errno})" if exc.errno is not None else ""


def is_valid_email_addr(value: object) -> bool:
    """Return True if value is a bare ASCII local@domain email address."""
    if (
        not isinstance(value, str)
        or not value
        or not value.isascii()
        or has_control_or_line_sep(value)
        or any(ch.isspace() for ch in value)
        or any(ch in FORBIDDEN_EMAIL_CHARS for ch in value)
    ):
        return False
    parts = value.split("@")
    if len(parts) != 2:
        return False
    local, domain = parts
    if (
        not local
        or not domain
        or "." not in domain
        or domain.startswith(".")
        or domain.endswith(".")
        or ".." in domain
    ):
        return False
    return True


def sanitize_ascii_field(
    value: object, *, fallback: str, max_len: int
) -> str:
    """Keep printable 7-bit ASCII (0x20-0x7E), trim spaces, and bound length."""
    if not isinstance(value, str):
        return fallback
    cleaned = "".join(ch for ch in value if 0x20 <= ord(ch) <= 0x7E).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned if cleaned else fallback


def sanitize_hostname(value: object) -> str:
    """Sanitize a hostname field to bounded printable 7-bit ASCII."""
    return sanitize_ascii_field(
        value, fallback=UNKNOWN_HOSTNAME, max_len=MAX_HOSTNAME_CHARS
    )
