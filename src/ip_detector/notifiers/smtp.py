"""Email/SMTP notification backend using Python's standard smtplib."""

from __future__ import annotations

import base64
import math
import re
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate
from typing import Final

from ip_detector._validation import (
    FORBIDDEN_PASSWORD_CHARS as _FORBIDDEN_PASSWORD_CHARS,
    UNICODE_LINE_SEPARATORS as _UNICODE_LINE_SEPARATORS,
    has_control_or_line_sep as _has_control_or_line_sep,
    is_valid_email_addr as _is_valid_email_addr,
)
from ip_detector.config import (
    ALLOWED_SMTP_SECURITY,
    MAX_PORT,
    MIN_PORT,
    SmtpConfig,
)
from ip_detector.exceptions import NotificationError
from ip_detector.notifiers.base import (
    NotificationEvent,
    _sanitize_hostname,
    _sanitize_subject_prefix,
    _sanitize_timestamp,
    _validate_event,
)

_REDACTED: Final[str] = "***REDACTED***"
_MAX_ERROR_DETAIL_CHARS: Final[int] = 240


def _validate_email_addr(value: object, *, field_name: str) -> None:
    """Validate a bare ASCII local@domain email address matching config.py rules."""
    if not _is_valid_email_addr(value):
        raise NotificationError(
            f"Invalid SMTP {field_name}: must be a bare ASCII local@domain "
            "email address without whitespace or control characters."
        )


def _validate_smtp_config(config: SmtpConfig) -> float:
    """Defensively validate SmtpConfig fields and return timeout as float."""
    if not isinstance(config, SmtpConfig):
        raise NotificationError(
            "SMTP notifier configuration must be an SmtpConfig instance."
        )
    if (
        not isinstance(config.security, str)
        or config.security not in ALLOWED_SMTP_SECURITY
    ):
        raise NotificationError(
            "Unsupported SMTP security mode; expected 'starttls' or 'smtps'."
        )
    if (
        not isinstance(config.host, str)
        or not config.host
        or _has_control_or_line_sep(config.host)
        or any(ch.isspace() for ch in config.host)
    ):
        raise NotificationError(
            "Invalid SMTP host: must be a non-empty hostname or IP "
            "without whitespace or control characters."
        )
    if type(config.port) is not int or not (MIN_PORT <= config.port <= MAX_PORT):
        raise NotificationError(
            f"Invalid SMTP port: must be an integer between {MIN_PORT} and {MAX_PORT}."
        )
    if isinstance(config.timeout_seconds, bool) or not isinstance(
        config.timeout_seconds, (int, float)
    ):
        raise NotificationError(
            "Invalid SMTP timeout_seconds: must be a finite positive number."
        )
    try:
        timeout = float(config.timeout_seconds)
    except OverflowError:
        raise NotificationError(
            "Invalid SMTP timeout_seconds: must be a finite positive number."
        ) from None
    if not math.isfinite(timeout) or timeout <= 0.0:
        raise NotificationError(
            "Invalid SMTP timeout_seconds: must be a finite positive number."
        )
    if (
        not isinstance(config.username, str)
        or not config.username.strip()
        or _has_control_or_line_sep(config.username)
    ):
        raise NotificationError(
            "Invalid SMTP username: must be a non-empty string "
            "without control characters."
        )
    if (
        not isinstance(config.password, str)
        or config.password == ""
        or any(ch in _FORBIDDEN_PASSWORD_CHARS for ch in config.password)
    ):
        raise NotificationError(
            "Invalid SMTP password: must be a non-empty string "
            "without CR, LF, or NUL characters."
        )
    _validate_email_addr(config.from_addr, field_name="from_addr")
    if not isinstance(config.to_addrs, (tuple, list)) or not config.to_addrs:
        raise NotificationError(
            "Invalid SMTP to_addrs: must be a non-empty sequence of email addresses."
        )
    for idx, addr in enumerate(config.to_addrs):
        _validate_email_addr(addr, field_name=f"to_addrs[{idx}]")
    return timeout


def _build_message(config: SmtpConfig, event: NotificationEvent) -> EmailMessage:
    """Build an RFC-compliant pure 7-bit ASCII plain-text EmailMessage."""
    hostname = _sanitize_hostname(event.hostname)
    detected_at = _sanitize_timestamp(event.detected_at)
    prefix = _sanitize_subject_prefix(config.subject_prefix)

    if event.previous_ip is None:
        subject_text = f"Initial public IPv4 detected on {hostname}"
        body = "\n".join(
            [
                "Initial public IPv4 address detected.",
                "",
                f"Hostname: {hostname}",
                "Previous IPv4: none (first run)",
                f"Current IPv4: {event.current_ip}",
                f"Detected at (UTC): {detected_at}",
                "",
            ]
        )
    else:
        subject_text = f"Public IPv4 changed on {hostname}"
        body = "\n".join(
            [
                "Public IPv4 address changed.",
                "",
                f"Hostname: {hostname}",
                f"Previous IPv4: {event.previous_ip}",
                f"Current IPv4: {event.current_ip}",
                f"Detected at (UTC): {detected_at}",
                "",
            ]
        )

    subject = f"{prefix} {subject_text}" if prefix else subject_text

    msg = EmailMessage()
    msg["From"] = config.from_addr
    msg["To"] = ", ".join(config.to_addrs)
    msg["Date"] = formatdate(usegmt=True)
    msg["Subject"] = subject
    msg.set_content(body, subtype="plain", charset="utf-8")
    return msg


def _build_redaction_pattern(
    secret: str, username: str
) -> re.Pattern[str] | None:
    """Compile a longest-first regex matching raw and encoded secret forms."""
    if not secret:
        return None

    candidates: set[str] = {secret}

    repr_inner = repr(secret)[1:-1]
    ascii_inner = ascii(secret)[1:-1]
    candidates.add(repr_inner)
    candidates.add(ascii_inner)
    candidates.add(repr_inner.replace("'", "\\'"))
    candidates.add(repr_inner.replace('"', '\\"'))
    candidates.add(ascii_inner.replace("'", "\\'"))
    candidates.add(ascii_inner.replace('"', '\\"'))

    bs_escaped = secret.replace("\\", "\\\\")
    candidates.add(bs_escaped)
    candidates.add(bs_escaped.replace("'", "\\'"))
    candidates.add(bs_escaped.replace('"', '\\"'))

    utf8_bytes = secret.encode("utf-8", errors="surrogatepass")
    bytes_repr_inner = repr(utf8_bytes)[2:-1]
    candidates.add(bytes_repr_inner)
    candidates.add(bytes_repr_inner.replace("'", "\\'"))
    candidates.add(bytes_repr_inner.replace('"', '\\"'))

    hex_parts: list[str] = []
    for byte in utf8_bytes:
        if byte == ord("\\"):
            hex_parts.append("\\\\")
        elif 0x20 <= byte <= 0x7E:
            hex_parts.append(chr(byte))
        else:
            hex_parts.append(f"\\x{byte:02x}")
    bytes_hex = "".join(hex_parts)
    candidates.add(bytes_hex)
    candidates.add(bytes_hex.replace("'", "\\'"))
    candidates.add(bytes_hex.replace('"', '\\"'))

    login_b64 = base64.b64encode(utf8_bytes).decode("ascii")
    candidates.add(login_b64)
    unpadded_login = login_b64.rstrip("=")
    if len(unpadded_login) >= 4:
        candidates.add(unpadded_login)
    if username:
        auth_plain = (
            b"\x00"
            + username.encode("utf-8", errors="surrogatepass")
            + b"\x00"
            + utf8_bytes
        )
        plain_b64 = base64.b64encode(auth_plain).decode("ascii")
        candidates.add(plain_b64)
        unpadded_plain = plain_b64.rstrip("=")
        if len(unpadded_plain) >= 4:
            candidates.add(unpadded_plain)

    ordered = sorted((item for item in candidates if item), key=len, reverse=True)
    return re.compile("|".join(re.escape(item) for item in ordered))


def _format_error_detail(
    exc: BaseException,
    *,
    secret: str,
    username: str,
) -> str:
    """Return a secret-scrubbed, pure 7-bit ASCII, bounded error summary."""
    raw = str(exc)
    pattern = _build_redaction_pattern(secret, username)
    if pattern is not None:
        raw = pattern.sub(_REDACTED, raw)

    normalized_chars: list[str] = []
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or ch in _UNICODE_LINE_SEPARATORS:
            normalized_chars.append(" ")
        elif code > 0x7E:
            normalized_chars.append(ch.encode("unicode_escape").decode("ascii"))
        else:
            normalized_chars.append(ch)

    collapsed = " ".join("".join(normalized_chars).split())
    if len(collapsed) > _MAX_ERROR_DETAIL_CHARS:
        return collapsed[:_MAX_ERROR_DETAIL_CHARS].rstrip() + "..."
    return collapsed


def _wrap_smtp_error(
    exc: BaseException,
    *,
    secret: str,
    username: str,
) -> NotificationError:
    """Wrap an SMTP or transport exception in a scrubbed NotificationError."""
    exc_name = type(exc).__name__
    detail = _format_error_detail(exc, secret=secret, username=username)
    if detail:
        return NotificationError(
            f"SMTP notification failed ({exc_name}): {detail}"
        )
    return NotificationError(f"SMTP notification failed ({exc_name}).")


class SmtpNotifier:
    """Send IP change notifications over SMTP (STARTTLS or SMTPS)."""

    def __init__(
        self,
        config: SmtpConfig,
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self.config = config
        self._ssl_context = ssl_context

    def notify(self, event: NotificationEvent) -> None:
        """Deliver the notification event over verified TLS SMTP."""
        _validate_event(event)
        timeout = _validate_smtp_config(self.config)
        cfg = self.config
        message = _build_message(cfg, event)

        try:
            ssl_ctx = (
                self._ssl_context
                if self._ssl_context is not None
                else ssl.create_default_context()
            )
            if cfg.security == "starttls":
                with smtplib.SMTP(
                    cfg.host, cfg.port, timeout=timeout
                ) as client:
                    client.ehlo()
                    client.starttls(context=ssl_ctx)
                    client.ehlo()
                    client.login(cfg.username, cfg.password)
                    refused = client.send_message(message)
            else:
                with smtplib.SMTP_SSL(
                    cfg.host, cfg.port, timeout=timeout, context=ssl_ctx
                ) as client:
                    client.login(cfg.username, cfg.password)
                    refused = client.send_message(message)
        except (
            smtplib.SMTPException,
            ssl.SSLError,
            TimeoutError,
            EOFError,
            OSError,
            ValueError,
        ) as exc:
            raise _wrap_smtp_error(
                exc, secret=cfg.password, username=cfg.username
            ) from None

        if isinstance(refused, dict) and refused:
            raise NotificationError(
                f"SMTP server refused {len(refused)} recipient(s)."
            )


__all__ = ["SmtpNotifier"]
