"""Base protocol, event model, and shared helpers for notification backends."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Final, Protocol

from ip_detector.exceptions import NotificationError

_UNKNOWN_HOSTNAME: Final[str] = "unknown-host"
_UNKNOWN_TIMESTAMP: Final[str] = "unknown-time"
_MAX_HOSTNAME_CHARS: Final[int] = 255
_MAX_TIMESTAMP_CHARS: Final[int] = 64
_MAX_SUBJECT_PREFIX_CHARS: Final[int] = 128


@dataclass(frozen=True)
class NotificationEvent:
    """Payload describing an initial or changed public IPv4 address."""

    previous_ip: IPv4Address | None
    current_ip: IPv4Address
    detected_at: str
    hostname: str


class Notifier(Protocol):
    """Protocol implemented by all notification channels."""

    def notify(self, event: NotificationEvent) -> None:
        """Deliver the notification event or raise on failure."""
        ...


def _validate_event(event: NotificationEvent) -> None:
    """Validate event type and IPv4 address fields before notification."""
    if not isinstance(event, NotificationEvent):
        raise NotificationError(
            "Notification event must be a NotificationEvent instance."
        )
    if not isinstance(event.current_ip, IPv4Address):
        raise NotificationError(
            "Notification event current_ip must be an IPv4Address."
        )
    if event.previous_ip is not None and not isinstance(
        event.previous_ip, IPv4Address
    ):
        raise NotificationError(
            "Notification event previous_ip must be an IPv4Address or None."
        )


def _sanitize_ascii_field(
    value: object, *, fallback: str, max_len: int
) -> str:
    """Keep printable 7-bit ASCII (0x20-0x7E), trim spaces, and bound length."""
    if not isinstance(value, str):
        return fallback
    cleaned = "".join(ch for ch in value if 0x20 <= ord(ch) <= 0x7E).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned if cleaned else fallback


def _sanitize_hostname(value: object) -> str:
    """Sanitize a hostname field to bounded printable 7-bit ASCII."""
    return _sanitize_ascii_field(
        value, fallback=_UNKNOWN_HOSTNAME, max_len=_MAX_HOSTNAME_CHARS
    )


def _sanitize_timestamp(value: object) -> str:
    """Sanitize a timestamp field to bounded printable 7-bit ASCII."""
    return _sanitize_ascii_field(
        value, fallback=_UNKNOWN_TIMESTAMP, max_len=_MAX_TIMESTAMP_CHARS
    )


def _sanitize_subject_prefix(value: object) -> str:
    """Sanitize an email subject prefix to bounded printable 7-bit ASCII."""
    return _sanitize_ascii_field(
        value, fallback="", max_len=_MAX_SUBJECT_PREFIX_CHARS
    )


__all__ = ["NotificationEvent", "Notifier"]
