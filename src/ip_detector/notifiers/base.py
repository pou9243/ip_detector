"""Base protocol, event model, and shared helpers for notification backends."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Final, Protocol

from ip_detector._validation import (
    MAX_HOSTNAME_CHARS as _MAX_HOSTNAME_CHARS,
    UNKNOWN_HOSTNAME as _UNKNOWN_HOSTNAME,
    sanitize_ascii_field as _sanitize_ascii_field,
    sanitize_hostname as _sanitize_hostname,
)
from ip_detector.exceptions import NotificationError

_UNKNOWN_TIMESTAMP: Final[str] = "unknown-time"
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
