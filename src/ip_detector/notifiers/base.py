"""Base protocol and event model for notification backends."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from typing import Protocol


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
