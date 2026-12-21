"""Dry-run notifier that records/prints events without external network I/O."""

from __future__ import annotations

import sys
from typing import TextIO

from ip_detector.exceptions import NotificationError
from ip_detector.notifiers.base import (
    NotificationEvent,
    _sanitize_hostname,
    _sanitize_timestamp,
    _validate_event,
)


class DryRunNotifier:
    """Safe notifier used in ``--dry-run`` mode and offline tests."""

    def __init__(self, stream: TextIO | None = None) -> None:
        self.events: list[NotificationEvent] = []
        self._stream = stream

    def notify(self, event: NotificationEvent) -> None:
        """Format and write a pure 7-bit ASCII dry-run summary line."""
        _validate_event(event)
        target = self._stream if self._stream is not None else sys.stdout

        hostname = _sanitize_hostname(event.hostname)
        detected_at = _sanitize_timestamp(event.detected_at)
        if event.previous_ip is None:
            event_kind = "INITIAL"
            previous_label = "none"
        else:
            event_kind = "CHANGED"
            previous_label = str(event.previous_ip)

        line = (
            f"[DRY-RUN] {event_kind} host={hostname} "
            f"ip={previous_label} -> {event.current_ip} at={detected_at}\n"
        )
        try:
            target.write(line)
        except (OSError, ValueError) as exc:
            detail = (
                f" (errno {exc.errno})"
                if isinstance(exc, OSError) and exc.errno is not None
                else ""
            )
            raise NotificationError(
                f"Failed to write dry-run notification output{detail}."
            ) from None

        self.events.append(event)


__all__ = ["DryRunNotifier"]
