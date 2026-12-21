"""Dry-run notifier that records/prints events without external network I/O."""

from __future__ import annotations

from ip_detector.notifiers.base import NotificationEvent


class DryRunNotifier:
    """Safe notifier used in ``--dry-run`` mode and offline tests."""

    def __init__(self) -> None:
        self.events: list[NotificationEvent] = []

    def notify(self, event: NotificationEvent) -> None:
        raise NotImplementedError("DryRunNotifier is not yet implemented.")
