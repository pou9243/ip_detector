"""Email/SMTP notification backend using Python's standard smtplib."""

from __future__ import annotations

from ip_detector.config import SmtpConfig
from ip_detector.notifiers.base import NotificationEvent


class SmtpNotifier:
    """Send IP change notifications over SMTP (STARTTLS or SMTPS)."""

    def __init__(self, config: SmtpConfig) -> None:
        self.config = config

    def notify(self, event: NotificationEvent) -> None:
        raise NotImplementedError("SmtpNotifier is not yet implemented.")
