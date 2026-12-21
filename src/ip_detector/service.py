"""Core orchestration for IPv4 change detection and notification."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address

from ip_detector.detector import IpProvider
from ip_detector.notifiers.base import Notifier
from ip_detector.state import StateStore


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a single IP check run."""

    previous_ip: IPv4Address | None
    current_ip: IPv4Address
    changed: bool
    notified: bool


class IpMonitorService:
    """Coordinate IP detection, state comparison, notification, and persistence."""

    def __init__(
        self,
        provider: IpProvider,
        state_store: StateStore,
        notifier: Notifier,
    ) -> None:
        self.provider = provider
        self.state_store = state_store
        self.notifier = notifier

    def run_once(self) -> CheckResult:
        """Execute a single detection-and-notification cycle."""
        raise NotImplementedError("IP monitor service is not yet implemented.")
