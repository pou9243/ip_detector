"""Core orchestration for IPv4 change detection and notification."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import IPv4Address
import socket
from typing import Final

from ip_detector.detector import IpProvider
from ip_detector.exceptions import IpDetectionError, StateError
from ip_detector.notifiers.base import NotificationEvent, Notifier
from ip_detector.state import IpState, StateStore

HostnameFn = Callable[[], str]
ClockFn = Callable[[], datetime]

_UNKNOWN_HOSTNAME: Final[str] = "unknown-host"
_MAX_HOSTNAME_CHARS: Final[int] = 255


@dataclass(frozen=True)
class CheckResult:
    """Outcome of a single IP check run."""

    previous_ip: IPv4Address | None
    current_ip: IPv4Address
    changed: bool
    notified: bool


def _sanitize_hostname(value: object) -> str:
    """Sanitize a hostname to bounded printable 7-bit ASCII."""
    if not isinstance(value, str):
        return _UNKNOWN_HOSTNAME
    cleaned = "".join(ch for ch in value if 0x20 <= ord(ch) <= 0x7E).strip()
    if len(cleaned) > _MAX_HOSTNAME_CHARS:
        cleaned = cleaned[:_MAX_HOSTNAME_CHARS].rstrip()
    return cleaned if cleaned else _UNKNOWN_HOSTNAME


def _format_utc_timestamp(now: datetime) -> str:
    """Format a timezone-aware datetime as canonical UTC ISO-8601."""
    if not isinstance(now, datetime):
        raise TypeError("clock must return a datetime instance.")
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError("clock must return a timezone-aware datetime.")
    utc_dt = now.astimezone(timezone.utc)
    return utc_dt.replace(tzinfo=None).isoformat(timespec="seconds") + "Z"


class IpMonitorService:
    """Coordinate IP detection, state comparison, notification, and persistence."""

    def __init__(
        self,
        provider: IpProvider,
        state_store: StateStore,
        notifier: Notifier,
        *,
        hostname_fn: HostnameFn | None = None,
        clock: ClockFn | None = None,
    ) -> None:
        self.provider = provider
        self.state_store = state_store
        self.notifier = notifier
        self._hostname_fn = hostname_fn
        self._clock = clock

    def run_once(self) -> CheckResult:
        """Execute a single detection-and-notification cycle."""
        current_ip = self.provider.fetch_ip()
        if not isinstance(current_ip, IPv4Address):
            raise IpDetectionError("IP provider returned a non-IPv4 address.")

        previous_state = self.state_store.load()
        if previous_state is None:
            previous_ip: IPv4Address | None = None
        elif isinstance(previous_state, IpState) and isinstance(
            previous_state.last_ip, IPv4Address
        ):
            previous_ip = previous_state.last_ip
        else:
            raise StateError("State store returned an invalid state object.")

        if previous_ip is not None and previous_ip == current_ip:
            return CheckResult(
                previous_ip=previous_ip,
                current_ip=current_ip,
                changed=False,
                notified=False,
            )

        hostname_fn = (
            self._hostname_fn
            if self._hostname_fn is not None
            else socket.gethostname
        )
        clock = (
            self._clock
            if self._clock is not None
            else (lambda: datetime.now(timezone.utc))
        )
        hostname = _sanitize_hostname(hostname_fn())
        detected_at = _format_utc_timestamp(clock())

        event = NotificationEvent(
            previous_ip=previous_ip,
            current_ip=current_ip,
            detected_at=detected_at,
            hostname=hostname,
        )
        self.notifier.notify(event)
        self.state_store.save(
            IpState(last_ip=current_ip, updated_at=detected_at)
        )
        return CheckResult(
            previous_ip=previous_ip,
            current_ip=current_ip,
            changed=True,
            notified=True,
        )


__all__ = ["CheckResult", "HostnameFn", "ClockFn", "IpMonitorService"]
