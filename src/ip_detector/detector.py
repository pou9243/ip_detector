"""Public IPv4 detection via multi-provider HTTPS echo with fallback."""

from __future__ import annotations

from ipaddress import IPv4Address
from typing import Protocol


class IpProvider(Protocol):
    """Protocol for fetching the current public IPv4 address."""

    def fetch_ip(self) -> IPv4Address:
        """Return the detected IPv4 address or raise an error on failure."""
        ...


class HttpsEchoIpProvider:
    """Query IPv4-specific HTTPS echo endpoints sequentially with fallback."""

    def __init__(self, providers: tuple[str, ...], timeout_seconds: float = 5.0) -> None:
        self.providers = providers
        self.timeout_seconds = timeout_seconds

    def fetch_ip(self) -> IPv4Address:
        raise NotImplementedError("HTTPS IPv4 lookup is not yet implemented.")


class StaticIpProvider:
    """Return a fixed IPv4 address for dry-run and unit testing."""

    def __init__(self, ip: IPv4Address) -> None:
        self.ip = ip

    def fetch_ip(self) -> IPv4Address:
        return self.ip
