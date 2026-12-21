"""Atomic JSON state persistence for the last known IPv4 address."""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path
from typing import Protocol


@dataclass(frozen=True)
class IpState:
    """Persisted IP detection state."""

    last_ip: IPv4Address
    updated_at: str


class StateStore(Protocol):
    """Protocol for reading and writing the last known IPv4 state."""

    def load(self) -> IpState | None:
        """Load the stored state, or return None if no state exists yet."""
        ...

    def save(self, state: IpState) -> None:
        """Persist the updated state atomically."""
        ...


class JsonFileStateStore:
    """JSON file-backed state store enforcing 0600 permissions and atomic writes."""

    def __init__(self, path: Path) -> None:
        self.path = path

    def load(self) -> IpState | None:
        raise NotImplementedError("State loading is not yet implemented.")

    def save(self, state: IpState) -> None:
        raise NotImplementedError("State saving is not yet implemented.")
