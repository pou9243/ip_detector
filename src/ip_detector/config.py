"""TOML configuration loading and permission validation."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class SmtpConfig:
    """SMTP notification settings."""

    host: str
    port: int
    security: str
    username: str
    password: str = field(repr=False)
    from_addr: str
    to_addrs: tuple[str, ...]
    subject_prefix: str = "[ip-detector]"
    timeout_seconds: float = 15.0


@dataclass(frozen=True)
class AppConfig:
    """Top-level application configuration."""

    providers: tuple[str, ...]
    timeout_seconds: float
    state_path: Path
    notifier_backend: str
    smtp: SmtpConfig | None = None


def load_config(path: Path, *, require_secrets: bool = True) -> AppConfig:
    """Load and validate application configuration from a TOML file."""
    raise NotImplementedError("Configuration loader is not yet implemented.")
