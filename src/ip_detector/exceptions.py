"""Custom exception hierarchy and exit code mapping for ip_detector."""

from __future__ import annotations

from typing import ClassVar, Final

EXIT_OK: Final[int] = 0
EXIT_RUNTIME_ERROR: Final[int] = 1
EXIT_USAGE_ERROR: Final[int] = 2
EXIT_CONFIG_ERROR: Final[int] = 3
EXIT_IP_DETECTION_ERROR: Final[int] = 4
EXIT_NOTIFICATION_ERROR: Final[int] = 5
EXIT_STATE_ERROR: Final[int] = 6


class IpDetectorError(Exception):
    """Base class for all domain errors in ip_detector."""

    exit_code: ClassVar[int] = EXIT_RUNTIME_ERROR


class ConfigError(IpDetectorError):
    """Configuration parsing, validation, secret, or permission error (Exit 3)."""

    exit_code: ClassVar[int] = EXIT_CONFIG_ERROR


class IpDetectionError(IpDetectorError):
    """Public IPv4 detection failed across all configured providers (Exit 4)."""

    exit_code: ClassVar[int] = EXIT_IP_DETECTION_ERROR


class NotificationError(IpDetectorError):
    """Notification delivery failed (Exit 5)."""

    exit_code: ClassVar[int] = EXIT_NOTIFICATION_ERROR


class StateError(IpDetectorError):
    """State persistence read, validation, permission, or write error (Exit 6)."""

    exit_code: ClassVar[int] = EXIT_STATE_ERROR


def exit_code_for(exc: BaseException) -> int:
    """Return the deterministic CLI exit code for an exception."""
    if isinstance(exc, IpDetectorError):
        return exc.exit_code
    return EXIT_RUNTIME_ERROR


__all__ = [
    "EXIT_OK",
    "EXIT_RUNTIME_ERROR",
    "EXIT_USAGE_ERROR",
    "EXIT_CONFIG_ERROR",
    "EXIT_IP_DETECTION_ERROR",
    "EXIT_NOTIFICATION_ERROR",
    "EXIT_STATE_ERROR",
    "IpDetectorError",
    "ConfigError",
    "IpDetectionError",
    "NotificationError",
    "StateError",
    "exit_code_for",
]
