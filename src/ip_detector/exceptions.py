"""Custom exception hierarchy for ip_detector."""

from __future__ import annotations


class IpDetectorError(Exception):
    """Base class for all domain errors in ip_detector."""


class ConfigError(IpDetectorError):
    """Configuration parsing, validation, secret, or permission error (Exit 3)."""


class IpDetectionError(IpDetectorError):
    """Public IPv4 detection failed across all configured providers (Exit 4)."""


class NotificationError(IpDetectorError):
    """Notification delivery failed (Exit 5)."""


class StateError(IpDetectorError):
    """State persistence read, validation, permission, or write error (Exit 6)."""
