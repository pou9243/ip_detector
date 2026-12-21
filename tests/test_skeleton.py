"""Smoke tests verifying the skeleton package structure is importable."""

from __future__ import annotations

import socket

import pytest

import ip_detector
from ip_detector import cli, config, detector, exceptions, service, state
from ip_detector.notifiers import DryRunNotifier, NotificationEvent, SmtpNotifier


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def test_skeleton_modules_importable() -> None:
    assert ip_detector.__version__ == "0.1.0"
    assert cli.build_parser() is not None
    assert hasattr(config, "load_config")
    assert hasattr(detector, "HttpsEchoIpProvider")
    assert hasattr(exceptions, "IpDetectorError")
    assert hasattr(state, "JsonFileStateStore")
    assert hasattr(service, "IpMonitorService")
    assert DryRunNotifier is not None
    assert NotificationEvent is not None
    assert SmtpNotifier is not None
