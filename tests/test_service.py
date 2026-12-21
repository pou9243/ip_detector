"""Offline unit and collaborator-integration tests for IpMonitorService (M6)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone, tzinfo
import io
from ipaddress import IPv4Address, IPv6Address
import json
from pathlib import Path
import re
import socket
import stat
from typing import Any

import pytest

from ip_detector.detector import StaticIpProvider
from ip_detector.exceptions import (
    IpDetectionError,
    NotificationError,
    StateError,
)
from ip_detector.notifiers import DryRunNotifier, NotificationEvent
from ip_detector.service import (
    CheckResult,
    IpMonitorService,
    _format_utc_timestamp,
    _sanitize_hostname,
)
from ip_detector.state import (
    InMemoryStateStore,
    IpState,
    JsonFileStateStore,
    ReadOnlyStateStore,
)

_UNSET: Any = object()
_ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any test attempts a real TCP connection."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


class _NullOffsetTz(tzinfo):
    """Timezone whose utcoffset() returns None (treated as naive)."""

    def utcoffset(self, dt: datetime | None) -> timedelta | None:
        return None

    def dst(self, dt: datetime | None) -> timedelta | None:
        return None

    def tzname(self, dt: datetime | None) -> str | None:
        return None


class _FakeProvider:
    """Recorded IpProvider fake with injectable return value or exception."""

    def __init__(
        self,
        events: list[tuple[Any, ...]],
        ip: Any = IPv4Address("203.0.113.10"),
        *,
        error: BaseException | None = None,
    ) -> None:
        self._events = events
        self.ip = ip
        self.error = error

    def fetch_ip(self) -> Any:
        self._events.append(("fetch_ip",))
        if self.error is not None:
            raise self.error
        return self.ip


class _FakeStateStore:
    """Recorded StateStore fake with injectable load/save errors."""

    def __init__(
        self,
        events: list[tuple[Any, ...]],
        state: IpState | None = None,
        *,
        load_error: BaseException | None = None,
        save_error: BaseException | None = None,
        load_override: Any = _UNSET,
    ) -> None:
        self._events = events
        self.state = state
        self.load_error = load_error
        self.save_error = save_error
        self.load_override = load_override
        self.saved_states: list[IpState] = []

    def load(self) -> Any:
        self._events.append(("load",))
        if self.load_error is not None:
            raise self.load_error
        if self.load_override is not _UNSET:
            return self.load_override
        return self.state

    def save(self, state: IpState) -> None:
        self._events.append(("save", state))
        if self.save_error is not None:
            raise self.save_error
        self.state = state
        self.saved_states.append(state)


class _FakeNotifier:
    """Recorded Notifier fake with injectable delivery error."""

    def __init__(
        self,
        events: list[tuple[Any, ...]],
        *,
        error: BaseException | None = None,
    ) -> None:
        self._events = events
        self.error = error
        self.notifications: list[NotificationEvent] = []

    def notify(self, event: NotificationEvent) -> None:
        self._events.append(("notify", event))
        if self.error is not None:
            raise self.error
        self.notifications.append(event)


def _make_hostname_fn(
    events: list[tuple[Any, ...]],
    value: Any = "homeserver",
) -> Any:
    def _fn() -> Any:
        events.append(("hostname",))
        return value

    return _fn


def _make_clock_fn(
    events: list[tuple[Any, ...]],
    value: Any = datetime(2026, 12, 21, 5, 6, 7, 123456, tzinfo=timezone.utc),
) -> Any:
    def _fn() -> Any:
        events.append(("clock",))
        return value

    return _fn


# --- 1. State transitions & call ordering ---


def test_first_run_notifies_then_persists_in_order() -> None:
    events: list[tuple[Any, ...]] = []
    current_ip = IPv4Address("203.0.113.10")
    provider = _FakeProvider(events, current_ip)
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "homeserver"),
        clock=_make_clock_fn(
            events, datetime(2026, 12, 21, 5, 6, 7, 987654, tzinfo=timezone.utc)
        ),
    )

    result = service.run_once()

    expected_ts = "2026-12-21T05:06:07Z"
    expected_event = NotificationEvent(
        previous_ip=None,
        current_ip=current_ip,
        detected_at=expected_ts,
        hostname="homeserver",
    )
    expected_state = IpState(last_ip=current_ip, updated_at=expected_ts)

    assert result == CheckResult(
        previous_ip=None,
        current_ip=current_ip,
        changed=True,
        notified=True,
    )
    assert events == [
        ("fetch_ip",),
        ("load",),
        ("hostname",),
        ("clock",),
        ("notify", expected_event),
        ("save", expected_state),
    ]
    assert store.state == expected_state
    assert notifier.notifications == [expected_event]


def test_unchanged_ip_skips_hostname_clock_notify_and_save() -> None:
    events: list[tuple[Any, ...]] = []
    current_ip = IPv4Address("198.51.100.5")
    prior_state = IpState(
        last_ip=current_ip, updated_at="2026-12-20T01:02:03Z"
    )
    provider = _FakeProvider(events, current_ip)
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "homeserver"),
        clock=_make_clock_fn(events),
    )

    result = service.run_once()

    assert result == CheckResult(
        previous_ip=current_ip,
        current_ip=current_ip,
        changed=False,
        notified=False,
    )
    assert events == [("fetch_ip",), ("load",)]
    assert notifier.notifications == []
    assert store.saved_states == []
    assert store.state == prior_state


def test_changed_ip_notifies_then_persists_in_order() -> None:
    events: list[tuple[Any, ...]] = []
    old_ip = IPv4Address("198.51.100.5")
    new_ip = IPv4Address("203.0.113.10")
    prior_state = IpState(last_ip=old_ip, updated_at="2026-12-20T01:02:03Z")
    provider = _FakeProvider(events, new_ip)
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "srv\r\n01"),
        clock=_make_clock_fn(
            events,
            datetime(
                2026, 12, 21, 14, 6, 7, tzinfo=timezone(timedelta(hours=9))
            ),
        ),
    )

    result = service.run_once()

    expected_ts = "2026-12-21T05:06:07Z"
    expected_event = NotificationEvent(
        previous_ip=old_ip,
        current_ip=new_ip,
        detected_at=expected_ts,
        hostname="srv01",
    )
    expected_state = IpState(last_ip=new_ip, updated_at=expected_ts)

    assert result == CheckResult(
        previous_ip=old_ip,
        current_ip=new_ip,
        changed=True,
        notified=True,
    )
    assert events == [
        ("fetch_ip",),
        ("load",),
        ("hostname",),
        ("clock",),
        ("notify", expected_event),
        ("save", expected_state),
    ]
    assert store.state == expected_state


def test_check_result_is_frozen() -> None:
    result = CheckResult(
        previous_ip=None,
        current_ip=IPv4Address("203.0.113.10"),
        changed=True,
        notified=True,
    )
    with pytest.raises(FrozenInstanceError):
        result.notified = False  # type: ignore[misc]


@pytest.mark.parametrize(
    "addr",
    ["192.0.2.1", "198.51.100.5", "203.0.113.10"],
)
def test_rfc5737_test_net_addresses_allowed(addr: str) -> None:
    events: list[tuple[Any, ...]] = []
    ip = IPv4Address(addr)
    assert not ip.is_global
    service = IpMonitorService(
        _FakeProvider(events, ip),
        _FakeStateStore(events, None),
        _FakeNotifier(events),
        hostname_fn=_make_hostname_fn(events, "test-host"),
        clock=_make_clock_fn(events),
    )

    result = service.run_once()

    assert result.current_ip == ip
    assert result.changed is True
    assert result.notified is True


# --- 2. Failure & retry invariants ---


@pytest.mark.parametrize("prior_state", [None, IpState(IPv4Address("198.51.100.5"), "2026-12-20T00:00:00Z")])
def test_ip_detection_error_skips_load_notify_and_save(
    prior_state: IpState | None,
) -> None:
    events: list[tuple[Any, ...]] = []
    boom = IpDetectionError("all providers failed")
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, error=boom),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(IpDetectionError) as exc_info:
        service.run_once()

    assert exc_info.value is boom
    assert events == [("fetch_ip",)]
    assert notifier.notifications == []
    assert store.saved_states == []
    assert store.state == prior_state


def test_state_load_error_skips_notify_and_save() -> None:
    events: list[tuple[Any, ...]] = []
    boom = StateError("corrupt state file")
    prior_state = IpState(IPv4Address("198.51.100.5"), "2026-12-20T00:00:00Z")
    store = _FakeStateStore(events, prior_state, load_error=boom)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(StateError) as exc_info:
        service.run_once()

    assert exc_info.value is boom
    assert events == [("fetch_ip",), ("load",)]
    assert notifier.notifications == []
    assert store.saved_states == []
    assert store.state == prior_state


def test_notification_error_first_run_preserves_none_state() -> None:
    events: list[tuple[Any, ...]] = []
    boom = NotificationError("smtp unavailable")
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events, error=boom)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(NotificationError) as exc_info:
        service.run_once()

    assert exc_info.value is boom
    assert [entry[0] for entry in events] == [
        "fetch_ip",
        "load",
        "hostname",
        "clock",
        "notify",
    ]
    assert store.state is None
    assert store.saved_states == []


def test_notification_error_changed_ip_preserves_prior_state() -> None:
    events: list[tuple[Any, ...]] = []
    boom = NotificationError("smtp auth failed")
    prior_state = IpState(
        IPv4Address("198.51.100.5"), "2026-12-20T01:02:03Z"
    )
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events, error=boom)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(NotificationError) as exc_info:
        service.run_once()

    assert exc_info.value is boom
    assert [entry[0] for entry in events] == [
        "fetch_ip",
        "load",
        "hostname",
        "clock",
        "notify",
    ]
    assert store.state == prior_state
    assert store.saved_states == []


def test_unexpected_notify_error_propagates_unwrapped_and_preserves_state() -> None:
    events: list[tuple[Any, ...]] = []
    boom = RuntimeError("unexpected failure")
    prior_state = IpState(
        IPv4Address("198.51.100.5"), "2026-12-20T01:02:03Z"
    )
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events, error=boom)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(RuntimeError) as exc_info:
        service.run_once()

    assert exc_info.value is boom
    assert [entry[0] for entry in events] == [
        "fetch_ip",
        "load",
        "hostname",
        "clock",
        "notify",
    ]
    assert store.state == prior_state
    assert store.saved_states == []


@pytest.mark.parametrize(
    "prior_state",
    [None, IpState(IPv4Address("198.51.100.5"), "2026-12-20T01:02:03Z")],
)
def test_state_save_error_after_notify_propagates_and_preserves_prior(
    prior_state: IpState | None,
) -> None:
    events: list[tuple[Any, ...]] = []
    boom = StateError("disk full")
    store = _FakeStateStore(events, prior_state, save_error=boom)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(StateError) as exc_info:
        service.run_once()

    assert exc_info.value is boom
    assert [entry[0] for entry in events] == [
        "fetch_ip",
        "load",
        "hostname",
        "clock",
        "notify",
        "save",
    ]
    assert len(notifier.notifications) == 1
    assert store.state == prior_state


def test_retry_sequence_first_run_succeeds_then_unchanged() -> None:
    events: list[tuple[Any, ...]] = []
    ip = IPv4Address("203.0.113.10")
    provider = _FakeProvider(events, ip)
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events, error=NotificationError("temp failure"))
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "homeserver"),
        clock=_make_clock_fn(
            events, datetime(2026, 12, 21, 5, 6, 7, tzinfo=timezone.utc)
        ),
    )

    with pytest.raises(NotificationError):
        service.run_once()
    assert store.state is None

    notifier.error = None
    second = service.run_once()
    assert second == CheckResult(
        previous_ip=None,
        current_ip=ip,
        changed=True,
        notified=True,
    )
    assert len(notifier.notifications) == 1
    assert notifier.notifications[0].previous_ip is None
    assert store.state == IpState(
        last_ip=ip, updated_at="2026-12-21T05:06:07Z"
    )

    third = service.run_once()
    assert third == CheckResult(
        previous_ip=ip,
        current_ip=ip,
        changed=False,
        notified=False,
    )
    assert len(notifier.notifications) == 1


def test_retry_sequence_changed_ip_with_transient_lookup_error() -> None:
    events: list[tuple[Any, ...]] = []
    old_ip = IPv4Address("198.51.100.5")
    new_ip = IPv4Address("203.0.113.10")
    prior_state = IpState(last_ip=old_ip, updated_at="2026-12-20T00:00:00Z")
    provider = _FakeProvider(events, new_ip)
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events, error=NotificationError("smtp timeout"))
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "homeserver"),
        clock=_make_clock_fn(
            events, datetime(2026, 12, 21, 6, 0, 0, tzinfo=timezone.utc)
        ),
    )

    with pytest.raises(NotificationError):
        service.run_once()
    assert store.state == prior_state

    provider.error = IpDetectionError("network down")
    with pytest.raises(IpDetectionError):
        service.run_once()
    assert store.state == prior_state

    provider.error = None
    notifier.error = None
    recovered = service.run_once()
    assert recovered == CheckResult(
        previous_ip=old_ip,
        current_ip=new_ip,
        changed=True,
        notified=True,
    )
    assert len(notifier.notifications) == 1
    assert notifier.notifications[0].previous_ip == old_ip
    assert notifier.notifications[0].current_ip == new_ip
    assert store.state == IpState(
        last_ip=new_ip, updated_at="2026-12-21T06:00:00Z"
    )

    fourth = service.run_once()
    assert fourth == CheckResult(
        previous_ip=new_ip,
        current_ip=new_ip,
        changed=False,
        notified=False,
    )
    assert len(notifier.notifications) == 1


def test_flap_back_before_retry_does_not_notify_or_save() -> None:
    events: list[tuple[Any, ...]] = []
    old_ip = IPv4Address("198.51.100.5")
    new_ip = IPv4Address("203.0.113.10")
    prior_state = IpState(last_ip=old_ip, updated_at="2026-12-20T00:00:00Z")
    provider = _FakeProvider(events, new_ip)
    store = _FakeStateStore(events, prior_state)
    notifier = _FakeNotifier(events, error=NotificationError("smtp down"))
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(NotificationError):
        service.run_once()
    assert store.state == prior_state

    provider.ip = old_ip
    notifier.error = None
    result = service.run_once()
    assert result == CheckResult(
        previous_ip=old_ip,
        current_ip=old_ip,
        changed=False,
        notified=False,
    )
    assert notifier.notifications == []
    assert store.saved_states == []
    assert store.state == prior_state


def test_retry_after_save_failure_renotifies_and_persists() -> None:
    events: list[tuple[Any, ...]] = []
    old_ip = IPv4Address("198.51.100.5")
    new_ip = IPv4Address("203.0.113.10")
    prior_state = IpState(last_ip=old_ip, updated_at="2026-12-20T00:00:00Z")
    provider = _FakeProvider(events, new_ip)
    store = _FakeStateStore(
        events, prior_state, save_error=StateError("readonly fs")
    )
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        provider,
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "homeserver"),
        clock=_make_clock_fn(
            events, datetime(2026, 12, 21, 7, 0, 0, tzinfo=timezone.utc)
        ),
    )

    with pytest.raises(StateError):
        service.run_once()
    assert len(notifier.notifications) == 1
    assert store.state == prior_state

    store.save_error = None
    result = service.run_once()
    assert result == CheckResult(
        previous_ip=old_ip,
        current_ip=new_ip,
        changed=True,
        notified=True,
    )
    assert len(notifier.notifications) == 2
    assert store.state == IpState(
        last_ip=new_ip, updated_at="2026-12-21T07:00:00Z"
    )


# --- 3. Defensive boundary validation ---


@pytest.mark.parametrize(
    "bad_ip",
    ["203.0.113.10", IPv6Address("2001:db8::1"), None],
)
def test_provider_returning_invalid_value_raises_ip_detection_error(
    bad_ip: Any,
) -> None:
    events: list[tuple[Any, ...]] = []
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, bad_ip),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(IpDetectionError):
        service.run_once()

    assert events == [("fetch_ip",)]
    assert notifier.notifications == []
    assert store.saved_states == []


@pytest.mark.parametrize(
    "bad_state",
    [
        IPv4Address("198.51.100.5"),
        "bad",
        IpState(
            last_ip="198.51.100.5",  # type: ignore[arg-type]
            updated_at="2026-12-21T00:00:00Z",
        ),
    ],
)
def test_state_store_returning_invalid_object_raises_state_error(
    bad_state: Any,
) -> None:
    events: list[tuple[Any, ...]] = []
    store = _FakeStateStore(events, None, load_override=bad_state)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events),
    )

    with pytest.raises(StateError):
        service.run_once()

    assert events == [("fetch_ip",), ("load",)]
    assert notifier.notifications == []
    assert store.saved_states == []


@pytest.mark.parametrize("bad_clock_value", ["2026-12-21T00:00:00Z", 12345, None])
def test_clock_returning_non_datetime_raises_type_error(
    bad_clock_value: Any,
) -> None:
    events: list[tuple[Any, ...]] = []
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events, bad_clock_value),
    )

    with pytest.raises(TypeError):
        service.run_once()

    assert [entry[0] for entry in events] == [
        "fetch_ip",
        "load",
        "hostname",
        "clock",
    ]
    assert notifier.notifications == []
    assert store.saved_states == []


@pytest.mark.parametrize(
    "naive_dt",
    [
        datetime(2026, 12, 21, 5, 6, 7),
        datetime(2026, 12, 21, 5, 6, 7, tzinfo=_NullOffsetTz()),
    ],
)
def test_clock_returning_naive_datetime_raises_value_error(
    naive_dt: datetime,
) -> None:
    events: list[tuple[Any, ...]] = []
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events),
        clock=_make_clock_fn(events, naive_dt),
    )

    with pytest.raises(ValueError):
        service.run_once()

    assert [entry[0] for entry in events] == [
        "fetch_ip",
        "load",
        "hostname",
        "clock",
    ]
    assert notifier.notifications == []
    assert store.saved_states == []


# --- 4. Hostname sanitization & call-time resolution ---


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("homeserver", "homeserver"),
        ("node-01.lan.example", "node-01.lan.example"),
        ("  homeserver  ", "homeserver"),
        ("srv\r\n", "srv"),
        ("srv\x00host", "srvhost"),
        ("srv\thost", "srvhost"),
        ("srv\x07\x0b\x0chost", "srvhost"),
        ("srv\x1b[31m", "srv[31m"),
        ("srv\x7fhost", "srvhost"),
        ("srv\u2028host\u2029", "srvhost"),
        (
            "srv\r\nBcc: evil@example.com\x00\x1b[31m\x7f\u2028\u2029",
            "srvBcc: evil@example.com[31m",
        ),
        ("srv\x85-\u4e2d\u00e9", "srv-"),
        ("", "unknown-host"),
        ("   ", "unknown-host"),
        ("\r\n\t\x00\x7f\u2028\u2029", "unknown-host"),
        (None, "unknown-host"),
        (b"host", "unknown-host"),
        ("a" * 254 + " b" * 5, "a" * 254),
        ("a" * 300, "a" * 255),
    ],
)
def test_sanitize_hostname(raw: Any, expected: str) -> None:
    cleaned = _sanitize_hostname(raw)
    assert cleaned == expected
    assert cleaned.isascii()


def test_hostname_sanitized_in_notification_event() -> None:
    events: list[tuple[Any, ...]] = []
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        _FakeStateStore(events, None),
        notifier,
        hostname_fn=_make_hostname_fn(
            events, "srv\r\nBcc: evil@example.com\x00\u2028\u2029"
        ),
        clock=_make_clock_fn(events),
    )

    service.run_once()

    assert len(notifier.notifications) == 1
    assert notifier.notifications[0].hostname == "srvBcc: evil@example.com"
    assert notifier.notifications[0].hostname.isascii()


def test_default_hostname_fn_resolves_socket_gethostname_at_call_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    events: list[tuple[Any, ...]] = []
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        _FakeStateStore(events, None),
        notifier,
        clock=_make_clock_fn(events),
    )
    monkeypatch.setattr(socket, "gethostname", lambda: "late-bound-host\n")

    service.run_once()

    assert notifier.notifications[0].hostname == "late-bound-host"


# --- 5. UTC ISO-8601 timestamp formatting ---


@pytest.mark.parametrize(
    ("dt", "expected"),
    [
        (
            datetime(2026, 12, 21, 5, 6, 7, 987654, tzinfo=timezone.utc),
            "2026-12-21T05:06:07Z",
        ),
        (
            datetime(
                2026, 12, 21, 14, 6, 7, 500, tzinfo=timezone(timedelta(hours=9))
            ),
            "2026-12-21T05:06:07Z",
        ),
        (
            datetime(
                2026, 12, 21, 0, 6, 7, tzinfo=timezone(timedelta(hours=-5))
            ),
            "2026-12-21T05:06:07Z",
        ),
    ],
)
def test_format_utc_timestamp(dt: datetime, expected: str) -> None:
    assert _format_utc_timestamp(dt) == expected


def test_default_clock_produces_canonical_utc_timestamp() -> None:
    events: list[tuple[Any, ...]] = []
    store = _FakeStateStore(events, None)
    notifier = _FakeNotifier(events)
    service = IpMonitorService(
        _FakeProvider(events, IPv4Address("203.0.113.10")),
        store,
        notifier,
        hostname_fn=_make_hostname_fn(events, "homeserver"),
    )

    before = datetime.now(timezone.utc).replace(microsecond=0)
    service.run_once()
    after = datetime.now(timezone.utc).replace(microsecond=0)

    detected_at = notifier.notifications[0].detected_at
    assert detected_at.isascii()
    assert _ISO_UTC_RE.match(detected_at) is not None
    assert store.state is not None
    assert store.state.updated_at == detected_at

    parsed = datetime.fromisoformat(detected_at)
    assert parsed.tzinfo == timezone.utc
    assert before <= parsed <= after


# --- 6. Offline integration with real M3/M4/M5 collaborators ---


def test_integration_static_provider_in_memory_store_dry_run_notifier() -> None:
    stream = io.StringIO()
    store = InMemoryStateStore(None)
    notifier = DryRunNotifier(stream)
    ip = IPv4Address("203.0.113.10")
    service = IpMonitorService(
        StaticIpProvider(ip),
        store,
        notifier,
        hostname_fn=lambda: "homeserver",
        clock=lambda: datetime(2026, 12, 21, 5, 6, 7, tzinfo=timezone.utc),
    )

    first = service.run_once()
    assert first == CheckResult(
        previous_ip=None, current_ip=ip, changed=True, notified=True
    )
    assert store.state == IpState(
        last_ip=ip, updated_at="2026-12-21T05:06:07Z"
    )
    output_after_first = stream.getvalue()
    assert "[DRY-RUN] INITIAL host=homeserver" in output_after_first
    assert "ip=none -> 203.0.113.10 at=2026-12-21T05:06:07Z" in output_after_first
    assert len(notifier.events) == 1

    second = service.run_once()
    assert second == CheckResult(
        previous_ip=ip, current_ip=ip, changed=False, notified=False
    )
    assert stream.getvalue() == output_after_first
    assert len(notifier.events) == 1


def test_integration_read_only_state_store_creates_nothing(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    state_path = state_dir / "state.json"
    stream = io.StringIO()
    notifier = DryRunNotifier(stream)
    service = IpMonitorService(
        StaticIpProvider(IPv4Address("203.0.113.10")),
        ReadOnlyStateStore(JsonFileStateStore(state_path)),
        notifier,
        hostname_fn=lambda: "homeserver",
        clock=lambda: datetime(2026, 12, 21, 5, 6, 7, tzinfo=timezone.utc),
    )

    result = service.run_once()

    assert result == CheckResult(
        previous_ip=None,
        current_ip=IPv4Address("203.0.113.10"),
        changed=True,
        notified=True,
    )
    assert "[DRY-RUN] INITIAL" in stream.getvalue()
    assert not state_dir.exists()
    assert not state_path.exists()


def test_integration_json_file_state_store_lifecycle_and_permissions(
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "state"
    state_path = state_dir / "state.json"
    file_store = JsonFileStateStore(state_path)
    stream = io.StringIO()
    dry_run = DryRunNotifier(stream)
    ip1 = IPv4Address("198.51.100.5")
    ip2 = IPv4Address("203.0.113.10")
    ip3 = IPv4Address("192.0.2.20")

    # First run creates 0700 dir and 0600 JSON file.
    first_service = IpMonitorService(
        StaticIpProvider(ip1),
        file_store,
        dry_run,
        hostname_fn=lambda: "homeserver",
        clock=lambda: datetime(2026, 12, 21, 5, 0, 0, tzinfo=timezone.utc),
    )
    assert first_service.run_once() == CheckResult(
        previous_ip=None, current_ip=ip1, changed=True, notified=True
    )
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    raw_first = state_path.read_bytes()
    mtime_first = state_path.stat().st_mtime_ns
    ino_first = state_path.stat().st_ino
    payload_first = json.loads(raw_first.decode("utf-8"))
    assert payload_first == {
        "version": 1,
        "last_ip": "198.51.100.5",
        "updated_at": "2026-12-21T05:00:00Z",
    }

    # Unchanged run leaves file bytes, inode, and mtime_ns untouched.
    unchanged_service = IpMonitorService(
        StaticIpProvider(ip1),
        file_store,
        dry_run,
        hostname_fn=lambda: "homeserver",
        clock=lambda: datetime(2026, 12, 21, 5, 10, 0, tzinfo=timezone.utc),
    )
    assert unchanged_service.run_once() == CheckResult(
        previous_ip=ip1, current_ip=ip1, changed=False, notified=False
    )
    assert state_path.read_bytes() == raw_first
    assert state_path.stat().st_mtime_ns == mtime_first
    assert state_path.stat().st_ino == ino_first

    # Changed run updates atomically.
    changed_service = IpMonitorService(
        StaticIpProvider(ip2),
        file_store,
        dry_run,
        hostname_fn=lambda: "homeserver",
        clock=lambda: datetime(2026, 12, 21, 5, 20, 0, tzinfo=timezone.utc),
    )
    assert changed_service.run_once() == CheckResult(
        previous_ip=ip1, current_ip=ip2, changed=True, notified=True
    )
    assert stat.S_IMODE(state_path.stat().st_mode) == 0o600
    raw_second = state_path.read_bytes()
    mtime_second = state_path.stat().st_mtime_ns
    ino_second = state_path.stat().st_ino
    assert json.loads(raw_second.decode("utf-8")) == {
        "version": 1,
        "last_ip": "203.0.113.10",
        "updated_at": "2026-12-21T05:20:00Z",
    }

    # Failing notifier leaves prior file bytes, inode, and mtime_ns untouched.
    failing_service = IpMonitorService(
        StaticIpProvider(ip3),
        file_store,
        _FakeNotifier([], error=NotificationError("smtp failure")),
        hostname_fn=lambda: "homeserver",
        clock=lambda: datetime(2026, 12, 21, 5, 30, 0, tzinfo=timezone.utc),
    )
    with pytest.raises(NotificationError):
        failing_service.run_once()
    assert state_path.read_bytes() == raw_second
    assert state_path.stat().st_mtime_ns == mtime_second
    assert state_path.stat().st_ino == ino_second
