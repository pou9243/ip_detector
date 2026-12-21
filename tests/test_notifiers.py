"""Offline unit tests for DryRunNotifier and SmtpNotifier (Milestone M5)."""

from __future__ import annotations

import base64
import io
import smtplib
import socket
import ssl
import sys
from dataclasses import replace
from email.message import EmailMessage
from ipaddress import IPv4Address, IPv6Address
from typing import Any

import pytest

from ip_detector.config import SmtpConfig
from ip_detector.exceptions import NotificationError
from ip_detector.notifiers import (
    DryRunNotifier,
    NotificationEvent,
    Notifier,
    SmtpNotifier,
)


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail immediately if any test attempts a real TCP connection."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _make_config(**overrides: Any) -> SmtpConfig:
    defaults: dict[str, Any] = {
        "host": "smtp.example.com",
        "port": 587,
        "security": "starttls",
        "username": "user@example.com",
        "password": "s3cr3t-password",
        "from_addr": "alerts@example.com",
        "to_addrs": ("admin@example.com",),
        "subject_prefix": "[ip-detector]",
        "timeout_seconds": 12.5,
    }
    defaults.update(overrides)
    return SmtpConfig(**defaults)


def _make_event(**overrides: Any) -> NotificationEvent:
    defaults: dict[str, Any] = {
        "previous_ip": IPv4Address("198.51.100.5"),
        "current_ip": IPv4Address("203.0.113.10"),
        "detected_at": "2026-12-21T12:00:00Z",
        "hostname": "homeserver",
    }
    defaults.update(overrides)
    return NotificationEvent(**defaults)


class _FakeSmtpRecorder:
    """Shared recorder simulating smtplib.SMTP / SMTP_SSL context managers."""

    def __init__(self) -> None:
        self.calls: list[tuple[Any, ...]] = []
        self.messages: list[EmailMessage] = []
        self.exited: bool = False
        self.debug_called: bool = False
        self.fail_on: dict[str, BaseException] = {}
        self.send_return: Any = {}

    def _make_client(self, init_tag: tuple[Any, ...]) -> _FakeSmtpClient:
        self.calls.append(init_tag)
        if "init" in self.fail_on:
            raise self.fail_on["init"]
        return _FakeSmtpClient(self)


class _FakeSmtpClient:
    def __init__(self, recorder: _FakeSmtpRecorder) -> None:
        self._recorder = recorder

    def __enter__(self) -> _FakeSmtpClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        self._recorder.exited = True
        self._recorder.calls.append(("exit",))
        return False

    def set_debuglevel(self, level: int) -> None:
        self._recorder.debug_called = True
        raise AssertionError("set_debuglevel must never be called.")

    def ehlo(self) -> tuple[int, bytes]:
        self._recorder.calls.append(("ehlo",))
        if "ehlo" in self._recorder.fail_on:
            raise self._recorder.fail_on["ehlo"]
        return (250, b"ok")

    def starttls(self, *, context: ssl.SSLContext | None = None) -> tuple[int, bytes]:
        self._recorder.calls.append(("starttls", context))
        if "starttls" in self._recorder.fail_on:
            raise self._recorder.fail_on["starttls"]
        return (220, b"ready")

    def login(self, user: str, password: str) -> tuple[int, bytes]:
        self._recorder.calls.append(("login", user, password))
        if "login" in self._recorder.fail_on:
            raise self._recorder.fail_on["login"]
        return (235, b"authenticated")

    def send_message(self, msg: EmailMessage) -> Any:
        self._recorder.calls.append(("send_message", msg))
        self._recorder.messages.append(msg)
        if "send_message" in self._recorder.fail_on:
            raise self._recorder.fail_on["send_message"]
        return self._recorder.send_return


def _patch_smtp(
    monkeypatch: pytest.MonkeyPatch, recorder: _FakeSmtpRecorder
) -> None:
    def _smtp(host: str, port: int, timeout: float | None = None) -> _FakeSmtpClient:
        return recorder._make_client(("init", host, port, timeout))

    def _smtp_ssl(
        host: str,
        port: int,
        timeout: float | None = None,
        context: ssl.SSLContext | None = None,
    ) -> _FakeSmtpClient:
        return recorder._make_client(("init_ssl", host, port, timeout, context))

    monkeypatch.setattr(smtplib, "SMTP", _smtp)
    monkeypatch.setattr(smtplib, "SMTP_SSL", _smtp_ssl)


# ---------------------------------------------------------------------------
# DryRunNotifier tests
# ---------------------------------------------------------------------------


def test_dry_run_notifier_initial_and_changed_output_and_accumulation() -> None:
    stream = io.StringIO()
    notifier: Notifier = DryRunNotifier(stream=stream)
    assert isinstance(notifier, DryRunNotifier)

    initial_event = _make_event(previous_ip=None)
    changed_event = _make_event(
        previous_ip=IPv4Address("198.51.100.5"),
        current_ip=IPv4Address("203.0.113.20"),
        detected_at="2026-12-21T12:10:00Z",
    )

    notifier.notify(initial_event)
    notifier.notify(changed_event)

    assert notifier.events == [initial_event, changed_event]
    output = stream.getvalue()
    assert output.isascii()
    lines = output.splitlines(keepends=True)
    assert lines == [
        (
            "[DRY-RUN] INITIAL host=homeserver "
            "ip=none -> 203.0.113.10 at=2026-12-21T12:00:00Z\n"
        ),
        (
            "[DRY-RUN] CHANGED host=homeserver "
            "ip=198.51.100.5 -> 203.0.113.20 at=2026-12-21T12:10:00Z\n"
        ),
    ]


def test_dry_run_notifier_resolves_stdout_at_call_time(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    notifier = DryRunNotifier()
    captured = io.StringIO()
    monkeypatch.setattr(sys, "stdout", captured)

    event = _make_event(previous_ip=None)
    notifier.notify(event)

    assert captured.getvalue() == (
        "[DRY-RUN] INITIAL host=homeserver "
        "ip=none -> 203.0.113.10 at=2026-12-21T12:00:00Z\n"
    )
    assert notifier.events == [event]


def test_dry_run_notifier_sanitizes_hostname_and_timestamp() -> None:
    stream = io.StringIO()
    notifier = DryRunNotifier(stream=stream)
    event = _make_event(
        hostname="srv\r\n\x00\x1b[31m\x7f\u2028\u2029\u4e2d",
        detected_at="2026\r\n\x00\x7f\u2028\u00e9-12-21T12:00:00Z",
    )

    notifier.notify(event)
    line = stream.getvalue()
    assert line.isascii()
    assert line.count("\n") == 1
    assert "\r" not in line
    assert "\x00" not in line
    assert "\x1b" not in line
    assert "\x7f" not in line
    assert "host=srv[31m" in line
    assert "at=2026-12-21T12:00:00Z" in line


@pytest.mark.parametrize(
    "bad_hostname,expected_hostname,bad_ts,expected_ts",
    [
        ("", "unknown-host", "", "unknown-time"),
        ("   \r\n\t\x00\u2028  ", "unknown-host", "\u2029\x7f", "unknown-time"),
        (None, "unknown-host", 12345, "unknown-time"),
        (
            "a" * 254 + " b" * 5,
            "a" * 254,
            "t" * 63 + " z" * 5,
            "t" * 63,
        ),
    ],
)
def test_dry_run_notifier_fallbacks_and_truncation(
    bad_hostname: Any,
    expected_hostname: str,
    bad_ts: Any,
    expected_ts: str,
) -> None:
    stream = io.StringIO()
    notifier = DryRunNotifier(stream=stream)
    event = _make_event(hostname=bad_hostname, detected_at=bad_ts)

    notifier.notify(event)
    line = stream.getvalue()
    assert line == (
        f"[DRY-RUN] CHANGED host={expected_hostname} "
        f"ip=198.51.100.5 -> 203.0.113.10 at={expected_ts}\n"
    )


@pytest.mark.parametrize(
    "bad_event",
    [
        "not-an-event",
        _make_event(current_ip="203.0.113.10"),
        _make_event(current_ip=IPv6Address("2001:db8::1")),
        _make_event(previous_ip="198.51.100.5"),
        _make_event(previous_ip=IPv6Address("2001:db8::2")),
    ],
)
def test_dry_run_notifier_rejects_invalid_event(bad_event: Any) -> None:
    stream = io.StringIO()
    notifier = DryRunNotifier(stream=stream)

    with pytest.raises(NotificationError):
        notifier.notify(bad_event)

    assert notifier.events == []
    assert stream.getvalue() == ""


@pytest.mark.parametrize(
    "write_error",
    [
        OSError(28, "No space left on device"),
        OSError("broken pipe"),
        ValueError("I/O operation on closed file."),
    ],
)
def test_dry_run_notifier_wraps_stream_oserror_without_recording_event(
    write_error: Exception,
) -> None:
    class _FailingStream:
        def write(self, _data: str) -> int:
            raise write_error

    notifier = DryRunNotifier(stream=_FailingStream())  # type: ignore[arg-type]
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    assert exc_info.value.__cause__ is None
    assert str(exc_info.value).isascii()
    assert notifier.events == []


# ---------------------------------------------------------------------------
# SmtpNotifier handshake, TLS, message, and validation tests
# ---------------------------------------------------------------------------


def test_smtp_notifier_starttls_handshake_order_and_default_ssl_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    fake_ctx = object()
    ctx_calls: list[int] = []

    def _create_ctx() -> Any:
        ctx_calls.append(1)
        return fake_ctx

    monkeypatch.setattr(ssl, "create_default_context", _create_ctx)

    cfg = _make_config(security="starttls", port=587, timeout_seconds=10)
    notifier: Notifier = SmtpNotifier(cfg)
    event = _make_event(previous_ip=None)
    notifier.notify(event)

    assert ctx_calls == [1]
    assert recorder.exited is True
    assert recorder.debug_called is False
    assert [step[0] for step in recorder.calls] == [
        "init",
        "ehlo",
        "starttls",
        "ehlo",
        "login",
        "send_message",
        "exit",
    ]
    assert recorder.calls[0] == ("init", "smtp.example.com", 587, 10.0)
    assert isinstance(recorder.calls[0][3], float)
    assert recorder.calls[2] == ("starttls", fake_ctx)
    assert recorder.calls[4] == ("login", "user@example.com", "s3cr3t-password")


def test_smtp_notifier_smtps_handshake_order_and_injected_ssl_context(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    injected_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    def _unexpected_default_ctx() -> Any:
        raise AssertionError("create_default_context should not be called.")

    monkeypatch.setattr(ssl, "create_default_context", _unexpected_default_ctx)

    cfg = _make_config(security="smtps", port=465, timeout_seconds=7.5)
    notifier = SmtpNotifier(cfg, ssl_context=injected_ctx)
    notifier.notify(_make_event())

    assert recorder.exited is True
    assert recorder.debug_called is False
    assert [step[0] for step in recorder.calls] == [
        "init_ssl",
        "login",
        "send_message",
        "exit",
    ]
    assert recorder.calls[0] == (
        "init_ssl",
        "smtp.example.com",
        465,
        7.5,
        injected_ctx,
    )
    assert recorder.calls[1] == ("login", "user@example.com", "s3cr3t-password")


@pytest.mark.parametrize("fail_step", ["starttls", "login", "send_message"])
def test_smtp_notifier_exits_context_manager_on_error(
    monkeypatch: pytest.MonkeyPatch, fail_step: str
) -> None:
    recorder = _FakeSmtpRecorder()
    recorder.fail_on[fail_step] = smtplib.SMTPServerDisconnected("lost link")
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    notifier = SmtpNotifier(_make_config())
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    assert recorder.exited is True
    assert exc_info.value.__cause__ is None


def test_smtp_notifier_message_templates_and_multi_recipient(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    cfg = _make_config(
        to_addrs=("admin1@example.com", "admin2@example.com"),
        subject_prefix="[home]",
    )
    notifier = SmtpNotifier(cfg)

    notifier.notify(_make_event(previous_ip=None))
    notifier.notify(_make_event(previous_ip=IPv4Address("198.51.100.5")))

    assert len(recorder.messages) == 2
    initial_msg, changed_msg = recorder.messages

    assert initial_msg["From"] == "alerts@example.com"
    assert initial_msg["To"] == "admin1@example.com, admin2@example.com"
    assert initial_msg["Date"] is not None
    assert initial_msg["Subject"] == "[home] Initial public IPv4 detected on homeserver"
    assert initial_msg.get_content_type() == "text/plain"
    assert initial_msg.get_content_charset() == "utf-8"
    initial_body = initial_msg.get_content()
    assert initial_body.isascii()
    assert "Initial public IPv4 address detected." in initial_body
    assert "Hostname: homeserver" in initial_body
    assert "Previous IPv4: none (first run)" in initial_body
    assert "Current IPv4: 203.0.113.10" in initial_body
    assert "Detected at (UTC): 2026-12-21T12:00:00Z" in initial_body

    assert changed_msg["Subject"] == "[home] Public IPv4 changed on homeserver"
    changed_body = changed_msg.get_content()
    assert changed_body.isascii()
    assert "Public IPv4 address changed." in changed_body
    assert "Hostname: homeserver" in changed_body
    assert "Previous IPv4: 198.51.100.5" in changed_body
    assert "Current IPv4: 203.0.113.10" in changed_body
    assert "Detected at (UTC): 2026-12-21T12:00:00Z" in changed_body


@pytest.mark.parametrize("prefix", ["", "   ", "\r\n\x00\u2028"])
def test_smtp_notifier_empty_subject_prefix_has_no_leading_space(
    monkeypatch: pytest.MonkeyPatch, prefix: str
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    notifier = SmtpNotifier(_make_config(subject_prefix=prefix))
    notifier.notify(_make_event(previous_ip=None))
    notifier.notify(_make_event(previous_ip=IPv4Address("198.51.100.5")))

    assert recorder.messages[0]["Subject"] == (
        "Initial public IPv4 detected on homeserver"
    )
    assert recorder.messages[1]["Subject"] == (
        "Public IPv4 changed on homeserver"
    )


def test_smtp_notifier_sanitizes_header_and_body_injections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    cfg = _make_config(subject_prefix="  [tag]\r\nBcc: evil@example.com\x00\u2028\u4e2d  ")
    notifier = SmtpNotifier(cfg)
    event = _make_event(
        hostname="host\r\nInjected: 1\x00\x1b\x7f\u2029\u00e9",
        detected_at="2026-12-21T12:00:00Z\r\nX-Evil: yes\x00\u2028",
    )
    notifier.notify(event)

    msg = recorder.messages[0]
    subject = msg["Subject"]
    body = msg.get_content()
    assert subject.isascii()
    assert body.isascii()
    assert "\r" not in subject and "\n" not in subject and "\x00" not in subject
    assert "\r" not in body and "\x00" not in body and "\x1b" not in body
    assert "\x7f" not in body
    assert "Bcc" not in msg
    assert "Injected" not in msg
    assert "X-Evil" not in msg
    assert msg.get("Bcc") is None


def test_smtp_notifier_accepts_none_and_empty_dict_and_rejects_partial_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())
    notifier = SmtpNotifier(_make_config())

    recorder.send_return = {}
    notifier.notify(_make_event())

    recorder.send_return = None
    notifier.notify(_make_event())

    secret_echo = "s3cr3t-password"
    recorder.send_return = {
        "bad1@example.com": (550, f"denied {secret_echo}".encode("ascii")),
        "bad2@example.com": (554, b"blocked"),
    }
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    err_msg = str(exc_info.value)
    assert err_msg == "SMTP server refused 2 recipient(s)."
    assert secret_echo not in err_msg
    assert "bad1@example.com" not in err_msg


@pytest.mark.parametrize(
    "cfg_override",
    [
        {"security": "none"},
        {"security": "plain"},
        {"security": ""},
        {"host": ""},
        {"host": "smtp.example.com "},
        {"host": "smtp\r\n.example.com"},
        {"host": "smtp\u2028.example.com"},
        {"port": 0},
        {"port": 65536},
        {"port": True},
        {"port": 587.0},
        {"port": "587"},
        {"timeout_seconds": 0},
        {"timeout_seconds": -5.0},
        {"timeout_seconds": True},
        {"timeout_seconds": float("nan")},
        {"timeout_seconds": float("inf")},
        {"timeout_seconds": "10"},
        {"timeout_seconds": 10**400},
        {"username": ""},
        {"username": "   "},
        {"username": "user\r\n@example.com"},
        {"username": "user\u2028@example.com"},
        {"password": ""},
        {"password": "pw\rline"},
        {"password": "pw\nline"},
        {"password": "pw\x00null"},
        {"from_addr": "Alerts <alerts@example.com>"},
        {"from_addr": "a@example.com, b@example.com"},
        {"from_addr": "alerts\r\n@example.com"},
        {"from_addr": "alerts@localhost"},
        {"from_addr": "alerts@.example.com"},
        {"from_addr": "alerts@example.com."},
        {"from_addr": "alerts@example..com"},
        {"from_addr": "alerts@@example.com"},
        {"from_addr": "alerts @example.com"},
        {"from_addr": "alerts(comment)@example.com"},
        {"from_addr": "group:alerts@example.com"},
        {"from_addr": "al\u00e9rts@example.com"},
        {"from_addr": "alerts@ex\u00e9mple.com"},
        {"to_addrs": ()},
        {"to_addrs": "admin@example.com"},
        {"to_addrs": ("ok@example.com", "Bad <bad@example.com>")},
        {"to_addrs": ("ok@example.com", "bad(c)@example.com")},
        {"to_addrs": ("ok@example.com", "grp:bad@example.com")},
        {"to_addrs": ("ok@example.com", "b\u00e9d@example.com")},
    ],
)
def test_smtp_notifier_rejects_invalid_config_without_network(
    monkeypatch: pytest.MonkeyPatch, cfg_override: dict[str, Any]
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)

    cfg = replace(_make_config(), **cfg_override)
    notifier = SmtpNotifier(cfg)
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    assert recorder.calls == []
    if isinstance(cfg.password, str) and cfg.password:
        assert cfg.password not in str(exc_info.value)


def test_smtp_notifier_accepts_apostrophe_in_local_part(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    cfg = _make_config(
        from_addr="o'brien@example.com",
        to_addrs=("d'angelo@example.com",),
    )
    SmtpNotifier(cfg).notify(_make_event())
    assert len(recorder.messages) == 1
    assert recorder.messages[0]["From"] == "o'brien@example.com"
    assert recorder.messages[0]["To"] == "d'angelo@example.com"


def test_smtp_notifier_rejects_non_config_and_invalid_event(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)

    with pytest.raises(NotificationError):
        SmtpNotifier("not-a-config").notify(_make_event())  # type: ignore[arg-type]

    notifier = SmtpNotifier(_make_config())
    with pytest.raises(NotificationError):
        notifier.notify(_make_event(current_ip="203.0.113.10"))  # type: ignore[arg-type]

    assert recorder.calls == []


@pytest.mark.parametrize(
    "exc,expected_type_name",
    [
        (smtplib.SMTPAuthenticationError(535, b"auth failed"), "SMTPAuthenticationError"),
        (smtplib.SMTPConnectError(421, b"service unavailable"), "SMTPConnectError"),
        (smtplib.SMTPServerDisconnected(), "SMTPServerDisconnected"),
        (smtplib.SMTPDataError(550, b"message rejected"), "SMTPDataError"),
        (
            smtplib.SMTPRecipientsRefused({"a@example.com": (550, b"no user")}),
            "SMTPRecipientsRefused",
        ),
        (ssl.SSLError("certificate verify failed"), "SSLError"),
        (TimeoutError("timed out"), "TimeoutError"),
        (OSError(111, "Connection refused"), "ConnectionRefusedError"),
        (OSError("network unreachable"), "OSError"),
        (EOFError("unexpected EOF"), "EOFError"),
        (ValueError("bad parameter"), "ValueError"),
    ],
)
def test_smtp_notifier_wraps_transport_and_smtp_errors(
    monkeypatch: pytest.MonkeyPatch,
    exc: BaseException,
    expected_type_name: str,
) -> None:
    recorder = _FakeSmtpRecorder()
    recorder.fail_on["login"] = exc
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    notifier = SmtpNotifier(_make_config())
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    msg = str(exc_info.value)
    assert expected_type_name in msg
    assert exc_info.value.__cause__ is None
    assert msg.isascii()


def test_smtp_notifier_wraps_ssl_context_creation_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    recorder = _FakeSmtpRecorder()
    _patch_smtp(monkeypatch, recorder)

    def _boom() -> Any:
        raise ssl.SSLError("CA bundle unreadable")

    monkeypatch.setattr(ssl, "create_default_context", _boom)

    notifier = SmtpNotifier(_make_config())
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    assert "SSLError" in str(exc_info.value)
    assert exc_info.value.__cause__ is None
    assert recorder.calls == []


# ---------------------------------------------------------------------------
# Secret scrubbing and repr redaction tests
# ---------------------------------------------------------------------------


def test_smtp_config_repr_redacts_password() -> None:
    cfg = _make_config(password="ultra-secret-token-999")
    rendered = repr(cfg)
    assert "ultra-secret-token-999" not in rendered


@pytest.mark.parametrize("variant", [
    "raw",
    "repr",
    "ascii",
    "single_quote_escaped",
    "double_quote_escaped",
    "bytes_repr",
    "bytes_quote_switched",
    "auth_login_b64",
    "auth_login_b64_unpadded",
    "auth_plain_b64",
    "auth_plain_b64_unpadded",
])
def test_smtp_notifier_scrubs_all_secret_encodings(
    monkeypatch: pytest.MonkeyPatch, variant: str
) -> None:
    username = "admin@example.com"
    secret = "p'a\"s\\s\t\u00e9!123"
    if variant == "auth_login_b64_unpadded":
        secret = "pw12345"  # 7 bytes -> base64 ends with '=='
    elif variant == "auth_plain_b64_unpadded":
        username = "u@e.co"
        secret = "pw1234"  # \x00u@e.co\x00pw1234 = 14 bytes -> base64 ends with '=='
    utf8 = secret.encode("utf-8")

    if variant == "raw":
        leaked = secret
        exc: BaseException = ValueError(f"auth failed for {leaked}")
    elif variant == "repr":
        leaked = repr(secret)[1:-1]
        exc = ValueError(f"auth failed for {leaked}")
    elif variant == "ascii":
        leaked = ascii(secret)[1:-1]
        exc = ValueError(f"auth failed for {leaked}")
    elif variant == "single_quote_escaped":
        leaked = secret.replace("\\", "\\\\").replace("'", "\\'")
        exc = ValueError(f"auth failed for {leaked}")
    elif variant == "double_quote_escaped":
        leaked = secret.replace("\\", "\\\\").replace('"', '\\"')
        exc = ValueError(f"auth failed for {leaked}")
    elif variant == "bytes_repr":
        exc = smtplib.SMTPAuthenticationError(535, b"bad creds " + utf8)
    elif variant == "bytes_quote_switched":
        switched = b'server said "' + b"p'a\\s\t\xc3\xa9" + b'"'
        secret = "p'a\\s\t\u00e9"
        exc = smtplib.SMTPAuthenticationError(535, switched)
    elif variant == "auth_login_b64":
        leaked = base64.b64encode(utf8).decode("ascii")
        exc = smtplib.SMTPAuthenticationError(535, f"echo {leaked}".encode("ascii"))
    elif variant == "auth_login_b64_unpadded":
        padded = base64.b64encode(utf8).decode("ascii")
        assert padded.endswith("=")
        leaked = padded.rstrip("=")
        exc = smtplib.SMTPAuthenticationError(535, f"echo {leaked}".encode("ascii"))
    elif variant == "auth_plain_b64":
        token = base64.b64encode(
            b"\x00" + username.encode("utf-8") + b"\x00" + utf8
        ).decode("ascii")
        exc = smtplib.SMTPAuthenticationError(535, f"echo {token}".encode("ascii"))
    elif variant == "auth_plain_b64_unpadded":
        padded = base64.b64encode(
            b"\x00" + username.encode("utf-8") + b"\x00" + utf8
        ).decode("ascii")
        assert padded.endswith("=")
        token = padded.rstrip("=")
        exc = smtplib.SMTPAuthenticationError(535, f"echo {token}".encode("ascii"))
    else:
        raise AssertionError(f"Unhandled variant: {variant}")

    recorder = _FakeSmtpRecorder()
    recorder.fail_on["login"] = exc
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    notifier = SmtpNotifier(_make_config(username=username, password=secret))
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    msg = str(exc_info.value)
    assert exc_info.value.__cause__ is None
    assert msg.isascii()
    assert "***REDACTED***" in msg
    assert secret not in msg
    login_b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    assert login_b64 not in msg
    assert login_b64.rstrip("=") not in msg
    plain_b64 = base64.b64encode(
        b"\x00" + username.encode("utf-8") + b"\x00" + secret.encode("utf-8")
    ).decode("ascii")
    assert plain_b64 not in msg
    assert plain_b64.rstrip("=") not in msg
    assert "p'a" not in msg
    assert "\\xc3\\xa9" not in msg


def test_smtp_notifier_scrubs_secret_across_truncation_boundary_and_normalizes_ascii(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret = "MYSECRETTOKEN_XYZ"
    prefix_text = "E" * 234
    noisy_tail = "\r\n\x00\x1b\x7f\u2028\u4e2d" + "Z" * 100
    exc = ValueError(prefix_text + secret + noisy_tail)

    recorder = _FakeSmtpRecorder()
    recorder.fail_on["login"] = exc
    _patch_smtp(monkeypatch, recorder)
    monkeypatch.setattr(ssl, "create_default_context", lambda: object())

    notifier = SmtpNotifier(_make_config(password=secret))
    with pytest.raises(NotificationError) as exc_info:
        notifier.notify(_make_event())

    msg = str(exc_info.value)
    assert exc_info.value.__cause__ is None
    assert msg.isascii()
    assert "\r" not in msg and "\n" not in msg and "\x00" not in msg
    assert msg.endswith("...")
    # Prefix before detail is "SMTP notification failed (ValueError): " (39 chars)
    # Detail itself is capped at 240 chars + "..." = 243 chars.
    detail = msg.split(": ", 1)[1]
    assert len(detail) <= 243
    assert "MYSEC" not in msg
    assert secret not in msg
