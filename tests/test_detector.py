"""Offline unit tests for IPv4 detection, transport guards, and address validation."""

from __future__ import annotations

import http.client
import io
from ipaddress import IPv4Address
import math
import socket
import ssl
from typing import Any
import urllib.error
import urllib.request

import pytest

from ip_detector import __version__, detector
from ip_detector.detector import (
    MAX_RESPONSE_BYTES,
    USER_AGENT,
    HttpsEchoIpProvider,
    StaticIpProvider,
    _IPv4HTTPSConnection,
    _NoRedirectHandler,
    _build_default_opener,
    validate_mock_ipv4,
    validate_public_ipv4,
)
from ip_detector.exceptions import IpDetectionError


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block accidental real network/DNS access unless explicitly overridden."""

    def _blocked(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


class _FakeResponse:
    """Minimal HTTP response double supporting close tracking and bounded reads."""

    def __init__(
        self,
        body: bytes,
        *,
        status: Any = 200,
        use_getcode_only: bool = False,
    ) -> None:
        self._body = body
        if use_getcode_only:
            self._getcode_value = status
        else:
            self.status = status
            self._getcode_value = status
        self.closed = False
        self.read_sizes: list[int | None] = []

    def getcode(self) -> Any:
        return self._getcode_value

    def read(self, size: int | None = None) -> bytes:
        self.read_sizes.append(size)
        if size is None:
            return self._body
        return self._body[:size]

    def close(self) -> None:
        self.closed = True


class _FakeOpener:
    """Deterministic UrlOpener double recording calls and returning queued outcomes."""

    def __init__(self, outcomes: list[Any]) -> None:
        self._outcomes = list(outcomes)
        self.calls: list[tuple[urllib.request.Request, float]] = []

    def open(self, fullurl: urllib.request.Request, timeout: float = 0.0) -> Any:
        self.calls.append((fullurl, timeout))
        outcome = self._outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


class _TrackingCloseBuffer(io.BytesIO):
    """BytesIO that records whether close() was invoked."""

    def __init__(self, data: bytes = b"") -> None:
        super().__init__(data)
        self.was_closed = False

    def close(self) -> None:
        self.was_closed = True
        super().close()


class _FakeSocket:
    """In-memory socket double recording connect/bind/timeout/close operations."""

    def __init__(
        self,
        family: int,
        socktype: int,
        proto: int,
        *,
        connect_error: OSError | None = None,
    ) -> None:
        self.family = family
        self.socktype = socktype
        self.proto = proto
        self.connect_error = connect_error
        self.timeout: float | None = None
        self.bound_address: tuple[str, int] | None = None
        self.connected_to: Any = None
        self.closed = False

    def settimeout(self, timeout: float | None) -> None:
        self.timeout = timeout

    def bind(self, address: tuple[str, int]) -> None:
        self.bound_address = address

    def connect(self, address: Any) -> None:
        if self.connect_error is not None:
            raise self.connect_error
        self.connected_to = address

    def close(self) -> None:
        self.closed = True


class _ByteStreamSocket(_FakeSocket):
    """Fake socket supplying raw HTTP/1.1 bytes through makefile()."""

    def __init__(
        self,
        family: int,
        socktype: int,
        proto: int,
        raw_response: bytes,
    ) -> None:
        super().__init__(family, socktype, proto)
        self._raw_response = raw_response
        self.sent_data = bytearray()

    def sendall(self, data: bytes) -> None:
        self.sent_data.extend(data)

    def send(self, data: bytes) -> int:
        self.sent_data.extend(data)
        return len(data)

    def makefile(self, mode: str = "r", *args: Any, **kwargs: Any) -> io.BytesIO:
        assert "b" in mode
        return io.BytesIO(self._raw_response)


class _FakeSSLContext:
    """SSLContext double verifying wrap_socket() receives server_hostname."""

    def __init__(self, *, wrap_error: BaseException | None = None) -> None:
        self.wrap_error = wrap_error
        self.wrapped_calls: list[tuple[Any, str | None]] = []

    def wrap_socket(self, sock: Any, server_hostname: str | None = None) -> Any:
        self.wrapped_calls.append((sock, server_hostname))
        if self.wrap_error is not None:
            raise self.wrap_error
        return sock


def _assert_printable_ascii_line(line: str) -> None:
    """Assert a warning line (excluding final LF) is strictly 0x20..0x7E."""
    assert line.endswith("\n")
    content = line[:-1]
    assert all(0x20 <= ord(ch) <= 0x7E for ch in content)


def _assert_all_warnings_printable_ascii(warning_text: str) -> None:
    assert warning_text
    for line in warning_text.splitlines(keepends=True):
        _assert_printable_ascii_line(line)


# ---------------------------------------------------------------------------
# 1. validate_public_ipv4()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "1.1.1.1",
        "8.8.8.8",
        "9.9.9.9",
        "100.63.255.255",  # adjacent below CGNAT
        "100.128.0.0",  # adjacent above CGNAT
        "192.0.1.255",  # adjacent below TEST-NET-1
        "192.0.3.0",  # adjacent above TEST-NET-1
        "198.51.99.255",  # adjacent below TEST-NET-2
        "198.51.101.0",  # adjacent above TEST-NET-2
        "203.0.112.255",  # adjacent below TEST-NET-3
        "203.0.114.0",  # adjacent above TEST-NET-3
    ],
)
def test_validate_public_ipv4_accepts_global_addresses(value: str) -> None:
    result = validate_public_ipv4(value)
    assert isinstance(result, IPv4Address)
    assert str(result) == value


@pytest.mark.parametrize(
    "value",
    [
        # Private RFC 1918
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        # CGNAT RFC 6598
        "100.64.0.0",
        "100.64.0.1",
        "100.100.100.100",
        "100.127.255.255",
        # Loopback, link-local, multicast, reserved, broadcast, unspecified, benchmarking
        "127.0.0.1",
        "169.254.1.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "0.0.0.0",
        "198.18.0.1",
        "198.19.255.254",
        # RFC 5737 TEST-NET must be rejected in production mode
        "192.0.2.0",
        "192.0.2.1",
        "192.0.2.255",
        "198.51.100.0",
        "198.51.100.42",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.10",
        "203.0.113.255",
        # Malformed, IPv6, HTML, CIDR, port, leading zeros, multi-line, whitespace, control
        "2001:db8::1",
        "::1",
        "::ffff:1.1.1.1",
        "<html>1.1.1.1</html>",
        "1.1.1.1/32",
        "1.1.1.1:443",
        "01.02.03.04",
        "1.1.1.1\n8.8.8.8",
        " 1.1.1.1",
        "1.1.1.1 ",
        "1.1.1.1\n",
        "\t1.1.1.1\r\n",
        "1.1.1.1\x00",
        "1.1.1.1\u2028",
        "\u00a01.1.1.1",
        "1.1.1.\uff11",
        "",
    ],
)
def test_validate_public_ipv4_rejects_invalid_and_non_global(value: str) -> None:
    with pytest.raises(IpDetectionError) as exc_info:
        validate_public_ipv4(value)
    if value.strip():
        assert value.strip() not in str(exc_info.value)


@pytest.mark.parametrize(
    "bad_value",
    [True, False, 16843009, b"1.1.1.1", None, IPv4Address("1.1.1.1")],
)
def test_validate_public_ipv4_rejects_non_str(bad_value: Any) -> None:
    with pytest.raises(IpDetectionError):
        validate_public_ipv4(bad_value)


# ---------------------------------------------------------------------------
# 2. validate_mock_ipv4()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value",
    [
        "1.1.1.1",
        "8.8.8.8",
        "192.0.2.0",
        "192.0.2.128",
        "192.0.2.255",
        "198.51.100.0",
        "198.51.100.5",
        "198.51.100.255",
        "203.0.113.0",
        "203.0.113.10",
        "203.0.113.255",
    ],
)
def test_validate_mock_ipv4_accepts_global_and_test_net(value: str) -> None:
    result = validate_mock_ipv4(value)
    assert isinstance(result, IPv4Address)
    assert str(result) == value


@pytest.mark.parametrize(
    "value",
    [
        # Private, CGNAT, loopback, link-local, multicast, reserved, unspecified, broadcast
        "10.0.0.1",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "127.0.0.1",
        "169.254.10.10",
        "224.0.0.1",
        "240.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "198.18.0.1",
        # TEST-NET-adjacent out-of-range non-global addresses (RFC 192.0.0.0/24 is IETF reserved)
        "192.0.0.1",
        # IPv6, whitespace/CRLF-padded, control chars, empty
        "2001:db8::1",
        "::1",
        " 203.0.113.10",
        "203.0.113.10 ",
        "203.0.113.10\r\n",
        "203.0.113.10\x00",
        "203.0.113.10\u2029",
        "",
    ],
)
def test_validate_mock_ipv4_rejects_disallowed_values(value: str) -> None:
    with pytest.raises(ValueError):
        validate_mock_ipv4(value)


def test_validate_mock_ipv4_test_net_adjacent_globals_accepted() -> None:
    for value in (
        "192.0.1.255",
        "192.0.3.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
    ):
        assert str(validate_mock_ipv4(value)) == value


@pytest.mark.parametrize(
    "bad_value",
    [True, False, 1234, b"203.0.113.10", None, IPv4Address("203.0.113.10")],
)
def test_validate_mock_ipv4_rejects_non_str(bad_value: Any) -> None:
    with pytest.raises(ValueError):
        validate_mock_ipv4(bad_value)


# ---------------------------------------------------------------------------
# 3. StaticIpProvider
# ---------------------------------------------------------------------------


def test_static_ip_provider_returns_exact_ipv4_address() -> None:
    test_net_ip = IPv4Address("203.0.113.10")
    provider = StaticIpProvider(test_net_ip)
    assert provider.fetch_ip() is test_net_ip

    global_ip = IPv4Address("1.1.1.1")
    assert StaticIpProvider(global_ip).fetch_ip() == global_ip


@pytest.mark.parametrize("bad_ip", ["203.0.113.10", b"203.0.113.10", 123, None])
def test_static_ip_provider_rejects_non_ipv4_address(bad_ip: Any) -> None:
    with pytest.raises(TypeError):
        StaticIpProvider(bad_ip)


# ---------------------------------------------------------------------------
# 4. HttpsEchoIpProvider behavior
# ---------------------------------------------------------------------------


def test_https_echo_provider_sends_get_user_agent_timeout_and_short_circuits() -> None:
    first_resp = _FakeResponse(b"  1.1.1.1\r\n")
    second_resp = _FakeResponse(b"8.8.8.8\n")
    opener = _FakeOpener([first_resp, second_resp])
    warn_buf = io.StringIO()

    provider = HttpsEchoIpProvider(
        ("https://one.example/ip", "https://two.example/ip"),
        timeout_seconds=7.5,
        opener=opener,
        warn_stream=warn_buf,
    )

    assert provider.fetch_ip() == IPv4Address("1.1.1.1")
    assert len(opener.calls) == 1
    req, timeout = opener.calls[0]
    assert req.get_method() == "GET"
    assert req.full_url == "https://one.example/ip"
    assert req.get_header("User-agent") == USER_AGENT
    assert USER_AGENT == f"ip-detector/{__version__}"
    assert timeout == 7.5
    assert first_resp.read_sizes == [MAX_RESPONSE_BYTES + 1]
    assert first_resp.closed is True
    assert second_resp.closed is False
    assert warn_buf.getvalue() == ""


def test_https_echo_provider_supports_getcode_only_response() -> None:
    resp = _FakeResponse(b"\t9.9.9.9 ", status=200, use_getcode_only=True)
    opener = _FakeOpener([resp])
    provider = HttpsEchoIpProvider(("https://one.example/ip",), opener=opener)
    assert provider.fetch_ip() == IPv4Address("9.9.9.9")
    assert resp.closed is True


def test_https_echo_provider_exact_256_byte_accepted_and_257_rejected() -> None:
    body_256 = b"1.1.1.1" + b" " * (MAX_RESPONSE_BYTES - len(b"1.1.1.1"))
    assert len(body_256) == 256
    resp_ok = _FakeResponse(body_256)
    opener_ok = _FakeOpener([resp_ok])
    provider_ok = HttpsEchoIpProvider(("https://ok.example/ip",), opener=opener_ok)
    assert provider_ok.fetch_ip() == IPv4Address("1.1.1.1")
    assert resp_ok.read_sizes == [257]
    assert resp_ok.closed is True

    body_257 = b"1.1.1.1" + b" " * (MAX_RESPONSE_BYTES + 1 - len(b"1.1.1.1"))
    assert len(body_257) == 257
    resp_too_big = _FakeResponse(body_257)
    opener_big = _FakeOpener([resp_too_big])
    warn_buf = io.StringIO()
    provider_big = HttpsEchoIpProvider(
        ("https://big.example/ip",),
        opener=opener_big,
        warn_stream=warn_buf,
    )
    with pytest.raises(IpDetectionError, match="256-byte"):
        provider_big.fetch_ip()
    assert resp_too_big.read_sizes == [257]
    assert resp_too_big.closed is True
    _assert_all_warnings_printable_ascii(warn_buf.getvalue())


@pytest.mark.parametrize("bad_status", [201, 204, 301, 302, 404, 500, True, "200"])
def test_https_echo_provider_rejects_non_200_status(bad_status: Any) -> None:
    resp = _FakeResponse(b"1.1.1.1", status=bad_status)
    opener = _FakeOpener([resp])
    warn_buf = io.StringIO()
    provider = HttpsEchoIpProvider(
        ("https://status.example/ip",),
        opener=opener,
        warn_stream=warn_buf,
    )
    with pytest.raises(IpDetectionError):
        provider.fetch_ip()
    assert resp.closed is True
    _assert_all_warnings_printable_ascii(warn_buf.getvalue())


@pytest.mark.parametrize(
    "bad_body",
    [
        b"\xff\xfe",  # invalid UTF-8
        b"<html>1.1.1.1</html>",  # HTML
        b"2001:db8::1",  # IPv6
        b"100.64.0.1",  # CGNAT
        b"192.168.1.1",  # private
        b"203.0.113.10",  # TEST-NET rejected in live mode
        "1.1.1.1\u00a0".encode("utf-8"),
        b"1.1.1.1\x0b",
        b"1.1.1.1\x0c",
        "1.1.1.1\u2028".encode("utf-8"),
        b"1.1.1.1\n8.8.8.8\n",
        b"",
    ],
)
def test_https_echo_provider_rejects_invalid_payloads_and_closes_response(
    bad_body: bytes,
) -> None:
    resp = _FakeResponse(bad_body)
    opener = _FakeOpener([resp])
    warn_buf = io.StringIO()
    provider = HttpsEchoIpProvider(
        ("https://bad.example/ip",),
        opener=opener,
        warn_stream=warn_buf,
    )
    with pytest.raises(IpDetectionError):
        provider.fetch_ip()
    assert resp.closed is True
    warning_text = warn_buf.getvalue()
    _assert_all_warnings_printable_ascii(warning_text)
    assert "100.64.0.1" not in warning_text
    assert "192.168.1.1" not in warning_text
    assert "203.0.113.10" not in warning_text


# ---------------------------------------------------------------------------
# 5. Fallback, constructor validation, and warning sanitization
# ---------------------------------------------------------------------------


def test_https_echo_provider_falls_back_across_diverse_failures() -> None:
    err_fp_302 = _TrackingCloseBuffer(b"redirect body")
    err_fp_500 = _TrackingCloseBuffer(b"server error body")
    http_302 = urllib.error.HTTPError(
        "https://p7.example/ip",
        302,
        "Found",
        {"Location": "http://evil.example/leak?token=secret"},
        err_fp_302,
    )
    http_500 = urllib.error.HTTPError(
        "https://p8.example/ip",
        500,
        "Internal \r\n Server Error",
        {},
        err_fp_500,
    )
    oversized = _FakeResponse(b"1.1.1.1" + b"x" * 260)
    invalid_ip = _FakeResponse(b"10.0.0.1")
    ok_resp = _FakeResponse(b"8.8.8.8\n")

    opener = _FakeOpener(
        [
            urllib.error.URLError("dns\r\nfailure \u2028"),
            TimeoutError("timed out"),
            ssl.SSLError("certificate verify failed"),
            OSError("network unreachable"),
            http.client.IncompleteRead(b"1.1."),
            http.client.BadStatusLine("garbage\r\n"),
            http_302,
            http_500,
            oversized,
            invalid_ip,
            ok_resp,
        ]
    )
    warn_buf = io.StringIO()
    providers = (
        "http://insecure.example/ip?tok=s1",
        "https://user:pass@creds.example/ip?tok=s2",
        "https://p1.example/ip?tok=s3",
        "https://p2.example/ip",
        "https://p3.example/ip",
        "https://p4.example/ip",
        "https://p5.example/ip",
        "https://p6.example/ip",
        "https://p7.example/ip",
        "https://p8.example/ip",
        "https://p9.example/ip",
        "https://p10.example/ip",
        "https://p11.example/ip",
    )
    provider = HttpsEchoIpProvider(providers, opener=opener, warn_stream=warn_buf)

    assert provider.fetch_ip() == IPv4Address("8.8.8.8")
    assert err_fp_302.was_closed is True
    assert err_fp_500.was_closed is True
    assert oversized.closed is True
    assert invalid_ip.closed is True
    assert ok_resp.closed is True

    warnings = warn_buf.getvalue()
    _assert_all_warnings_printable_ascii(warnings)
    assert len(warnings.splitlines()) == 12
    for leaked in ("user:pass", "pass@", "tok=s1", "tok=s2", "tok=s3", "evil.example", "token=secret", "10.0.0.1"):
        assert leaked not in warnings


def test_https_echo_provider_all_failed_and_empty_raise() -> None:
    warn_buf = io.StringIO()
    opener = _FakeOpener(
        [
            urllib.error.URLError("down"),
            _FakeResponse(b"not-an-ip"),
        ]
    )
    provider = HttpsEchoIpProvider(
        ("https://a.example/ip?secret=abc", "https://b.example/ip"),
        opener=opener,
        warn_stream=warn_buf,
    )
    with pytest.raises(IpDetectionError) as exc_info:
        provider.fetch_ip()
    msg = str(exc_info.value)
    assert "All IP providers failed (2)" in msg
    assert "secret=abc" not in msg
    assert all(0x20 <= ord(ch) <= 0x7E for ch in msg)
    _assert_all_warnings_printable_ascii(warn_buf.getvalue())

    empty_provider = HttpsEchoIpProvider(())
    with pytest.raises(IpDetectionError, match="No IP providers configured"):
        empty_provider.fetch_ip()


def test_https_echo_provider_default_warn_stream_uses_stderr(
    capsys: pytest.CaptureFixture[str],
) -> None:
    opener = _FakeOpener([urllib.error.URLError("boom")])
    provider = HttpsEchoIpProvider(("https://only.example/ip",), opener=opener)
    with pytest.raises(IpDetectionError):
        provider.fetch_ip()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[WARN]" in captured.err
    assert "URL error." in captured.err
    _assert_all_warnings_printable_ascii(captured.err)


@pytest.mark.parametrize("err", [OSError(32, "Broken pipe"), ValueError("closed")])
def test_https_echo_provider_ignores_broken_warn_stream(err: Exception) -> None:
    class _BrokenWarnStream:
        def write(self, _data: str) -> int:
            raise err

    fallback_opener = _FakeOpener(
        [urllib.error.URLError("down"), _FakeResponse(b"8.8.4.4\n")]
    )
    provider = HttpsEchoIpProvider(
        ("https://a.example/ip", "https://b.example/ip"),
        opener=fallback_opener,
        warn_stream=_BrokenWarnStream(),  # type: ignore[arg-type]
    )
    assert provider.fetch_ip() == IPv4Address("8.8.4.4")

    fail_opener = _FakeOpener([urllib.error.URLError("down")])
    fail_provider = HttpsEchoIpProvider(
        ("https://a.example/ip",),
        opener=fail_opener,
        warn_stream=_BrokenWarnStream(),  # type: ignore[arg-type]
    )
    with pytest.raises(IpDetectionError, match="All IP providers failed"):
        fail_provider.fetch_ip()


def test_https_echo_provider_redacts_exception_payloads_and_urls() -> None:
    warn_buf = io.StringIO()
    opener = _FakeOpener(
        [
            http.client.BadStatusLine("203.0.113.10\n"),
            urllib.error.URLError("https://p.example/ip?tok=secret-str"),
            urllib.error.URLError(b"https://p.example/ip?tok=secret-bytes"),
            urllib.error.URLError(OSError(111, "refused tok=secret-oserr")),
            OSError(101, "unreachable tok=secret-reqoserr"),
            ValueError("https://p.example/ip?tok=secret-val"),
        ]
    )
    provider = HttpsEchoIpProvider(
        tuple(f"https://p{i}.example/ip" for i in range(6)),
        opener=opener,
        warn_stream=warn_buf,
    )
    with pytest.raises(IpDetectionError) as exc_info:
        provider.fetch_ip()

    warnings = warn_buf.getvalue()
    err_msg = str(exc_info.value)
    _assert_all_warnings_printable_ascii(warnings)
    for leaked in (
        "203.0.113.10",
        "tok=secret-str",
        "tok=secret-bytes",
        "tok=secret-oserr",
        "tok=secret-reqoserr",
        "tok=secret-val",
        "p.example",
    ):
        assert leaked not in warnings
        assert leaked not in err_msg

    assert "HTTP protocol error: BadStatusLine" in warnings
    assert "Network error: URL error." in warnings
    assert "Network error: ConnectionRefusedError (errno 111)" in warnings
    assert "Request error: OSError (errno 101)" in warnings
    assert "Request error: ValueError" in warnings


def test_ipv4_https_connection_closes_candidate_on_non_oserror() -> None:
    created: list[_FakeSocket] = []

    class _BadTimeoutSocket(_FakeSocket):
        def settimeout(self, timeout: float | None) -> None:
            raise ValueError("bad timeout value")

    def fake_socket(family: int, socktype: int, proto: int) -> socket.socket:
        sock = _BadTimeoutSocket(family, socktype, proto)
        created.append(sock)
        return sock  # type: ignore[return-value]

    conn = _IPv4HTTPSConnection(
        "echo.example",
        443,
        timeout=3.5,
        context=_FakeSSLContext(),  # type: ignore[arg-type]
        getaddrinfo=lambda h, p, f, t: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", p))
        ],
        socket_factory=fake_socket,
    )
    with pytest.raises(ValueError, match="bad timeout value"):
        conn.connect()
    assert len(created) == 1
    assert created[0].closed is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://example.com/ip",
        "file:///etc/passwd",
        "https:///no-host",
        "https://user:secret@example.com/ip",
        "https://@example.com/ip",
        "https://example.com/ip\r\nX-Inject: 1",
        "https://example.com/ip with space",
        "https://example.com:99999/ip",
        "https://example.com:0/ip",
    ],
)
def test_https_echo_provider_rejects_invalid_provider_urls_without_calling_opener(
    bad_url: str,
) -> None:
    opener = _FakeOpener([])
    warn_buf = io.StringIO()
    provider = HttpsEchoIpProvider((bad_url,), opener=opener, warn_stream=warn_buf)
    with pytest.raises(IpDetectionError):
        provider.fetch_ip()
    assert opener.calls == []
    warnings = warn_buf.getvalue()
    _assert_all_warnings_printable_ascii(warnings)
    assert "secret" not in warnings


@pytest.mark.parametrize("bad_providers", ["https://example.com", b"https://example.com", bytearray(b"x")])
def test_https_echo_provider_rejects_bare_string_or_bytes_providers(
    bad_providers: Any,
) -> None:
    with pytest.raises(TypeError):
        HttpsEchoIpProvider(bad_providers)


@pytest.mark.parametrize("bad_timeout", [True, False, 0, 0.0, -1.5, math.nan, math.inf, -math.inf, "5"])
def test_https_echo_provider_rejects_invalid_timeout(bad_timeout: Any) -> None:
    with pytest.raises(ValueError):
        HttpsEchoIpProvider(("https://example.com/ip",), timeout_seconds=bad_timeout)


# ---------------------------------------------------------------------------
# 6. Opener isolation, _NoRedirectHandler, and _IPv4HTTPSConnection
# ---------------------------------------------------------------------------


def test_build_default_opener_omits_proxy_and_non_https_handlers() -> None:
    opener = _build_default_opener()
    handler_types = tuple(type(h) for h in opener.handlers)
    assert opener.addheaders == []
    assert urllib.request.ProxyHandler not in handler_types
    assert urllib.request.HTTPHandler not in handler_types
    assert urllib.request.FileHandler not in handler_types
    assert urllib.request.FTPHandler not in handler_types
    assert urllib.request.DataHandler not in handler_types
    assert _NoRedirectHandler in handler_types
    assert detector._IPv4HTTPSHandler in handler_types

    # Confirm non-HTTPS schemes fail locally without any socket call.
    with pytest.raises(urllib.error.URLError):
        opener.open(urllib.request.Request("http://example.com/ip"), timeout=1.0)
    with pytest.raises(urllib.error.URLError):
        opener.open(urllib.request.Request("file:///etc/hosts"), timeout=1.0)


def test_default_ssl_context_enforces_hostname_and_cert_verification() -> None:
    handler = detector._IPv4HTTPSHandler()
    assert handler._context.check_hostname is True
    assert handler._context.verify_mode == ssl.CERT_REQUIRED


@pytest.mark.parametrize("code", list(range(300, 309)))
def test_no_redirect_handler_rejects_all_3xx_codes_without_location_leak(
    code: int,
) -> None:
    handler = _NoRedirectHandler()
    req = urllib.request.Request("https://example.com/ip")
    fp = _TrackingCloseBuffer(b"redirect")
    headers = {"Location": "http://secret.redirect.example/target?key=value"}

    with pytest.raises(urllib.error.HTTPError) as exc_info:
        getattr(handler, f"http_error_{code}")(req, fp, code, "Redirect Reason", headers)

    err = exc_info.value
    assert err.code == code
    assert fp.was_closed is True
    assert "secret.redirect.example" not in str(err)
    assert "key=value" not in str(err)
    assert "Redirect Reason" not in str(err)


def test_no_redirect_handler_redirect_request_rejected() -> None:
    handler = _NoRedirectHandler()
    req = urllib.request.Request("https://example.com/ip")
    fp = _TrackingCloseBuffer(b"")
    with pytest.raises(urllib.error.HTTPError) as exc_info:
        handler.redirect_request(req, fp, 302, "Found", {"Location": "https://other/"}, "https://other/")
    assert exc_info.value.code == 302
    assert fp.was_closed is True
    assert "other" not in str(exc_info.value)


def test_ipv4_https_connection_enforces_af_inet_fallback_and_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[Any, ...]] = []

    def fail_create_connection(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("socket.create_connection must never be called")

    monkeypatch.setattr(socket, "create_connection", fail_create_connection)

    def fake_getaddrinfo(host: str, port: int, family: int, socktype: int) -> list[tuple[Any, ...]]:
        calls.append((host, port, family, socktype))
        return [
            # Non-AF_INET record must be skipped even if returned by a resolver.
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", port, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.1", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.2", port)),
        ]

    created_sockets: list[_FakeSocket] = []

    def fake_socket(family: int, socktype: int, proto: int) -> socket.socket:
        error = OSError("first address refused") if len(created_sockets) == 0 else None
        sock = _FakeSocket(family, socktype, proto, connect_error=error)
        created_sockets.append(sock)
        return sock  # type: ignore[return-value]

    ssl_ctx = _FakeSSLContext()
    conn = _IPv4HTTPSConnection(
        "echo.example",
        443,
        timeout=3.5,
        source_address=("0.0.0.0", 0),
        context=ssl_ctx,  # type: ignore[arg-type]
        getaddrinfo=fake_getaddrinfo,
        socket_factory=fake_socket,
    )
    conn.connect()

    assert calls == [("echo.example", 443, socket.AF_INET, socket.SOCK_STREAM)]
    assert len(created_sockets) == 2
    assert created_sockets[0].closed is True
    assert created_sockets[0].connected_to is None
    assert created_sockets[1].closed is False
    assert created_sockets[1].timeout == 3.5
    assert created_sockets[1].bound_address == ("0.0.0.0", 0)
    assert created_sockets[1].connected_to == ("192.0.2.2", 443)
    assert ssl_ctx.wrapped_calls == [(created_sockets[1], "echo.example")]


def test_ipv4_https_connection_respects_monkeypatched_socket_getaddrinfo(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: list[tuple[Any, ...]] = []
    sock = _FakeSocket(socket.AF_INET, socket.SOCK_STREAM, 6)

    def patched_getaddrinfo(host: str, port: int, family: int, socktype: int) -> list[tuple[Any, ...]]:
        captured.append((host, port, family, socktype))
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.1", port))]

    monkeypatch.setattr(socket, "getaddrinfo", patched_getaddrinfo)
    ssl_ctx = _FakeSSLContext()
    conn = _IPv4HTTPSConnection(
        "patched.example",
        443,
        context=ssl_ctx,  # type: ignore[arg-type]
        socket_factory=lambda f, t, p: sock,  # type: ignore[return-value]
    )
    conn.connect()
    assert captured == [("patched.example", 443, socket.AF_INET, socket.SOCK_STREAM)]
    assert sock.connected_to == ("198.51.100.1", 443)


def test_ipv4_https_connection_rejects_non_af_inet_only_and_tunneling() -> None:
    ssl_ctx = _FakeSSLContext()

    conn_v6_only = _IPv4HTTPSConnection(
        "v6only.example",
        443,
        context=ssl_ctx,  # type: ignore[arg-type]
        getaddrinfo=lambda h, p, f, t: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", p, 0, 0))
        ],
    )
    with pytest.raises(OSError, match="No IPv4 address resolved"):
        conn_v6_only.connect()

    conn_tunnel = _IPv4HTTPSConnection("target.example", 443, context=ssl_ctx)  # type: ignore[arg-type]
    conn_tunnel._tunnel_host = "proxy.example"
    with pytest.raises(OSError, match="tunneling"):
        conn_tunnel.connect()


def test_ipv4_https_connection_closes_socket_on_wrap_socket_failure() -> None:
    sock = _FakeSocket(socket.AF_INET, socket.SOCK_STREAM, 6)
    ssl_ctx = _FakeSSLContext(wrap_error=ssl.SSLError("bad cert"))
    conn = _IPv4HTTPSConnection(
        "badtls.example",
        443,
        context=ssl_ctx,  # type: ignore[arg-type]
        getaddrinfo=lambda h, p, f, t: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.5", p))
        ],
        socket_factory=lambda f, t, p: sock,  # type: ignore[return-value]
    )
    with pytest.raises(ssl.SSLError, match="bad cert"):
        conn.connect()
    assert sock.closed is True


def test_end_to_end_mocked_http_stream_via_default_opener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_create_connection(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("socket.create_connection must never be called")

    monkeypatch.setattr(socket, "create_connection", fail_create_connection)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:8080")
    monkeypatch.setenv("https_proxy", "http://proxy.invalid:8080")

    redirect_raw = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: http://hijack.example/ip?tok=leaked\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n\r\n"
    )
    ok_raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: text/plain\r\n"
        b"Content-Length: 8\r\n"
        b"Connection: close\r\n\r\n"
        b"1.1.1.1\n"
    )
    sockets: list[_ByteStreamSocket] = []
    responses = [redirect_raw, ok_raw]

    def fake_getaddrinfo(host: str, port: int, family: int, socktype: int) -> list[tuple[Any, ...]]:
        assert family == socket.AF_INET
        assert socktype == socket.SOCK_STREAM
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.10", port))]

    def fake_socket(family: int, socktype: int, proto: int) -> socket.socket:
        sock = _ByteStreamSocket(family, socktype, proto, responses.pop(0))
        sockets.append(sock)
        return sock  # type: ignore[return-value]

    ssl_ctx = _FakeSSLContext()
    warn_buf = io.StringIO()
    provider = HttpsEchoIpProvider(
        ("https://redir.example/ip", "https://good.example/ip"),
        timeout_seconds=4.0,
        ssl_context=ssl_ctx,  # type: ignore[arg-type]
        getaddrinfo=fake_getaddrinfo,
        socket_factory=fake_socket,
        warn_stream=warn_buf,
    )

    assert provider.fetch_ip() == IPv4Address("1.1.1.1")
    assert len(sockets) == 2
    assert b"GET /ip HTTP/1.1" in sockets[1].sent_data
    assert f"User-Agent: {USER_AGENT}".encode("ascii") in sockets[1].sent_data
    assert b"Python-urllib" not in sockets[1].sent_data
    assert ssl_ctx.wrapped_calls[0][1] == "redir.example"
    assert ssl_ctx.wrapped_calls[1][1] == "good.example"
    warnings = warn_buf.getvalue()
    _assert_all_warnings_printable_ascii(warnings)
    assert "HTTP redirect (302) rejected." in warnings
    assert "hijack.example" not in warnings
    assert "tok=leaked" not in warnings


def test_end_to_end_308_rejected_via_default_opener() -> None:
    redirect_308 = (
        b"HTTP/1.1 308 Permanent Redirect\r\n"
        b"Location: https://other.example/ip?secret=xyz\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n\r\n"
    )
    ssl_ctx = _FakeSSLContext()
    warn_buf = io.StringIO()
    provider = HttpsEchoIpProvider(
        ("https://redir308.example/ip",),
        ssl_context=ssl_ctx,  # type: ignore[arg-type]
        getaddrinfo=lambda h, p, f, t: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.0.2.11", p))
        ],
        socket_factory=lambda f, t, p: _ByteStreamSocket(f, t, p, redirect_308),  # type: ignore[return-value]
        warn_stream=warn_buf,
    )
    with pytest.raises(IpDetectionError, match="HTTP redirect \\(308\\) rejected"):
        provider.fetch_ip()
    warnings = warn_buf.getvalue()
    _assert_all_warnings_printable_ascii(warnings)
    assert "other.example" not in warnings
    assert "secret=xyz" not in warnings
