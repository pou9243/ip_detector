"""Public IPv4 detection via multi-provider HTTPS echo with fallback."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import contextlib
import http.client
import io
from ipaddress import AddressValueError, IPv4Address, IPv4Network
import math
import socket
import ssl
import sys
from typing import Any, Final, NoReturn, Protocol, TextIO
import urllib.error
import urllib.parse
import urllib.request

from ip_detector import __version__
from ip_detector._validation import (
    errno_suffix as _errno_suffix,
    has_control_or_line_sep as _has_control_or_line_sep,
)
from ip_detector.exceptions import IpDetectionError

MAX_RESPONSE_BYTES: Final[int] = 256
MAX_WARNING_DETAIL_CHARS: Final[int] = 160
USER_AGENT: Final[str] = f"ip-detector/{__version__}"

# Explicitly excluded in addition to IPv4Address.is_global (RFC 6598 CGNAT).
CGNAT_NETWORK: Final[IPv4Network] = IPv4Network("100.64.0.0/10")

# RFC 5737 documentation / TEST-NET ranges permitted ONLY by validate_mock_ipv4().
TEST_NET_NETWORKS: Final[tuple[IPv4Network, ...]] = (
    IPv4Network("192.0.2.0/24"),
    IPv4Network("198.51.100.0/24"),
    IPv4Network("203.0.113.0/24"),
)

_HTTP_REDIRECT_CODES: Final[frozenset[int]] = frozenset(range(300, 400))
_HTTP_ASCII_WHITESPACE: Final[str] = " \t\r\n"

GetAddrInfoFn = Callable[..., list[tuple[Any, ...]]]
SocketFactory = Callable[[int, int, int], socket.socket]


class UrlOpener(Protocol):
    """Minimal seam matching urllib.request.OpenerDirector.open()."""

    def open(self, fullurl: urllib.request.Request, timeout: float = ...) -> Any:
        """Open the prepared request with the given timeout."""
        ...


class IpProvider(Protocol):
    """Protocol for fetching the current public IPv4 address."""

    def fetch_ip(self) -> IPv4Address:
        """Return the detected IPv4 address or raise an error on failure."""
        ...


def _safe_ascii(text: str, *, max_len: int = MAX_WARNING_DETAIL_CHARS) -> str:
    """Format text as bounded printable 7-bit ASCII (0x20 <= ord(ch) <= 0x7E)."""
    if len(text) > max_len:
        text = f"{text[:max_len]}..."
    if text.isascii() and text.isprintable():
        return text
    return ascii(text)


def _sanitize_url_for_log(url: str) -> str:
    """Strip userinfo, query, and fragment from a URL before warning/error output."""
    if not isinstance(url, str):
        return "<invalid-url>"
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        return "<invalid-url>"

    if not parsed.scheme or not parsed.hostname:
        return "<invalid-url>"

    host = parsed.hostname
    display_host = f"[{host}]" if ":" in host else host
    netloc = f"{display_host}:{port}" if port is not None else display_host
    return _safe_ascii(f"{parsed.scheme}://{netloc}{parsed.path}")


def _validate_provider_url(url: str) -> str:
    """Validate that a provider URL is a clean HTTPS URL without userinfo."""
    if not isinstance(url, str):
        raise IpDetectionError("Provider URL must be a string.")
    if not url:
        raise IpDetectionError("Provider URL must not be empty.")
    if _has_control_or_line_sep(url) or any(ch.isspace() for ch in url):
        raise IpDetectionError(
            "Provider URL contains forbidden whitespace or control characters."
        )
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except ValueError:
        raise IpDetectionError("Provider URL is malformed.") from None

    if parsed.scheme != "https":
        raise IpDetectionError("Provider URL must use the https scheme.")
    if not parsed.hostname:
        raise IpDetectionError("Provider URL must include a hostname.")
    if parsed.username is not None or parsed.password is not None:
        raise IpDetectionError("Provider URL must not contain userinfo.")
    if port is not None and not (1 <= port <= 65535):
        raise IpDetectionError("Provider URL has an invalid port.")
    return url


def _is_strictly_global_ipv4(ip: IPv4Address) -> bool:
    """Return True only for globally routable unicast IPv4 addresses."""
    return (
        ip.is_global
        and ip not in CGNAT_NETWORK
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _parse_ipv4_literal(value: str, *, exc_type: type[Exception]) -> IPv4Address:
    """Strictly parse an ASCII IPv4 literal without stripping whitespace."""
    if not isinstance(value, str):
        raise exc_type("IPv4 address must be a string.")
    if not value:
        raise exc_type("IPv4 address must not be empty.")
    if (
        _has_control_or_line_sep(value)
        or any(ch.isspace() for ch in value)
        or not value.isascii()
    ):
        raise exc_type("IPv4 address contains invalid characters.")
    try:
        return IPv4Address(value)
    except AddressValueError:
        raise exc_type("Invalid IPv4 address syntax.") from None


def validate_public_ipv4(value: str) -> IPv4Address:
    """Validate and return a strictly globally routable IPv4Address."""
    ip = _parse_ipv4_literal(value, exc_type=IpDetectionError)
    if not _is_strictly_global_ipv4(ip):
        raise IpDetectionError("Detected IPv4 address is not globally routable.")
    return ip


def validate_mock_ipv4(value: str) -> IPv4Address:
    """Validate an IPv4 address allowing global or RFC 5737 TEST-NET ranges."""
    ip = _parse_ipv4_literal(value, exc_type=ValueError)
    if _is_strictly_global_ipv4(ip) or any(
        ip in network for network in TEST_NET_NETWORKS
    ):
        return ip
    raise ValueError(
        "Mock IPv4 address must be globally routable or within RFC 5737 TEST-NET ranges."
    )


def _parse_ipv4_response(raw_body: bytes) -> IPv4Address:
    """Enforce size limit, strict UTF-8 decoding, ASCII whitespace strip, and validation."""
    if not isinstance(raw_body, (bytes, bytearray)):
        raise IpDetectionError("Response body must be bytes.")
    if len(raw_body) > MAX_RESPONSE_BYTES:
        raise IpDetectionError(
            f"Response body exceeds {MAX_RESPONSE_BYTES}-byte limit."
        )
    try:
        text = bytes(raw_body).decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        raise IpDetectionError("Response body is not valid UTF-8.") from None
    candidate = text.strip(_HTTP_ASCII_WHITESPACE)
    return validate_public_ipv4(candidate)


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection restricted strictly to AF_INET sockets with verified TLS."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        timeout: float | None = socket._GLOBAL_DEFAULT_TIMEOUT,  # type: ignore[assignment]
        source_address: tuple[str, int] | None = None,
        *,
        context: ssl.SSLContext | None = None,
        blocksize: int = 8192,
        getaddrinfo: GetAddrInfoFn | None = None,
        socket_factory: SocketFactory | None = None,
    ) -> None:
        super().__init__(
            host,
            port=port,
            timeout=timeout,
            source_address=source_address,
            context=context,
            blocksize=blocksize,
        )
        self._getaddrinfo = getaddrinfo
        self._socket_factory = socket_factory

    def connect(self) -> None:
        """Resolve and connect using AF_INET only, preserving TLS SNI and verification."""
        if self._tunnel_host:
            raise OSError("HTTP tunneling is not permitted.")

        resolver = self._getaddrinfo or socket.getaddrinfo
        make_socket = self._socket_factory or socket.socket

        addrinfos = resolver(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        ipv4_addrinfos = [entry for entry in addrinfos if entry[0] == socket.AF_INET]
        if not ipv4_addrinfos:
            raise OSError("No IPv4 address resolved for host.")

        last_error: OSError | None = None
        sock: socket.socket | None = None
        for family, socktype, proto, _canonname, sockaddr in ipv4_addrinfos:
            candidate: socket.socket | None = None
            try:
                candidate = make_socket(family, socktype, proto)
                if self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                    candidate.settimeout(self.timeout)
                if self.source_address:
                    candidate.bind(self.source_address)
                candidate.connect(sockaddr)
                sock = candidate
                break
            except BaseException as exc:
                if candidate is not None:
                    with contextlib.suppress(OSError):
                        candidate.close()
                if isinstance(exc, OSError):
                    last_error = exc
                    continue
                raise

        if sock is None:
            if last_error is not None:
                raise last_error
            raise OSError("No IPv4 address resolved for host.")

        try:
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class _IPv4HTTPSHandler(urllib.request.HTTPSHandler):
    """urllib HTTPS handler backed by _IPv4HTTPSConnection."""

    def __init__(
        self,
        *,
        debuglevel: int = 0,
        context: ssl.SSLContext | None = None,
        getaddrinfo: GetAddrInfoFn | None = None,
        socket_factory: SocketFactory | None = None,
    ) -> None:
        self._context = context if context is not None else ssl.create_default_context()
        self._getaddrinfo = getaddrinfo
        self._socket_factory = socket_factory
        super().__init__(debuglevel=debuglevel, context=self._context)

    def https_open(self, req: urllib.request.Request) -> Any:
        def _connection_factory(host: str, **kwargs: Any) -> _IPv4HTTPSConnection:
            return _IPv4HTTPSConnection(
                host,
                getaddrinfo=self._getaddrinfo,
                socket_factory=self._socket_factory,
                **kwargs,
            )

        return self.do_open(_connection_factory, req, context=self._context)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Reject all HTTP 3xx redirects without following them or leaking Location."""

    def _reject(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        headers: Any,
    ) -> NoReturn:
        if fp is not None:
            with contextlib.suppress(Exception):
                fp.close()
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect ({code}) rejected",
            headers,
            io.BytesIO(b""),
        )

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_300(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_301(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_302(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_303(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_304(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_305(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_306(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_307(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)

    def http_error_308(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
    ) -> NoReturn:
        self._reject(req, fp, code, headers)


def _build_default_opener(
    *,
    ssl_context: ssl.SSLContext | None = None,
    getaddrinfo: GetAddrInfoFn | None = None,
    socket_factory: SocketFactory | None = None,
) -> urllib.request.OpenerDirector:
    """Build an isolated HTTPS-only opener omitting proxy and non-HTTPS handlers."""
    opener = urllib.request.OpenerDirector()
    opener.addheaders = []
    opener.add_handler(
        _IPv4HTTPSHandler(
            context=ssl_context,
            getaddrinfo=getaddrinfo,
            socket_factory=socket_factory,
        )
    )
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.UnknownHandler())
    return opener


class HttpsEchoIpProvider:
    """Query IPv4-specific HTTPS echo endpoints sequentially with fallback."""

    def __init__(
        self,
        providers: Sequence[str],
        timeout_seconds: float = 5.0,
        *,
        opener: UrlOpener | None = None,
        ssl_context: ssl.SSLContext | None = None,
        getaddrinfo: GetAddrInfoFn | None = None,
        socket_factory: SocketFactory | None = None,
        warn_stream: TextIO | None = None,
    ) -> None:
        if isinstance(providers, (str, bytes, bytearray)):
            raise TypeError(
                "providers must be a sequence of URL strings, not str or bytes."
            )
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a positive finite number.")

        self.providers: tuple[str, ...] = tuple(providers)
        self.timeout_seconds: float = float(timeout_seconds)
        self._opener = opener
        self._ssl_context = ssl_context
        self._getaddrinfo = getaddrinfo
        self._socket_factory = socket_factory
        self._warn_stream = warn_stream

    def _emit_warning(self, sanitized_url: str, reason: str) -> None:
        stream = self._warn_stream if self._warn_stream is not None else sys.stderr
        safe_reason = _safe_ascii(reason)
        with contextlib.suppress(OSError, ValueError):
            stream.write(f"[WARN] IP provider {sanitized_url} failed: {safe_reason}\n")

    def _get_opener(self) -> UrlOpener:
        if self._opener is not None:
            return self._opener
        return _build_default_opener(
            ssl_context=self._ssl_context,
            getaddrinfo=self._getaddrinfo,
            socket_factory=self._socket_factory,
        )

    def _fetch_single(self, provider_url: str) -> IPv4Address:
        validated_url = _validate_provider_url(provider_url)
        request = urllib.request.Request(
            validated_url,
            headers={"User-Agent": USER_AGENT},
            method="GET",
        )
        opener = self._get_opener()
        with contextlib.closing(
            opener.open(request, timeout=self.timeout_seconds)
        ) as response:
            status = getattr(response, "status", None)
            if status is None and hasattr(response, "getcode"):
                status = response.getcode()
            if type(status) is not int:
                raise IpDetectionError("Invalid HTTP status code.")
            if status in _HTTP_REDIRECT_CODES:
                raise IpDetectionError(f"HTTP redirect ({status}) rejected.")
            if status != 200:
                raise IpDetectionError(f"Unexpected HTTP status ({status}).")
            raw_body = response.read(MAX_RESPONSE_BYTES + 1)
        return _parse_ipv4_response(raw_body)

    def fetch_ip(self) -> IPv4Address:
        """Query configured providers in order and return the first valid global IPv4."""
        if not self.providers:
            raise IpDetectionError("No IP providers configured.")

        failures: list[str] = []
        for provider_url in self.providers:
            display_url = _sanitize_url_for_log(provider_url)
            try:
                return self._fetch_single(provider_url)
            except urllib.error.HTTPError as exc:
                with contextlib.suppress(Exception):
                    exc.close()
                if type(exc.code) is int and exc.code in _HTTP_REDIRECT_CODES:
                    reason = f"HTTP redirect ({exc.code}) rejected."
                else:
                    reason = f"HTTP error ({_safe_ascii(str(exc.code))})."
            except urllib.error.URLError as exc:
                reason_obj = exc.reason
                if isinstance(reason_obj, OSError):
                    reason = (
                        f"Network error: {type(reason_obj).__name__}"
                        f"{_errno_suffix(reason_obj)}"
                    )
                elif isinstance(reason_obj, (str, bytes, bytearray)):
                    reason = "Network error: URL error."
                else:
                    reason = f"Network error: {type(reason_obj).__name__}"
            except IpDetectionError as exc:
                reason = _safe_ascii(str(exc))
            except http.client.HTTPException as exc:
                reason = f"HTTP protocol error: {type(exc).__name__}"
            except (OSError, ValueError) as exc:
                suffix = _errno_suffix(exc) if isinstance(exc, OSError) else ""
                reason = f"Request error: {type(exc).__name__}{suffix}"

            self._emit_warning(display_url, reason)
            failures.append(f"{display_url}: {reason}")

        summary = "; ".join(failures)
        raise IpDetectionError(
            f"All IP providers failed ({len(failures)}): {summary}"
        )


class StaticIpProvider:
    """Return a fixed IPv4 address for dry-run and unit testing."""

    def __init__(self, ip: IPv4Address) -> None:
        if not isinstance(ip, IPv4Address):
            raise TypeError("ip must be an ipaddress.IPv4Address instance.")
        self.ip = ip

    def fetch_ip(self) -> IPv4Address:
        return self.ip


__all__ = [
    "MAX_RESPONSE_BYTES",
    "USER_AGENT",
    "CGNAT_NETWORK",
    "TEST_NET_NETWORKS",
    "UrlOpener",
    "IpProvider",
    "HttpsEchoIpProvider",
    "StaticIpProvider",
    "validate_public_ipv4",
    "validate_mock_ipv4",
]
