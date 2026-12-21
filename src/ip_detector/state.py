"""Atomic JSON state persistence for the last known IPv4 address."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import datetime
import errno
from ipaddress import AddressValueError, IPv4Address
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Final, Protocol

from ip_detector._validation import (
    chmod_hint as _chmod_hint,
    errno_suffix as _errno_suffix,
    has_control_or_line_sep as _has_control_or_line_sep,
    safe_label as _safe_label,
)
from ip_detector.exceptions import StateError

STATE_SCHEMA_VERSION: Final[int] = 1
EXPECTED_STATE_KEYS: Final[frozenset[str]] = frozenset(
    {"version", "last_ip", "updated_at"}
)
MAX_STATE_BYTES: Final[int] = 4096  # Bounded read cap; valid payload is ~90 bytes
STATE_DIR_MODE: Final[int] = 0o700
STATE_FILE_MODE: Final[int] = 0o600
DEFAULT_MOCK_UPDATED_AT: Final[str] = "1970-01-01T00:00:00Z"

_MAX_ERROR_DETAIL_CHARS: Final[int] = 160
_MAX_TMP_ATTEMPTS: Final[int] = 16
_FSYNC_IGNORED_ERRNOS: Final[frozenset[int]] = frozenset(
    {
        err
        for err in (
            errno.EINVAL,
            getattr(errno, "ENOTSUP", None),
            getattr(errno, "EOPNOTSUPP", None),
        )
        if err is not None
    }
)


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


def _safe_path_label(path: Path) -> str:
    """Format a filesystem path safely as printable 7-bit ASCII."""
    return _safe_label(str(path))


def _expand_state_path(path: Path | str) -> Path:
    """Validate and expand a state file path without calling .resolve()."""
    if not isinstance(path, (Path, str)):
        raise StateError("State file path must be a string or Path.")
    raw = str(path)
    if not raw or not raw.strip():
        raise StateError("State file path must not be empty.")
    if _has_control_or_line_sep(raw):
        raise StateError(
            f"State file path contains forbidden control characters: {_safe_label(raw)}"
        )
    if raw.endswith(os.sep) or (os.altsep is not None and raw.endswith(os.altsep)):
        raise StateError(
            f"State path must name a file, not a directory: {_safe_label(raw)}"
        )
    try:
        expanded = Path(raw).expanduser()
    except (RuntimeError, ValueError) as exc:
        raise StateError("Invalid state file path.") from exc
    expanded_str = str(expanded)
    if _has_control_or_line_sep(expanded_str):
        raise StateError(
            "Expanded state file path contains forbidden control characters: "
            f"{_safe_label(expanded_str)}"
        )
    if (
        not expanded.name
        or expanded.name in {".", ".."}
        or os.path.basename(raw) in {".", ".."}
    ):
        raise StateError(
            f"State path must name a file, not a directory: {_safe_path_label(expanded)}"
        )
    return expanded


def _validate_updated_at(value: Any, *, field_name: str = "updated_at") -> str:
    """Validate an ASCII ISO-8601 date-time string without whitespace or controls."""
    if type(value) is not str:
        raise StateError(f"State field '{field_name}' must be a string.")
    if (
        not value
        or not value.isascii()
        or _has_control_or_line_sep(value)
        or any(ch.isspace() for ch in value)
    ):
        raise StateError(
            f"State field '{field_name}' must be a non-empty ASCII ISO-8601 "
            "timestamp without whitespace or control characters."
        )
    if "T" not in value and "t" not in value:
        raise StateError(
            f"State field '{field_name}' must be a full ISO-8601 date-time timestamp."
        )
    try:
        datetime.fromisoformat(value)
    except ValueError:
        raise StateError(
            f"State field '{field_name}' is not a valid ISO-8601 timestamp."
        ) from None
    return value


def _validate_last_ip(value: Any) -> IPv4Address:
    """Validate an ASCII IPv4 literal string (including RFC 5737 addresses)."""
    if type(value) is not str:
        raise StateError("State field 'last_ip' must be a string.")
    if (
        not value
        or not value.isascii()
        or _has_control_or_line_sep(value)
        or any(ch.isspace() for ch in value)
    ):
        raise StateError(
            "State field 'last_ip' must be a non-empty ASCII IPv4 address "
            "without whitespace or control characters."
        )
    try:
        return IPv4Address(value)
    except AddressValueError:
        raise StateError(
            "State field 'last_ip' is not a valid IPv4 address."
        ) from None


def _validate_state(state: IpState) -> IpState:
    """Validate an IpState instance before serialization or in-memory storage."""
    if not isinstance(state, IpState):
        raise StateError("State must be an IpState instance.")
    if not isinstance(state.last_ip, IPv4Address):
        raise StateError("State field 'last_ip' must be an IPv4Address instance.")
    _validate_updated_at(state.updated_at)
    return state


def _reject_json_constant(token: str) -> Any:
    """Reject non-standard JSON numeric constants (NaN, Infinity, -Infinity)."""
    detail = _safe_label(token, max_len=_MAX_ERROR_DETAIL_CHARS)
    raise StateError(f"State file contains forbidden JSON constant: {detail}")


def _no_duplicate_keys_object_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject duplicate JSON object keys while parsing state files."""
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            detail = _safe_label(key, max_len=_MAX_ERROR_DETAIL_CHARS)
            raise StateError(f"State file contains duplicate JSON key: {detail}")
        obj[key] = value
    return obj


def _parse_state_bytes(raw_bytes: bytes, *, path: Path) -> IpState:
    """Enforce size limit, strict UTF-8 decoding, and strict JSON schema checks."""
    label = _safe_path_label(path)
    if len(raw_bytes) > MAX_STATE_BYTES:
        raise StateError(
            f"State file exceeds maximum allowed size ({MAX_STATE_BYTES} bytes): {label}"
        )
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise StateError(f"State file is not valid UTF-8: {label}") from exc

    try:
        parsed = json.loads(
            text,
            parse_constant=_reject_json_constant,
            object_pairs_hook=_no_duplicate_keys_object_hook,
        )
    except StateError:
        raise
    except json.JSONDecodeError as exc:
        detail = _safe_label(exc.msg, max_len=_MAX_ERROR_DETAIL_CHARS)
        raise StateError(
            f"State file contains invalid JSON ({label}): {detail}"
        ) from exc
    except RecursionError:
        raise StateError(
            f"State file nesting exceeds recursion limit: {label}"
        ) from None

    if not isinstance(parsed, dict):
        raise StateError(f"State file root must be a JSON object: {label}")

    keys = set(parsed)
    if keys != EXPECTED_STATE_KEYS:
        missing = sorted(EXPECTED_STATE_KEYS - keys)
        extra = sorted(keys - EXPECTED_STATE_KEYS)
        parts: list[str] = []
        if missing:
            formatted = ", ".join(
                _safe_label(k, max_len=_MAX_ERROR_DETAIL_CHARS) for k in missing
            )
            parts.append(f"missing {formatted}")
        if extra:
            formatted = ", ".join(
                _safe_label(k, max_len=_MAX_ERROR_DETAIL_CHARS) for k in extra
            )
            parts.append(f"unexpected {formatted}")
        raise StateError(
            f"State file schema mismatch ({label}): {'; '.join(parts)}"
        )

    version = parsed["version"]
    if type(version) is not int or version != STATE_SCHEMA_VERSION:
        raise StateError(
            f"Unsupported or invalid state schema version ({label}); "
            f"expected integer {STATE_SCHEMA_VERSION}."
        )

    last_ip = _validate_last_ip(parsed["last_ip"])
    updated_at = _validate_updated_at(parsed["updated_at"])
    return IpState(last_ip=last_ip, updated_at=updated_at)


def _check_parent_dir_if_exists(parent: Path) -> bool:
    """Validate parent directory without following symlinks; return False if absent."""
    label = _safe_path_label(parent)
    try:
        st = os.lstat(parent)
    except FileNotFoundError:
        return False
    except NotADirectoryError as exc:
        raise StateError(f"State parent path is not a directory: {label}") from exc
    except OSError as exc:
        raise StateError(
            f"Failed to inspect state directory: {label}{_errno_suffix(exc)}"
        ) from exc

    if stat.S_ISLNK(st.st_mode):
        raise StateError(f"State directory must not be a symlink: {label}")
    if not stat.S_ISDIR(st.st_mode):
        raise StateError(f"State parent path must be a directory: {label}")

    expected_uid = os.geteuid()
    if st.st_uid != expected_uid:
        raise StateError(
            f"State directory must be owned by current user (uid {expected_uid}): {label}"
        )
    mode = stat.S_IMODE(st.st_mode)
    if (mode & 0o077) != 0:
        raise StateError(
            f"Insecure permissions ({mode:04o}) on state directory {label}; "
            f"run: {_chmod_hint(parent, '700')}"
        )
    return True


def _ensure_parent_dir(parent: Path) -> None:
    """Validate existing ancestors and create missing parent segments with mode 0700."""
    missing: list[Path] = []
    current = parent

    while True:
        label = _safe_path_label(current)
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            missing.append(current)
            next_parent = current.parent
            if next_parent == current:
                raise StateError(
                    f"State parent directory could not be resolved: {_safe_path_label(parent)}"
                ) from None
            current = next_parent
            continue
        except NotADirectoryError as exc:
            raise StateError(
                f"State parent path is not a directory: {label}"
            ) from exc
        except OSError as exc:
            raise StateError(
                f"Failed to inspect state directory: {label}{_errno_suffix(exc)}"
            ) from exc

        if stat.S_ISLNK(st.st_mode):
            raise StateError(f"State directory must not be a symlink: {label}")
        if not stat.S_ISDIR(st.st_mode):
            raise StateError(f"State parent path must be a directory: {label}")

        # Allow preexisting 0755 ancestors above parent, but enforce owner/0700 on parent itself.
        if current == parent:
            expected_uid = os.geteuid()
            if st.st_uid != expected_uid:
                raise StateError(
                    f"State directory must be owned by current user (uid {expected_uid}): {label}"
                )
            mode = stat.S_IMODE(st.st_mode)
            if (mode & 0o077) != 0:
                raise StateError(
                    f"Insecure permissions ({mode:04o}) on state directory {label}; "
                    f"run: {_chmod_hint(parent, '700')}"
                )
        break

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    for segment in reversed(missing):
        seg_label = _safe_path_label(segment)
        created = False
        try:
            os.mkdir(segment, STATE_DIR_MODE)
            created = True
        except FileExistsError:
            created = False
        except OSError as exc:
            raise StateError(
                f"Failed to create state directory: {seg_label}{_errno_suffix(exc)}"
            ) from exc

        dir_fd = -1
        try:
            dir_fd = os.open(segment, dir_flags)
            st = os.fstat(dir_fd)
            if not stat.S_ISDIR(st.st_mode):
                raise StateError(
                    f"State parent path must be a directory: {seg_label}"
                )
            if created:
                os.fchmod(dir_fd, STATE_DIR_MODE)
            elif segment == parent:
                expected_uid = os.geteuid()
                if st.st_uid != expected_uid:
                    raise StateError(
                        f"State directory must be owned by current user (uid {expected_uid}): {seg_label}"
                    )
                mode = stat.S_IMODE(st.st_mode)
                if (mode & 0o077) != 0:
                    raise StateError(
                        f"Insecure permissions ({mode:04o}) on state directory "
                        f"{seg_label}; run: {_chmod_hint(segment, '700')}"
                    )
        except StateError:
            raise
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise StateError(
                    f"State directory must not be a symlink: {seg_label}"
                ) from exc
            if exc.errno == errno.ENOTDIR:
                raise StateError(
                    f"State parent path must be a directory: {seg_label}"
                ) from exc
            raise StateError(
                f"Failed to secure state directory: {seg_label}{_errno_suffix(exc)}"
            ) from exc
        finally:
            if dir_fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(dir_fd)


def _fsync_directory(parent: Path) -> None:
    """Flush directory metadata after atomic replace, ignoring unsupported errnos."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | os.O_NOFOLLOW
    dir_fd = -1
    try:
        try:
            dir_fd = os.open(parent, flags)
        except OSError as exc:
            if exc.errno == errno.EACCES:
                return
            raise
        try:
            os.fsync(dir_fd)
        except OSError as exc:
            if exc.errno in _FSYNC_IGNORED_ERRNOS:
                return
            raise
    except OSError as exc:
        raise StateError(
            f"Failed to sync state directory: {_safe_path_label(parent)}"
            f"{_errno_suffix(exc)}"
        ) from exc
    finally:
        if dir_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(dir_fd)


class JsonFileStateStore:
    """JSON file-backed state store enforcing 0700/0600 permissions and atomic writes."""

    def __init__(self, path: Path | str) -> None:
        self._raw_path: Path | str = path
        if isinstance(path, Path):
            self.path: Path = path
        elif isinstance(path, str):
            self.path = Path(path)
        else:
            self.path = path  # type: ignore[assignment]

    def load(self) -> IpState | None:
        """Load and strictly validate state JSON without following symlinks."""
        expanded = _expand_state_path(self._raw_path)
        label = _safe_path_label(expanded)
        if not _check_parent_dir_if_exists(expanded.parent):
            return None

        # Use lstat first so dangling symlinks fail loudly instead of returning None.
        try:
            st = os.lstat(expanded)
        except FileNotFoundError:
            return None
        except NotADirectoryError as exc:
            raise StateError(f"State parent path is not a directory: {label}") from exc
        except OSError as exc:
            raise StateError(
                f"Failed to inspect state file: {label}{_errno_suffix(exc)}"
            ) from exc

        if stat.S_ISLNK(st.st_mode):
            raise StateError(f"State file must not be a symlink: {label}")
        if not stat.S_ISREG(st.st_mode):
            raise StateError(f"State path must be a regular file: {label}")

        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(expanded, flags)
        except FileNotFoundError:
            return None
        except IsADirectoryError as exc:
            raise StateError(
                f"State path is a directory, not a regular file: {label}"
            ) from exc
        except PermissionError as exc:
            raise StateError(
                f"Permission denied reading state file: {label}"
            ) from exc
        except ValueError as exc:
            raise StateError("Invalid state file path.") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise StateError(f"State file must not be a symlink: {label}") from exc
            raise StateError(
                f"Failed to open state file: {label}{_errno_suffix(exc)}"
            ) from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise StateError(f"State path must be a regular file: {label}")
            expected_uid = os.geteuid()
            if st.st_uid != expected_uid:
                raise StateError(
                    f"State file must be owned by current user (uid {expected_uid}): {label}"
                )
            mode = stat.S_IMODE(st.st_mode)
            if (mode & 0o077) != 0:
                raise StateError(
                    f"Insecure permissions ({mode:04o}) on state file {label}; "
                    f"run: {_chmod_hint(expanded, '600')}"
                )
            handle = os.fdopen(fd, "rb")
            fd = -1
            with handle:
                raw = handle.read(MAX_STATE_BYTES + 1)
        except StateError:
            raise
        except OSError as exc:
            raise StateError(
                f"Failed to read state file: {label}{_errno_suffix(exc)}"
            ) from exc
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

        return _parse_state_bytes(raw, path=expanded)

    def save(self, state: IpState) -> None:
        """Persist state atomically with 0700 parent directory and 0600 file mode."""
        _validate_state(state)
        payload = {
            "version": STATE_SCHEMA_VERSION,
            "last_ip": str(state.last_ip),
            "updated_at": state.updated_at,
        }
        data = (
            json.dumps(payload, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
        ).encode("utf-8")
        if len(data) > MAX_STATE_BYTES:
            raise StateError(
                f"Serialized state exceeds maximum allowed size ({MAX_STATE_BYTES} bytes)."
            )

        expanded = _expand_state_path(self._raw_path)
        label = _safe_path_label(expanded)
        parent = expanded.parent
        _ensure_parent_dir(parent)

        try:
            st = os.lstat(expanded)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise StateError(
                f"Failed to inspect state path: {label}{_errno_suffix(exc)}"
            ) from exc
        else:
            if stat.S_ISLNK(st.st_mode):
                raise StateError(f"State file must not be a symlink: {label}")
            if not stat.S_ISREG(st.st_mode):
                raise StateError(f"State path must be a regular file: {label}")

        tmp_path: Path | None = None
        fd = -1
        tmp_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        parent_label = _safe_path_label(parent)
        for _ in range(_MAX_TMP_ATTEMPTS):
            candidate = (
                parent / f".ip-detector-state.{os.getpid()}.{secrets.token_hex(8)}.tmp"
            )
            try:
                fd = os.open(candidate, tmp_flags, STATE_FILE_MODE)
            except FileExistsError:
                continue
            except OSError as exc:
                raise StateError(
                    f"Failed to create temporary state file in {parent_label}"
                    f"{_errno_suffix(exc)}"
                ) from exc
            tmp_path = candidate
            break

        if tmp_path is None or fd < 0:
            raise StateError(
                f"Failed to allocate unique temporary state file in {parent_label}"
            )

        replaced = False
        try:
            os.fchmod(fd, STATE_FILE_MODE)
            view = memoryview(data)
            written_total = 0
            while written_total < len(view):
                written = os.write(fd, view[written_total:])
                if written <= 0:
                    raise OSError(errno.EIO, "Short write returned zero bytes")
                written_total += written
            os.fsync(fd)
            close_fd = fd
            fd = -1
            os.close(close_fd)
            os.replace(tmp_path, expanded)
            replaced = True
        except StateError:
            raise
        except OSError as exc:
            raise StateError(
                f"Failed to write state file atomically: {label}{_errno_suffix(exc)}"
            ) from exc
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)
            if not replaced:
                with contextlib.suppress(OSError):
                    os.unlink(tmp_path)

        _fsync_directory(parent)


class ReadOnlyStateStore:
    """Non-mutating StateStore wrapper for --dry-run and dry_run backend."""

    def __init__(self, delegate: StateStore) -> None:
        self._delegate = delegate

    @property
    def delegate(self) -> StateStore:
        """Return the underlying delegate state store."""
        return self._delegate

    def load(self) -> IpState | None:
        """Delegate state loading without modifying disk."""
        return self._delegate.load()

    def save(self, state: IpState) -> None:
        """No-op save so dry-run execution never creates directories or writes files."""
        _ = state


class InMemoryStateStore:
    """In-memory StateStore for --dry-run mock state and offline unit tests."""

    def __init__(
        self,
        initial: IpState | IPv4Address | None = None,
        *,
        default_updated_at: str = DEFAULT_MOCK_UPDATED_AT,
    ) -> None:
        _validate_updated_at(default_updated_at, field_name="default_updated_at")
        if initial is None:
            self._state: IpState | None = None
        elif isinstance(initial, IpState):
            self._state = _validate_state(initial)
        elif isinstance(initial, IPv4Address):
            self._state = IpState(last_ip=initial, updated_at=default_updated_at)
        else:
            raise TypeError("initial must be an IpState, IPv4Address, or None.")

    @property
    def state(self) -> IpState | None:
        """Return the current in-memory state."""
        return self._state

    def load(self) -> IpState | None:
        """Return the current in-memory state, or None if unset."""
        return self._state

    def save(self, state: IpState) -> None:
        """Validate and store the updated state in memory."""
        self._state = _validate_state(state)


__all__ = [
    "STATE_SCHEMA_VERSION",
    "EXPECTED_STATE_KEYS",
    "MAX_STATE_BYTES",
    "STATE_DIR_MODE",
    "STATE_FILE_MODE",
    "DEFAULT_MOCK_UPDATED_AT",
    "IpState",
    "StateStore",
    "JsonFileStateStore",
    "ReadOnlyStateStore",
    "InMemoryStateStore",
]
