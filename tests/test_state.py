"""Offline unit tests for atomic 0600 JSON state persistence."""

from __future__ import annotations

import errno
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import socket
import stat
from typing import Any

import pytest

from ip_detector import state as state_mod
from ip_detector.exceptions import EXIT_STATE_ERROR, StateError
from ip_detector.state import (
    DEFAULT_MOCK_UPDATED_AT,
    EXPECTED_STATE_KEYS,
    MAX_STATE_BYTES,
    STATE_DIR_MODE,
    STATE_FILE_MODE,
    STATE_SCHEMA_VERSION,
    InMemoryStateStore,
    IpState,
    JsonFileStateStore,
    ReadOnlyStateStore,
)

TEST_IP_1 = IPv4Address("203.0.113.10")
TEST_IP_2 = IPv4Address("198.51.100.5")
TEST_IP_3 = IPv4Address("192.0.2.1")
VALID_TS = "2026-12-21T05:00:00Z"


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _assert_pure_ascii_error(exc: BaseException) -> str:
    msg = str(exc)
    assert msg, "Error message must not be empty"
    assert msg.isascii(), f"Error message is not pure ASCII: {msg!r}"
    assert all(
        0x20 <= ord(ch) <= 0x7E for ch in msg
    ), f"Error message contains control characters: {msg!r}"
    return msg


def _make_private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, STATE_DIR_MODE)
    return path


def _write_state_file(path: Path, content: bytes, *, mode: int = STATE_FILE_MODE) -> Path:
    _make_private_dir(path.parent)
    path.write_bytes(content)
    os.chmod(path, mode)
    return path


def _valid_payload(
    *,
    version: Any = STATE_SCHEMA_VERSION,
    last_ip: Any = "203.0.113.10",
    updated_at: Any = VALID_TS,
) -> bytes:
    return (
        json.dumps(
            {"version": version, "last_ip": last_ip, "updated_at": updated_at},
            indent=2,
        )
        + "\n"
    ).encode("utf-8")


# ---------------------------------------------------------------------------
# 1. First-run & round-trip behavior
# ---------------------------------------------------------------------------


def test_public_exports_and_exit_code() -> None:
    expected = {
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
    }
    assert set(state_mod.__all__) == expected
    assert STATE_SCHEMA_VERSION == 1
    assert EXPECTED_STATE_KEYS == frozenset({"version", "last_ip", "updated_at"})
    assert StateError.exit_code == EXIT_STATE_ERROR == 6


def test_load_missing_parent_dir_returns_none_without_creating_dir(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "missing" / "nested"
    store = JsonFileStateStore(parent / "state.json")

    assert store.load() is None
    assert not parent.exists()
    assert not (tmp_path / "missing").exists()


def test_load_missing_file_in_private_dir_returns_none(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "state")
    store = JsonFileStateStore(parent / "state.json")

    assert store.load() is None


def test_save_and_load_round_trip_creates_0700_dir_and_0600_file(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "a" / "b" / "ip-detector"
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)
    expected = IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)

    store.save(expected)

    assert stat.S_IMODE(os.lstat(tmp_path / "a").st_mode) == STATE_DIR_MODE
    assert stat.S_IMODE(os.lstat(tmp_path / "a" / "b").st_mode) == STATE_DIR_MODE
    assert stat.S_IMODE(os.lstat(parent).st_mode) == STATE_DIR_MODE
    assert stat.S_IMODE(os.lstat(state_path).st_mode) == STATE_FILE_MODE

    raw_text = state_path.read_text(encoding="utf-8")
    assert raw_text.endswith("\n")
    assert raw_text.isascii()
    assert json.loads(raw_text) == {
        "version": 1,
        "last_ip": "203.0.113.10",
        "updated_at": VALID_TS,
    }
    assert list(parent.iterdir()) == [state_path]
    assert store.load() == expected


@pytest.mark.parametrize(
    "ip_text",
    ["192.0.2.1", "198.51.100.5", "203.0.113.10", "10.0.0.1"],
)
def test_state_accepts_any_valid_ipv4_without_is_global_filter(
    tmp_path: Path, ip_text: str
) -> None:
    store = JsonFileStateStore(tmp_path / "state" / "state.json")
    expected = IpState(last_ip=IPv4Address(ip_text), updated_at=VALID_TS)

    store.save(expected)
    assert store.load() == expected


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-12-21T05:00:00Z",
        "2026-12-21T05:00:00+00:00",
        "2026-12-21T05:00:00-05:30",
        "2026-12-21T05:00:00.123456Z",
        "2026-12-21T05:00:00",
        "2026-12-21t05:00:00Z",
    ],
)
def test_valid_iso8601_timestamps_round_trip(
    tmp_path: Path, timestamp: str
) -> None:
    store = JsonFileStateStore(tmp_path / "state" / "state.json")
    expected = IpState(last_ip=TEST_IP_2, updated_at=timestamp)

    store.save(expected)
    assert store.load() == expected


def test_tilde_expansion_lazy_and_without_resolve(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))

    def forbid_resolve(self: Path, strict: bool = False) -> Path:
        raise AssertionError("Path.resolve() must not be called")

    monkeypatch.setattr(Path, "resolve", forbid_resolve)

    store = JsonFileStateStore("~/state-dir/state.json")
    assert str(store.path) == "~/state-dir/state.json"

    assert store.load() is None
    expected = IpState(last_ip=TEST_IP_3, updated_at=VALID_TS)
    store.save(expected)
    assert store.load() == expected
    assert (home / "state-dir" / "state.json").is_file()


def test_restrictive_umask_still_yields_0700_dir_and_0600_file(
    tmp_path: Path,
) -> None:
    parent = tmp_path / "umask-dir"
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)

    old_umask = os.umask(0o277)
    try:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    finally:
        os.umask(old_umask)

    assert stat.S_IMODE(os.lstat(parent).st_mode) == STATE_DIR_MODE
    assert stat.S_IMODE(os.lstat(state_path).st_mode) == STATE_FILE_MODE


def test_preexisting_0755_ancestor_above_parent_is_allowed(tmp_path: Path) -> None:
    ancestor = tmp_path / "xdg-state"
    ancestor.mkdir()
    os.chmod(ancestor, 0o755)
    parent = ancestor / "ip-detector"
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)

    store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))

    assert stat.S_IMODE(os.lstat(ancestor).st_mode) == 0o755
    assert stat.S_IMODE(os.lstat(parent).st_mode) == STATE_DIR_MODE
    assert stat.S_IMODE(os.lstat(state_path).st_mode) == STATE_FILE_MODE


def test_load_accepts_0400_file_and_0500_dir(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "readonly-state")
    state_path = _write_state_file(parent / "state.json", _valid_payload(), mode=0o400)
    os.chmod(parent, 0o500)
    try:
        store = JsonFileStateStore(state_path)
        assert store.load() == IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    finally:
        os.chmod(parent, STATE_DIR_MODE)


def test_save_replaces_existing_file_atomically_with_fsync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "atomic")
    state_path = _write_state_file(
        parent / "state.json",
        _valid_payload(last_ip=str(TEST_IP_1)),
        mode=0o644,
    )
    store = JsonFileStateStore(state_path)

    real_replace = os.replace
    real_fsync = os.fsync
    replace_calls: list[tuple[Path, Path]] = []
    fsync_fds: list[int] = []

    def spy_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        src_p, dst_p = Path(src), Path(dst)
        replace_calls.append((src_p, dst_p))
        real_replace(src, dst)

    def spy_fsync(fd: int) -> None:
        fsync_fds.append(fd)
        real_fsync(fd)

    monkeypatch.setattr(os, "replace", spy_replace)
    monkeypatch.setattr(os, "fsync", spy_fsync)

    updated = IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z")
    store.save(updated)

    assert len(replace_calls) == 1
    src_path, dst_path = replace_calls[0]
    assert src_path.parent == parent
    assert src_path.name.startswith(f".ip-detector-state.{os.getpid()}.")
    assert src_path.name.endswith(".tmp")
    assert dst_path == state_path
    assert len(fsync_fds) == 2
    assert stat.S_IMODE(os.lstat(state_path).st_mode) == STATE_FILE_MODE
    assert list(parent.iterdir()) == [state_path]
    assert store.load() == updated


# ---------------------------------------------------------------------------
# 2. Atomic failure & cleanup
# ---------------------------------------------------------------------------


def test_save_write_enospc_preserves_previous_state_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "enospc")
    previous = IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)
    store.save(previous)

    def fail_write(fd: int, data: Any) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "write", fail_write)

    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z"))

    msg = _assert_pure_ascii_error(exc_info.value)
    assert f"errno {errno.ENOSPC}" in msg
    assert list(parent.iterdir()) == [state_path]
    assert store.load() == previous


def test_save_handles_short_writes_and_rejects_zero_byte_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "short-write")
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)
    real_write = os.write

    def chunked_write(fd: int, data: memoryview) -> int:
        return real_write(fd, data[:5])

    monkeypatch.setattr(os, "write", chunked_write)
    expected = IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    store.save(expected)
    assert store.load() == expected

    def zero_write(fd: int, data: Any) -> int:
        return 0

    monkeypatch.setattr(os, "write", zero_write)
    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z"))

    msg = _assert_pure_ascii_error(exc_info.value)
    assert f"errno {errno.EIO}" in msg
    assert list(parent.iterdir()) == [state_path]
    assert store.load() == expected


def test_save_fsync_error_preserves_previous_state_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "fsync-err")
    previous = IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)
    store.save(previous)

    def fail_fsync(fd: int) -> None:
        raise OSError(errno.EIO, "I/O error")

    monkeypatch.setattr(os, "fsync", fail_fsync)

    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z"))

    msg = _assert_pure_ascii_error(exc_info.value)
    assert f"errno {errno.EIO}" in msg
    assert list(parent.iterdir()) == [state_path]
    assert store.load() == previous


def test_save_replace_error_preserves_previous_state_and_cleans_tmp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "replace-err")
    previous = IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)
    store.save(previous)

    def fail_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
        raise OSError(errno.EACCES, "Permission denied")

    monkeypatch.setattr(os, "replace", fail_replace)

    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z"))

    msg = _assert_pure_ascii_error(exc_info.value)
    assert f"errno {errno.EACCES}" in msg
    assert list(parent.iterdir()) == [state_path]
    assert store.load() == previous


def test_save_first_run_failure_creates_no_state_or_tmp_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "first-fail")
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)

    def fail_write(fd: int, data: Any) -> int:
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(os, "write", fail_write)

    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))

    _assert_pure_ascii_error(exc_info.value)
    assert not state_path.exists()
    assert list(parent.iterdir()) == []


def test_save_retries_on_tmp_collision_without_unlinking_existing_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "collision")
    state_path = parent / "state.json"
    sentinel = parent / f".ip-detector-state.{os.getpid()}.aaaaaaaaaaaaaaaa.tmp"
    sentinel.write_text("keep-me", encoding="utf-8")

    tokens = iter(["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"])
    monkeypatch.setattr(state_mod.secrets, "token_hex", lambda n: next(tokens))

    store = JsonFileStateStore(state_path)
    expected = IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    store.save(expected)

    assert sentinel.read_text(encoding="utf-8") == "keep-me"
    assert store.load() == expected


def test_save_fails_after_exhausting_tmp_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "collision-all")
    state_path = parent / "state.json"
    sentinel = parent / f".ip-detector-state.{os.getpid()}.cccccccccccccccc.tmp"
    sentinel.write_text("keep-me", encoding="utf-8")

    monkeypatch.setattr(state_mod.secrets, "token_hex", lambda n: "cccccccccccccccc")

    store = JsonFileStateStore(state_path)
    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))

    _assert_pure_ascii_error(exc_info.value)
    assert sentinel.read_text(encoding="utf-8") == "keep-me"
    assert not state_path.exists()


def test_fsync_directory_ignores_einval_and_raises_on_eio(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "dir-fsync")
    real_fsync = os.fsync
    real_open = os.open

    allowed_fsync_errnos = [errno.EINVAL]
    for opt_name in ("ENOTSUP", "EOPNOTSUPP"):
        opt_val = getattr(errno, opt_name, None)
        if opt_val is not None:
            allowed_fsync_errnos.append(opt_val)

    for ignored_errno in allowed_fsync_errnos:
        def _ignored_on_dir(fd: int, _err: int = ignored_errno) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_err, "unsupported")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _ignored_on_dir)
        state_mod._fsync_directory(parent)

    for fatal_errno in (errno.EIO, errno.EBADF, errno.EROFS, errno.EACCES):
        def _fatal_on_dir(fd: int, _err: int = fatal_errno) -> None:
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(_err, "fatal fsync error")
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _fatal_on_dir)
        with pytest.raises(StateError) as exc_info:
            state_mod._fsync_directory(parent)
        msg = _assert_pure_ascii_error(exc_info.value)
        assert f"errno {fatal_errno}" in msg

    monkeypatch.setattr(os, "fsync", real_fsync)

    # Execute-only directory: EACCES specifically on os.open() is ignored.
    def _eacces_on_open(path: str | os.PathLike[str], flags: int, *args: Any) -> int:
        if Path(path) == parent:
            raise OSError(errno.EACCES, "Permission denied")
        return real_open(path, flags, *args)

    monkeypatch.setattr(os, "open", _eacces_on_open)
    state_mod._fsync_directory(parent)

    # Non-EACCES error on os.open() raises StateError.
    def _einval_on_open(path: str | os.PathLike[str], flags: int, *args: Any) -> int:
        if Path(path) == parent:
            raise OSError(errno.EINVAL, "Invalid argument")
        return real_open(path, flags, *args)

    monkeypatch.setattr(os, "open", _einval_on_open)
    with pytest.raises(StateError) as open_exc:
        state_mod._fsync_directory(parent)
    msg = _assert_pure_ascii_error(open_exc.value)
    assert f"errno {errno.EINVAL}" in msg


def test_parse_state_bytes_handles_recursion_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _recurse(*_args: Any, **_kwargs: Any) -> Any:
        raise RecursionError("deeply nested")

    monkeypatch.setattr(state_mod.json, "loads", _recurse)
    with pytest.raises(StateError, match="recursion limit") as exc_info:
        state_mod._parse_state_bytes(b"{}", path=tmp_path / "state.json")
    assert exc_info.value.__cause__ is None
    _assert_pure_ascii_error(exc_info.value)


def test_state_ownership_checks_reject_wrong_uid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    wrong_uid = os.getuid() + 1000
    parent = _make_private_dir(tmp_path / "owned-state")
    state_path = _write_state_file(parent / "state.json", _valid_payload())
    store = JsonFileStateStore(state_path)

    # 1. Existing parent directory wrong uid on load() and save().
    monkeypatch.setattr(state_mod.os, "geteuid", lambda: wrong_uid)
    with pytest.raises(StateError, match="owned by current user") as load_dir_exc:
        store.load()
    _assert_pure_ascii_error(load_dir_exc.value)

    with pytest.raises(StateError, match="owned by current user") as save_dir_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    _assert_pure_ascii_error(save_dir_exc.value)

    # 2. Existing parent dir ok uid, state file wrong uid on load().
    real_fstat = os.fstat

    def _fstat_wrong_uid_on_file(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if stat.S_ISREG(st.st_mode):
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    wrong_uid,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )
        return st

    monkeypatch.setattr(state_mod.os, "geteuid", os.getuid)
    monkeypatch.setattr(state_mod.os, "fstat", _fstat_wrong_uid_on_file)
    with pytest.raises(StateError, match="owned by current user") as load_file_exc:
        store.load()
    _assert_pure_ascii_error(load_file_exc.value)

    # 3. Raced parent directory creation (FileExistsError branch) with wrong uid.
    raced_parent = tmp_path / "raced-uid"
    real_lstat = os.lstat
    real_mkdir = os.mkdir
    simulated_enoent = True

    def _racing_lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        nonlocal simulated_enoent
        if Path(path) == raced_parent and simulated_enoent:
            simulated_enoent = False
            raise FileNotFoundError(errno.ENOENT, "missing", str(path))
        return real_lstat(path, *args, **kwargs)

    def _racing_mkdir(path: str | os.PathLike[str], mode: int = 0o777) -> None:
        if Path(path) == raced_parent:
            real_mkdir(path, STATE_DIR_MODE)
            raise FileExistsError(errno.EEXIST, "exists", str(path))
        real_mkdir(path, mode)

    def _fstat_wrong_uid_on_dir(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        if stat.S_ISDIR(st.st_mode):
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    wrong_uid,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )
        return st

    monkeypatch.setattr(state_mod.os, "lstat", _racing_lstat)
    monkeypatch.setattr(state_mod.os, "mkdir", _racing_mkdir)
    monkeypatch.setattr(state_mod.os, "fstat", _fstat_wrong_uid_on_dir)
    raced_store = JsonFileStateStore(raced_parent / "state.json")
    with pytest.raises(StateError, match="owned by current user") as raced_exc:
        raced_store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    _assert_pure_ascii_error(raced_exc.value)


def test_ensure_parent_dir_handles_mkdir_race_and_checks_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = tmp_path / "raced"
    real_lstat = os.lstat
    real_mkdir = os.mkdir
    simulated_enoent = True

    def racing_lstat(path: str | os.PathLike[str], *args: Any, **kwargs: Any) -> os.stat_result:
        nonlocal simulated_enoent
        if Path(path) == parent and simulated_enoent:
            simulated_enoent = False
            raise FileNotFoundError(errno.ENOENT, "No such file or directory", str(path))
        return real_lstat(path, *args, **kwargs)

    def racing_mkdir(path: str | os.PathLike[str], mode: int = 0o777) -> None:
        if Path(path) == parent:
            real_mkdir(path, 0o755)
            os.chmod(path, 0o755)
            raise FileExistsError(errno.EEXIST, "File exists", str(path))
        real_mkdir(path, mode)

    monkeypatch.setattr(os, "lstat", racing_lstat)
    monkeypatch.setattr(os, "mkdir", racing_mkdir)

    store = JsonFileStateStore(parent / "state.json")
    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))

    msg = _assert_pure_ascii_error(exc_info.value)
    assert "chmod 700" in msg


# ---------------------------------------------------------------------------
# 3. Permissions, symlinks, non-regular files & path safety
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_mode", [0o640, 0o604, 0o644, 0o666])
def test_load_rejects_insecure_file_permissions(
    tmp_path: Path, bad_mode: int
) -> None:
    parent = _make_private_dir(tmp_path / "bad-file-mode")
    state_path = _write_state_file(parent / "state.json", _valid_payload(), mode=bad_mode)
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as exc_info:
        store.load()

    msg = _assert_pure_ascii_error(exc_info.value)
    assert "chmod 600" in msg
    assert f"{bad_mode:04o}" in msg


@pytest.mark.parametrize("bad_mode", [0o750, 0o705, 0o755, 0o777])
def test_load_and_save_reject_insecure_dir_permissions(
    tmp_path: Path, bad_mode: int
) -> None:
    parent = tmp_path / "bad-dir-mode"
    parent.mkdir()
    os.chmod(parent, bad_mode)
    state_path = parent / "state.json"
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as load_exc:
        store.load()
    load_msg = _assert_pure_ascii_error(load_exc.value)
    assert "chmod 700" in load_msg
    assert f"{bad_mode:04o}" in load_msg

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    save_msg = _assert_pure_ascii_error(save_exc.value)
    assert "chmod 700" in save_msg
    assert f"{bad_mode:04o}" in save_msg


def test_symlink_state_file_rejected_on_load_and_save(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "symlink-file")
    target = _write_state_file(parent / "real.json", _valid_payload(), mode=0o600)
    link_path = parent / "state.json"
    os.symlink(target, link_path)
    store = JsonFileStateStore(link_path)

    with pytest.raises(StateError) as load_exc:
        store.load()
    assert "symlink" in _assert_pure_ascii_error(load_exc.value).lower()

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z"))
    assert "symlink" in _assert_pure_ascii_error(save_exc.value).lower()
    assert json.loads(target.read_text(encoding="utf-8"))["last_ip"] == str(TEST_IP_1)


def test_dangling_symlink_rejected_on_load_and_save(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "dangling-file")
    missing_target = parent / "nonexistent.json"
    link_path = parent / "state.json"
    os.symlink(missing_target, link_path)
    store = JsonFileStateStore(link_path)

    with pytest.raises(StateError) as load_exc:
        store.load()
    assert "symlink" in _assert_pure_ascii_error(load_exc.value).lower()

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    assert "symlink" in _assert_pure_ascii_error(save_exc.value).lower()
    assert not missing_target.exists()


def test_symlink_parent_dir_rejected_on_load_and_save(tmp_path: Path) -> None:
    real_dir = _make_private_dir(tmp_path / "real-dir")
    sym_dir = tmp_path / "sym-dir"
    os.symlink(real_dir, sym_dir)
    store = JsonFileStateStore(sym_dir / "state.json")

    with pytest.raises(StateError) as load_exc:
        store.load()
    assert "symlink" in _assert_pure_ascii_error(load_exc.value).lower()

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    assert "symlink" in _assert_pure_ascii_error(save_exc.value).lower()
    assert list(real_dir.iterdir()) == []


def test_save_rejects_symlink_ancestor_above_missing_parent(tmp_path: Path) -> None:
    real_root = _make_private_dir(tmp_path / "real-root")
    sym_root = tmp_path / "sym-root"
    os.symlink(real_root, sym_root)
    store = JsonFileStateStore(sym_root / "nested" / "state.json")

    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))

    assert "symlink" in _assert_pure_ascii_error(exc_info.value).lower()
    assert not (real_root / "nested").exists()


def test_load_eloop_toctou_raises_state_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "eloop")
    state_path = _write_state_file(parent / "state.json", _valid_payload())
    store = JsonFileStateStore(state_path)

    def raise_eloop(*args: Any, **kwargs: Any) -> int:
        raise OSError(errno.ELOOP, "Too many levels of symbolic links")

    monkeypatch.setattr(os, "open", raise_eloop)

    with pytest.raises(StateError) as exc_info:
        store.load()

    assert "symlink" in _assert_pure_ascii_error(exc_info.value).lower()


def test_load_file_disappearing_between_lstat_and_open_returns_none(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    parent = _make_private_dir(tmp_path / "vanish")
    state_path = _write_state_file(parent / "state.json", _valid_payload())
    store = JsonFileStateStore(state_path)

    def raise_enoent(*args: Any, **kwargs: Any) -> int:
        raise FileNotFoundError(errno.ENOENT, "No such file or directory")

    monkeypatch.setattr(os, "open", raise_enoent)

    assert store.load() is None


def test_directory_at_state_path_rejected_on_load_and_save(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "dir-at-path")
    target = parent / "state.json"
    target.mkdir()
    store = JsonFileStateStore(target)

    with pytest.raises(StateError) as load_exc:
        store.load()
    _assert_pure_ascii_error(load_exc.value)

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    _assert_pure_ascii_error(save_exc.value)


def test_fifo_at_state_path_rejected_without_blocking(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo is not available on this platform")
    parent = _make_private_dir(tmp_path / "fifo")
    fifo_path = parent / "state.json"
    os.mkfifo(fifo_path, 0o600)
    store = JsonFileStateStore(fifo_path)

    with pytest.raises(StateError) as load_exc:
        store.load()
    assert "regular file" in _assert_pure_ascii_error(load_exc.value).lower()

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    assert "regular file" in _assert_pure_ascii_error(save_exc.value).lower()


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "   ",
        "dir/",
        "/tmp/ip-detector/",
        "/",
        ".",
        "..",
        "/tmp/bad\x00state.json",
        "/tmp/bad\nstate.json",
        "/tmp/bad\u2028state.json",
        123,
    ],
)
def test_invalid_state_paths_rejected_with_ascii_error(bad_path: Any) -> None:
    store = JsonFileStateStore(bad_path)

    with pytest.raises(StateError) as load_exc:
        store.load()
    _assert_pure_ascii_error(load_exc.value)

    with pytest.raises(StateError) as save_exc:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    _assert_pure_ascii_error(save_exc.value)


@pytest.mark.parametrize("filename", ["stat\u00e9.json", "bad\x1bname.json"])
def test_non_ascii_and_control_char_paths_produce_pure_ascii_errors(
    tmp_path: Path, filename: str
) -> None:
    parent = _make_private_dir(tmp_path / "ascii-errors")
    state_path = parent / filename
    if "\x1b" in filename:
        # Control char paths are rejected directly by _expand_state_path.
        store = JsonFileStateStore(state_path)
        with pytest.raises(StateError) as exc_info:
            store.load()
        _assert_pure_ascii_error(exc_info.value)
        return

    _write_state_file(state_path, _valid_payload(), mode=0o644)
    store = JsonFileStateStore(state_path)
    with pytest.raises(StateError) as exc_info:
        store.load()
    msg = _assert_pure_ascii_error(exc_info.value)
    assert "chmod 600 <path>" in msg


# ---------------------------------------------------------------------------
# 4. Corruption, bounded read & schema validation
# ---------------------------------------------------------------------------


def test_oversized_state_file_rejected(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "oversized")
    state_path = _write_state_file(parent / "state.json", b" " * (MAX_STATE_BYTES + 1))
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as exc_info:
        store.load()

    msg = _assert_pure_ascii_error(exc_info.value)
    assert str(MAX_STATE_BYTES) in msg


@pytest.mark.parametrize(
    "raw_bytes",
    [
        b"\xff\xfe\x00\x01",
        b"\xef\xbb\xbf" + _valid_payload(),
        b"{not valid json",
        b"",
        b"[]",
        b'"203.0.113.10"',
        b"123",
        b"null",
        b"true",
        b'{"version": NaN, "last_ip": "203.0.113.10", "updated_at": "2026-12-21T05:00:00Z"}',
        b'{"version": Infinity, "last_ip": "203.0.113.10", "updated_at": "2026-12-21T05:00:00Z"}',
        b'{"version": -Infinity, "last_ip": "203.0.113.10", "updated_at": "2026-12-21T05:00:00Z"}',
        b'{"version": 1, "version": 1, "last_ip": "203.0.113.10", "updated_at": "2026-12-21T05:00:00Z"}',
        b'{"version": 1, "last_ip": "203.0.113.10"}',
        b'{"version": 1, "last_ip": "203.0.113.10", "updated_at": "2026-12-21T05:00:00Z", "extra": 1}',
    ],
)
def test_corrupt_and_malformed_json_rejected(
    tmp_path: Path, raw_bytes: bytes
) -> None:
    parent = _make_private_dir(tmp_path / "corrupt")
    state_path = _write_state_file(parent / "state.json", raw_bytes)
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as exc_info:
        store.load()

    _assert_pure_ascii_error(exc_info.value)


@pytest.mark.parametrize("bad_version", [True, False, 0, 2, 1.0, "1", None])
def test_invalid_version_values_rejected(tmp_path: Path, bad_version: Any) -> None:
    parent = _make_private_dir(tmp_path / "bad-version")
    state_path = _write_state_file(
        parent / "state.json", _valid_payload(version=bad_version)
    )
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as exc_info:
        store.load()

    _assert_pure_ascii_error(exc_info.value)


@pytest.mark.parametrize(
    "bad_ip",
    [
        "",
        "::1",
        "2001:db8::1",
        " 203.0.113.10",
        "203.0.113.10\n",
        "203.0.113.10/32",
        "999.1.2.3",
        "not-an-ip",
        "\u0662\u0660\u0663.0.113.10",
        123,
        None,
    ],
)
def test_invalid_last_ip_values_rejected(tmp_path: Path, bad_ip: Any) -> None:
    parent = _make_private_dir(tmp_path / "bad-ip")
    state_path = _write_state_file(parent / "state.json", _valid_payload(last_ip=bad_ip))
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as exc_info:
        store.load()

    _assert_pure_ascii_error(exc_info.value)


@pytest.mark.parametrize(
    "bad_ts",
    [
        "",
        "2026-12-21",
        "not-a-timestamp",
        " 2026-12-21T05:00:00Z",
        "2026-12-21T05:00:00\n",
        "2026-12-21T05:00:00\u00a0Z",
        "2026-12-21T05:00:00\u2028Z",
        "2026-12-21T05:00:00z",
        "2026-13-45T99:99:99Z",
        123,
        None,
    ],
)
def test_invalid_updated_at_values_rejected(tmp_path: Path, bad_ts: Any) -> None:
    parent = _make_private_dir(tmp_path / "bad-ts")
    state_path = _write_state_file(
        parent / "state.json", _valid_payload(updated_at=bad_ts)
    )
    store = JsonFileStateStore(state_path)

    with pytest.raises(StateError) as exc_info:
        store.load()

    _assert_pure_ascii_error(exc_info.value)


@pytest.mark.parametrize(
    "bad_state",
    [
        "not-a-state",
        IpState(last_ip="203.0.113.10", updated_at=VALID_TS),  # type: ignore[arg-type]
        IpState(last_ip=TEST_IP_1, updated_at="invalid"),
        IpState(last_ip=TEST_IP_1, updated_at="2026-12-21"),
    ],
)
def test_save_rejects_invalid_ip_state_inputs(tmp_path: Path, bad_state: Any) -> None:
    parent = tmp_path / "invalid-save"
    store = JsonFileStateStore(parent / "state.json")

    with pytest.raises(StateError) as exc_info:
        store.save(bad_state)

    _assert_pure_ascii_error(exc_info.value)
    assert not parent.exists()


def test_save_rejects_serialized_state_exceeding_max_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(state_mod, "MAX_STATE_BYTES", 10)
    parent = tmp_path / "too-big-save"
    store = JsonFileStateStore(parent / "state.json")

    with pytest.raises(StateError) as exc_info:
        store.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))

    _assert_pure_ascii_error(exc_info.value)
    assert not parent.exists()


# ---------------------------------------------------------------------------
# 5. ReadOnlyStateStore & InMemoryStateStore
# ---------------------------------------------------------------------------


def test_read_only_state_store_is_strict_noop_on_save(tmp_path: Path) -> None:
    missing_parent = tmp_path / "never-created"
    missing_delegate = JsonFileStateStore(missing_parent / "state.json")
    ro_missing = ReadOnlyStateStore(missing_delegate)
    assert ro_missing.delegate is missing_delegate
    assert ro_missing.load() is None
    ro_missing.save(IpState(last_ip=TEST_IP_1, updated_at=VALID_TS))
    assert not missing_parent.exists()

    existing_parent = _make_private_dir(tmp_path / "existing")
    existing_path = _write_state_file(
        existing_parent / "state.json", _valid_payload(last_ip=str(TEST_IP_1))
    )
    existing_delegate = JsonFileStateStore(existing_path)
    ro_existing = ReadOnlyStateStore(existing_delegate)
    assert ro_existing.load() == IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)
    ro_existing.save(IpState(last_ip=TEST_IP_2, updated_at="2026-12-21T06:00:00Z"))
    assert existing_delegate.load() == IpState(last_ip=TEST_IP_1, updated_at=VALID_TS)

    mem_delegate = InMemoryStateStore(TEST_IP_1)
    ro_mem = ReadOnlyStateStore(mem_delegate)
    assert ro_mem.load() == IpState(
        last_ip=TEST_IP_1, updated_at=DEFAULT_MOCK_UPDATED_AT
    )
    ro_mem.save(IpState(last_ip=TEST_IP_2, updated_at=VALID_TS))
    assert mem_delegate.state == IpState(
        last_ip=TEST_IP_1, updated_at=DEFAULT_MOCK_UPDATED_AT
    )


def test_read_only_state_store_propagates_delegate_errors(tmp_path: Path) -> None:
    parent = _make_private_dir(tmp_path / "ro-err")
    _write_state_file(parent / "state.json", b"{corrupt")
    ro = ReadOnlyStateStore(JsonFileStateStore(parent / "state.json"))

    with pytest.raises(StateError) as exc_info:
        ro.load()

    _assert_pure_ascii_error(exc_info.value)


def test_in_memory_state_store_init_modes_and_validation() -> None:
    empty = InMemoryStateStore()
    assert empty.state is None
    assert empty.load() is None

    updated = IpState(last_ip=TEST_IP_2, updated_at=VALID_TS)
    empty.save(updated)
    assert empty.state == updated
    assert empty.load() == updated

    from_ip = InMemoryStateStore(TEST_IP_1)
    assert from_ip.state == IpState(
        last_ip=TEST_IP_1, updated_at=DEFAULT_MOCK_UPDATED_AT
    )

    from_ip_custom_ts = InMemoryStateStore(TEST_IP_3, default_updated_at=VALID_TS)
    assert from_ip_custom_ts.load() == IpState(last_ip=TEST_IP_3, updated_at=VALID_TS)

    from_state = InMemoryStateStore(updated)
    assert from_state.load() == updated

    with pytest.raises(TypeError):
        InMemoryStateStore("203.0.113.10")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        InMemoryStateStore(123)  # type: ignore[arg-type]

    with pytest.raises(StateError):
        InMemoryStateStore(TEST_IP_1, default_updated_at="invalid")
    with pytest.raises(StateError):
        InMemoryStateStore(IpState(last_ip=TEST_IP_1, updated_at="invalid"))
    with pytest.raises(StateError):
        from_state.save(IpState(last_ip=TEST_IP_1, updated_at="invalid"))
    assert from_state.state == updated
