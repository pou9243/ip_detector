"""Offline unit and subprocess integration tests for ip_detector.cli."""

from __future__ import annotations

import io
from ipaddress import IPv4Address
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
from typing import Any

import pytest

from ip_detector import cli, config
from ip_detector.config import AppConfig, DetectorConfig, NotifierConfig, StateConfig
from ip_detector.detector import HttpsEchoIpProvider
from ip_detector.exceptions import (
    EXIT_CONFIG_ERROR,
    EXIT_IP_DETECTION_ERROR,
    EXIT_NOTIFICATION_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    EXIT_STATE_ERROR,
    EXIT_USAGE_ERROR,
    ConfigError,
    NotificationError,
)
from ip_detector.notifiers.base import NotificationEvent
from ip_detector.state import IpState, JsonFileStateStore

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"

INVALID_MOCK_IPS = [
    "",
    "10.0.0.1",
    "192.168.1.1",
    "127.0.0.1",
    "100.64.0.1",
    "169.254.1.1",
    "0.0.0.0",
    "224.0.0.1",
    "2001:db8::1",
    "not-an-ip",
    " 203.0.113.10 ",
    "203.0.113.10\n",
]

VALID_MOCK_IPS = [
    "1.1.1.1",
    "8.8.8.8",
    "192.0.2.1",
    "198.51.100.5",
    "203.0.113.10",
]


@pytest.fixture(autouse=True)
def _offline_and_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Forbid real network calls and isolate HOME and secret env vars."""

    def _forbid_network(*_args: object, **_kwargs: object) -> Any:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _forbid_network)
    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("IP_DETECTOR_SMTP_PASSWORD", raising=False)


def _write_config(path: Path, content: str, *, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _write_state(
    path: Path,
    *,
    last_ip: str = "198.51.100.5",
    updated_at: str = "2026-12-20T00:00:00Z",
    raw_content: str | None = None,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, dir_mode)
    if raw_content is None:
        raw_content = (
            "{\n"
            '  "version": 1,\n'
            f'  "last_ip": "{last_ip}",\n'
            f'  "updated_at": "{updated_at}"\n'
            "}\n"
        )
    path.write_text(raw_content, encoding="utf-8")
    os.chmod(path, file_mode)
    return path


def _smtp_config_toml(
    state_path: Path,
    *,
    providers: tuple[str, ...] = ("https://api.ipify.org",),
    timeout_seconds: float = 3.5,
    password_env: str = "IP_DETECTOR_SMTP_PASSWORD",
) -> str:
    provider_list = ", ".join(f'"{url}"' for url in providers)
    return (
        "[detector]\n"
        f"providers = [{provider_list}]\n"
        f"timeout_seconds = {timeout_seconds}\n"
        "\n"
        "[state]\n"
        f'path = "{state_path}"\n'
        "\n"
        "[notifier]\n"
        'backend = "smtp"\n'
        "\n"
        "[notifier.smtp]\n"
        'host = "smtp.example.com"\n'
        "port = 587\n"
        'security = "starttls"\n'
        "timeout_seconds = 10.0\n"
        'username = "bot@example.com"\n'
        f'password_env = "{password_env}"\n'
        'from_addr = "bot@example.com"\n'
        'to_addrs = ["admin@example.com"]\n'
    )


def _dry_run_config_toml(
    state_path: Path,
    *,
    providers: tuple[str, ...] = ("https://api.ipify.org",),
    timeout_seconds: float = 4.0,
) -> str:
    provider_list = ", ".join(f'"{url}"' for url in providers)
    return (
        "[detector]\n"
        f"providers = [{provider_list}]\n"
        f"timeout_seconds = {timeout_seconds}\n"
        "\n"
        "[state]\n"
        f'path = "{state_path}"\n'
        "\n"
        "[notifier]\n"
        'backend = "dry_run"\n'
    )


def _run_cli(
    argv: list[str],
    *,
    stdout: io.TextIOBase | None = None,
    stderr: io.TextIOBase | None = None,
) -> tuple[int, str, str]:
    out = io.StringIO() if stdout is None else stdout
    err = io.StringIO() if stderr is None else stderr
    code = cli.main(argv, stdout=out, stderr=err)
    out_text = out.getvalue() if isinstance(out, io.StringIO) else ""
    err_text = err.getvalue() if isinstance(err, io.StringIO) else ""
    assert out_text.isascii()
    assert err_text.isascii()
    return code, out_text, err_text


def _run_subprocess(
    argv: list[str],
    tmp_path: Path,
    *,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PYTHONPATH": str(SRC_DIR),
        "HOME": str(tmp_path),
        "LC_ALL": "C",
        "PATH": os.environ.get("PATH", ""),
    }
    if extra_env:
        env.update(extra_env)
    result = subprocess.run(
        [sys.executable, "-m", "ip_detector", *argv],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=False,
    )
    assert result.stdout.isascii()
    assert result.stderr.isascii()
    return result


class _FakeProvider:
    def __init__(self, ip: IPv4Address) -> None:
        self.ip = ip

    def fetch_ip(self) -> IPv4Address:
        return self.ip


class _RecordingNotifier:
    def __init__(
        self,
        *,
        error: Exception | None = None,
    ) -> None:
        self.events: list[NotificationEvent] = []
        self.error = error

    def notify(self, event: NotificationEvent) -> None:
        if self.error is not None:
            raise self.error
        self.events.append(event)


class _BrokenErrStream(io.StringIO):
    def write(self, s: str) -> int:
        _ = s
        raise OSError("broken stderr")


class _BrokenOutStream(io.StringIO):
    def write(self, s: str) -> int:
        _ = s
        raise OSError("broken stdout")


# ---------------------------------------------------------------------------
# Row 1: Live execution (backend = "smtp")
# ---------------------------------------------------------------------------


def test_row1_live_smtp_explicit_config_first_run_changed_and_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    cfg_path = _write_config(
        tmp_path / "custom" / "config.toml",
        _smtp_config_toml(
            state_path,
            providers=("https://provider-a.example", "https://provider-b.example"),
            timeout_seconds=3.5,
        ),
    )
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", "super-secret-value")

    provider_calls: list[tuple[tuple[str, ...], float, Any]] = []
    notifier_configs: list[Any] = []
    recorder = _RecordingNotifier()
    current_ip = {"value": IPv4Address("203.0.113.10")}

    def _fake_provider_cls(
        providers: tuple[str, ...],
        timeout_seconds: float,
        *,
        warn_stream: Any = None,
    ) -> _FakeProvider:
        provider_calls.append((tuple(providers), timeout_seconds, warn_stream))
        return _FakeProvider(current_ip["value"])

    def _fake_notifier_cls(smtp_cfg: Any) -> _RecordingNotifier:
        notifier_configs.append(smtp_cfg)
        return recorder

    monkeypatch.setattr(cli, "HttpsEchoIpProvider", _fake_provider_cls)
    monkeypatch.setattr(cli, "SmtpNotifier", _fake_notifier_cls)

    # First run: notify and persist 0600 state inside 0700 dir.
    err_buf = io.StringIO()
    code, out, err = _run_cli(["--config", str(cfg_path)], stderr=err_buf)
    assert code == EXIT_OK
    assert out == "[OK] Initial public IPv4 detected: 203.0.113.10 (mode=live)\n"
    assert err == ""
    assert len(provider_calls) == 1
    assert provider_calls[0][0] == (
        "https://provider-a.example",
        "https://provider-b.example",
    )
    assert provider_calls[0][1] == 3.5
    assert provider_calls[0][2] is err_buf
    assert len(notifier_configs) == 1
    assert notifier_configs[0].password == "super-secret-value"
    assert len(recorder.events) == 1
    assert recorder.events[0].previous_ip is None
    assert recorder.events[0].current_ip == IPv4Address("203.0.113.10")
    assert stat.S_IMODE(os.lstat(state_path.parent).st_mode) == 0o700
    assert stat.S_IMODE(os.lstat(state_path).st_mode) == 0o600
    assert JsonFileStateStore(state_path).load() is not None

    # Unchanged run: no notify and no state rewrite.
    before_bytes = state_path.read_bytes()
    before_mtime = os.lstat(state_path).st_mtime_ns
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_OK
    assert out == "[INFO] Public IPv4 unchanged: 203.0.113.10 (mode=live)\n"
    assert err == ""
    assert len(recorder.events) == 1
    assert state_path.read_bytes() == before_bytes
    assert os.lstat(state_path).st_mtime_ns == before_mtime

    # Changed run: notify and update state.
    current_ip["value"] = IPv4Address("198.51.100.20")
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_OK
    assert (
        out
        == "[OK] Public IPv4 changed: 203.0.113.10 -> 198.51.100.20 (mode=live)\n"
    )
    assert err == ""
    assert len(recorder.events) == 2
    assert recorder.events[1].previous_ip == IPv4Address("203.0.113.10")
    assert recorder.events[1].current_ip == IPv4Address("198.51.100.20")
    saved = JsonFileStateStore(state_path).load()
    assert isinstance(saved, IpState)
    assert saved.last_ip == IPv4Address("198.51.100.20")


def test_row1_live_smtp_default_config_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / ".local" / "state" / "ip-detector" / "state.json"
    default_cfg = tmp_path / ".config" / "ip-detector" / "config.toml"
    _write_config(default_cfg, _smtp_config_toml(state_path))
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", "default-secret")

    recorder = _RecordingNotifier()
    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: _FakeProvider(IPv4Address("203.0.113.42")),
    )
    monkeypatch.setattr(cli, "SmtpNotifier", lambda _cfg: recorder)

    code, out, err = _run_cli([])
    assert code == EXIT_OK
    assert out == "[OK] Initial public IPv4 detected: 203.0.113.42 (mode=live)\n"
    assert err == ""
    assert len(recorder.events) == 1
    assert state_path.exists()
    assert stat.S_IMODE(os.lstat(state_path).st_mode) == 0o600


def test_row1_defensive_smtp_none_and_unsupported_backend(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: _FakeProvider(IPv4Address("203.0.113.10")),
    )

    monkeypatch.setattr(
        cli,
        "load_config",
        lambda *_a, **_kw: AppConfig(
            detector=DetectorConfig(),
            state=StateConfig(),
            notifier=NotifierConfig(backend="smtp", smtp=None),
        ),
    )
    code, out, err = _run_cli([])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert err.startswith("[ERR] ")
    assert "[notifier.smtp]" in err

    monkeypatch.setattr(
        cli,
        "load_config",
        lambda *_a, **_kw: AppConfig(
            detector=DetectorConfig(),
            state=StateConfig(),
            notifier=NotifierConfig(backend="telegram", smtp=None),
        ),
    )
    code, out, err = _run_cli([])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "Unsupported notifier backend: telegram" in err


# ---------------------------------------------------------------------------
# Row 2: Live execution with backend = "dry_run"
# ---------------------------------------------------------------------------


def test_row2_live_dry_run_backend_never_mutates_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    cfg_path = _write_config(
        tmp_path / "config.toml", _dry_run_config_toml(state_path)
    )
    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: _FakeProvider(IPv4Address("203.0.113.10")),
    )
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("SmtpNotifier must not be constructed for dry_run backend.")
        ),
    )

    # First run: state dir and file must not be created.
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_OK
    assert "[DRY-RUN] INITIAL " in out
    assert "ip=none -> 203.0.113.10" in out
    assert "[OK] Initial public IPv4 detected: 203.0.113.10 (mode=dry-run)\n" in out
    assert err == ""
    assert not state_path.parent.exists()
    assert not state_path.exists()

    # Pre-existing state file: read-only, bytes and mtime untouched.
    _write_state(state_path, last_ip="198.51.100.5")
    before_bytes = state_path.read_bytes()
    before_mtime = os.lstat(state_path).st_mtime_ns
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_OK
    assert "[DRY-RUN] CHANGED " in out
    assert "ip=198.51.100.5 -> 203.0.113.10" in out
    assert (
        "[OK] Public IPv4 changed: 198.51.100.5 -> 203.0.113.10 (mode=dry-run)\n"
        in out
    )
    assert err == ""
    assert state_path.read_bytes() == before_bytes
    assert os.lstat(state_path).st_mtime_ns == before_mtime


def test_row2_live_dry_run_backend_still_enforces_0600_config(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "state.json"
    cfg_path = _write_config(
        tmp_path / "config.toml", _dry_run_config_toml(state_path), mode=0o644
    )
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "chmod 600" in err


# ---------------------------------------------------------------------------
# Row 3: --dry-run + no --config + --mock-ip (zero-config offline)
# ---------------------------------------------------------------------------


def test_row3_zero_config_dry_run_ignores_broken_host_config_and_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default_cfg = tmp_path / ".config" / "ip-detector" / "config.toml"
    _write_config(default_cfg, "not valid toml = [[[", mode=0o644)
    before_cfg_bytes = default_cfg.read_bytes()
    before_cfg_mtime = os.lstat(default_cfg).st_mtime_ns

    default_state = tmp_path / ".local" / "state" / "ip-detector" / "state.json"
    _write_state(default_state, raw_content="{corrupt", file_mode=0o644)
    before_state_bytes = default_state.read_bytes()
    before_state_mtime = os.lstat(default_state).st_mtime_ns

    monkeypatch.setattr(
        cli,
        "default_config",
        lambda: (_ for _ in ()).throw(
            AssertionError("Row 3 must not call default_config().")
        ),
    )
    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Row 3 must not instantiate HttpsEchoIpProvider.")
        ),
    )
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Row 3 must not instantiate SmtpNotifier.")
        ),
    )

    code, out, err = _run_cli(["--dry-run", "--mock-ip", "203.0.113.10"])
    assert code == EXIT_OK
    assert "[DRY-RUN] INITIAL " in out
    assert "ip=none -> 203.0.113.10" in out
    assert "[OK] Initial public IPv4 detected: 203.0.113.10 (mode=dry-run)\n" in out
    assert err == ""

    code, out, err = _run_cli(
        ["--dry-run", "--mock-ip", "203.0.113.10", "--mock-prev-ip", "198.51.100.5"]
    )
    assert code == EXIT_OK
    assert "[DRY-RUN] CHANGED " in out
    assert "ip=198.51.100.5 -> 203.0.113.10" in out
    assert (
        "[OK] Public IPv4 changed: 198.51.100.5 -> 203.0.113.10 (mode=dry-run)\n"
        in out
    )
    assert err == ""

    assert default_cfg.read_bytes() == before_cfg_bytes
    assert os.lstat(default_cfg).st_mtime_ns == before_cfg_mtime
    assert default_state.read_bytes() == before_state_bytes
    assert os.lstat(default_state).st_mtime_ns == before_state_mtime


def test_row3_ignores_dangling_symlinks_and_unset_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_dir = tmp_path / ".config" / "ip-detector"
    cfg_dir.mkdir(parents=True)
    os.symlink(tmp_path / "missing-cfg", cfg_dir / "config.toml")

    state_dir = tmp_path / ".local" / "state" / "ip-detector"
    state_dir.mkdir(parents=True)
    os.symlink(tmp_path / "missing-state", state_dir / "state.json")

    monkeypatch.delenv("HOME", raising=False)
    code, out, err = _run_cli(["--dry-run", "--mock-ip", "203.0.113.10"])
    assert code == EXIT_OK
    assert "[DRY-RUN] INITIAL " in out
    assert err == ""


# ---------------------------------------------------------------------------
# Row 4: --dry-run + no --config + no --mock-ip
# ---------------------------------------------------------------------------


def test_row4_default_config_absent_uses_defaults_and_non_mutating_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[tuple[tuple[str, ...], float, Any]] = []

    def _fake_provider(
        providers: tuple[str, ...],
        timeout_seconds: float,
        *,
        warn_stream: Any = None,
    ) -> _FakeProvider:
        captured.append((tuple(providers), timeout_seconds, warn_stream))
        return _FakeProvider(IPv4Address("203.0.113.10"))

    monkeypatch.setattr(cli, "HttpsEchoIpProvider", _fake_provider)

    err_buf = io.StringIO()
    code, out, err = _run_cli(["--dry-run"], stderr=err_buf)
    assert code == EXIT_OK
    assert "[DRY-RUN] INITIAL " in out
    assert "[OK] Initial public IPv4 detected: 203.0.113.10 (mode=dry-run)\n" in out
    assert err == ""
    assert captured == [
        (
            config.DEFAULT_PROVIDERS,
            config.DEFAULT_DETECTOR_TIMEOUT_SECONDS,
            err_buf,
        )
    ]
    assert not (tmp_path / ".local" / "state" / "ip-detector" / "state.json").exists()

    # With --mock-prev-ip, corrupt state file on disk is ignored.
    default_state = tmp_path / ".local" / "state" / "ip-detector" / "state.json"
    _write_state(default_state, raw_content="{corrupt", file_mode=0o644)
    code, out, err = _run_cli(["--dry-run", "--mock-prev-ip", "198.51.100.5"])
    assert code == EXIT_OK
    assert "[DRY-RUN] CHANGED " in out
    assert "ip=198.51.100.5 -> 203.0.113.10" in out
    assert err == ""


def test_row4_default_config_present_loads_with_require_secrets_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    default_cfg = tmp_path / ".config" / "ip-detector" / "config.toml"
    _write_config(
        default_cfg,
        _smtp_config_toml(
            state_path,
            providers=("https://custom.example",),
            timeout_seconds=7.0,
        ),
    )

    captured: list[tuple[tuple[str, ...], float, Any]] = []

    def _fake_provider(
        providers: tuple[str, ...],
        timeout_seconds: float,
        *,
        warn_stream: Any = None,
    ) -> _FakeProvider:
        captured.append((tuple(providers), timeout_seconds, warn_stream))
        return _FakeProvider(IPv4Address("203.0.113.10"))

    monkeypatch.setattr(cli, "HttpsEchoIpProvider", _fake_provider)
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Row 4 must never instantiate SmtpNotifier.")
        ),
    )

    err_buf = io.StringIO()
    code, out, err = _run_cli(["--dry-run"], stderr=err_buf)
    assert code == EXIT_OK
    assert "[DRY-RUN] INITIAL " in out
    assert "[WARN]" in err
    assert "IP_DETECTOR_SMTP_PASSWORD" in err
    assert captured == [(("https://custom.example",), 7.0, err_buf)]
    assert not state_path.exists()


def test_row4_default_config_insecure_dangling_symlink_valid_symlink_dir_and_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    default_cfg = tmp_path / ".config" / "ip-detector" / "config.toml"
    default_cfg.parent.mkdir(parents=True)
    state_path = tmp_path / "state.json"

    # Insecure 0644 config.
    _write_config(default_cfg, _smtp_config_toml(state_path), mode=0o644)
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "chmod 600" in err
    default_cfg.unlink()

    # Dangling symlink must fail loudly (Exit 3), not fall back to defaults.
    os.symlink(tmp_path / "does-not-exist.toml", default_cfg)
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "symlink" in err.lower()
    default_cfg.unlink()

    # Valid symlink must fail loudly (Exit 3).
    real_target = _write_config(
        tmp_path / "real.toml", _dry_run_config_toml(state_path)
    )
    os.symlink(real_target, default_cfg)
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "symlink" in err.lower()
    default_cfg.unlink()

    # Directory at config path must fail loudly (Exit 3).
    default_cfg.mkdir()
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "[ERR]" in err
    default_cfg.rmdir()

    # Parent path is a regular file (NotADirectoryError) -> Exit 3.
    default_cfg.parent.rmdir()
    default_cfg.parent.write_text("not a dir", encoding="utf-8")
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "[ERR]" in err

    # os.lstat raising PermissionError -> Exit 3.
    monkeypatch.setattr(
        os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied"))
    )
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "[ERR]" in err

    # Path.expanduser raising RuntimeError -> Exit 3.
    monkeypatch.setattr(
        Path, "expanduser", lambda _self: (_ for _ in ()).throw(RuntimeError("no home"))
    )
    code, out, err = _run_cli(["--dry-run"])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "Failed to resolve default config path." in err


# ---------------------------------------------------------------------------
# Row 5: --dry-run + --config <path> + --mock-ip
# ---------------------------------------------------------------------------


def test_row5_dry_run_with_config_and_mock_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    _write_state(state_path, last_ip="198.51.100.5")
    before_bytes = state_path.read_bytes()
    before_mtime = os.lstat(state_path).st_mtime_ns
    cfg_path = _write_config(
        tmp_path / "config.toml", _smtp_config_toml(state_path)
    )

    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Row 5 must not call HttpsEchoIpProvider.")
        ),
    )
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Row 5 must not call SmtpNotifier.")
        ),
    )

    # Without --mock-prev-ip: reads existing state read-only without mutating disk.
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg_path), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_OK
    assert "[DRY-RUN] CHANGED " in out
    assert "ip=198.51.100.5 -> 203.0.113.10" in out
    assert "[WARN]" in err
    assert "IP_DETECTOR_SMTP_PASSWORD" in err
    assert state_path.read_bytes() == before_bytes
    assert os.lstat(state_path).st_mtime_ns == before_mtime

    # With --mock-prev-ip: ignores corrupt state file on disk.
    _write_state(state_path, raw_content="{corrupt")
    code, out, err = _run_cli(
        [
            "--dry-run",
            "--config",
            str(cfg_path),
            "--mock-ip",
            "203.0.113.10",
            "--mock-prev-ip",
            "192.0.2.99",
        ]
    )
    assert code == EXIT_OK
    assert "[DRY-RUN] CHANGED " in out
    assert "ip=192.0.2.99 -> 203.0.113.10" in out
    assert "[WARN]" in err

    # Insecure 0644 --config fails with Exit 3.
    os.chmod(cfg_path, 0o644)
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg_path), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "chmod 600" in err


# ---------------------------------------------------------------------------
# Row 6: --dry-run + --config <path> + no --mock-ip
# ---------------------------------------------------------------------------


def test_row6_dry_run_with_config_and_no_mock_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    _write_state(state_path, last_ip="198.51.100.5")
    before_bytes = state_path.read_bytes()
    before_mtime = os.lstat(state_path).st_mtime_ns
    cfg_path = _write_config(
        tmp_path / "config.toml",
        _smtp_config_toml(
            state_path,
            providers=("https://echo-one.example",),
            timeout_seconds=6.0,
        ),
    )

    captured: list[tuple[tuple[str, ...], float, Any]] = []

    def _fake_provider(
        providers: tuple[str, ...],
        timeout_seconds: float,
        *,
        warn_stream: Any = None,
    ) -> _FakeProvider:
        captured.append((tuple(providers), timeout_seconds, warn_stream))
        return _FakeProvider(IPv4Address("203.0.113.10"))

    monkeypatch.setattr(cli, "HttpsEchoIpProvider", _fake_provider)
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            AssertionError("Row 6 must not call SmtpNotifier.")
        ),
    )

    err_buf = io.StringIO()
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg_path)], stderr=err_buf
    )
    assert code == EXIT_OK
    assert "[DRY-RUN] CHANGED " in out
    assert "ip=198.51.100.5 -> 203.0.113.10" in out
    assert "[WARN]" in err
    assert captured == [(("https://echo-one.example",), 6.0, err_buf)]
    assert state_path.read_bytes() == before_bytes
    assert os.lstat(state_path).st_mtime_ns == before_mtime

    # With --mock-prev-ip: ignores corrupt disk state file.
    _write_state(state_path, raw_content="{bad")
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg_path), "--mock-prev-ip", "203.0.113.10"]
    )
    assert code == EXIT_OK
    assert "[DRY-RUN]" not in out
    assert "[INFO] Public IPv4 unchanged: 203.0.113.10 (mode=dry-run)\n" == out
    assert "[WARN]" in err


# ---------------------------------------------------------------------------
# Dry-run scenarios & mock IPv4 validation
# ---------------------------------------------------------------------------


def test_dry_run_unchanged_and_valid_mock_ips() -> None:
    code, out, err = _run_cli(
        ["--dry-run", "--mock-ip", "203.0.113.10", "--mock-prev-ip", "203.0.113.10"]
    )
    assert code == EXIT_OK
    assert "[DRY-RUN]" not in out
    assert out == "[INFO] Public IPv4 unchanged: 203.0.113.10 (mode=dry-run)\n"
    assert err == ""

    for ip_str in VALID_MOCK_IPS:
        code, out, err = _run_cli(["--dry-run", "--mock-ip", ip_str])
        assert code == EXIT_OK
        assert f"ip=none -> {ip_str}" in out
        assert err == ""


@pytest.mark.parametrize(
    "argv",
    [
        ["--mock-ip", "203.0.113.10"],
        ["--mock-prev-ip", "198.51.100.5"],
        ["--mock-ip", "203.0.113.10", "--mock-prev-ip", "198.51.100.5"],
        ["--mock-ip", ""],
        ["--mock-prev-ip", ""],
    ],
)
def test_mock_flags_without_dry_run_fail_with_exit_2(argv: list[str]) -> None:
    code, out, err = _run_cli(argv)
    assert code == EXIT_USAGE_ERROR
    assert out == ""
    assert err == "[ERR] --mock-ip and --mock-prev-ip require --dry-run.\n"


@pytest.mark.parametrize("bad_ip", INVALID_MOCK_IPS)
def test_invalid_mock_ip_values_fail_with_exit_2(bad_ip: str) -> None:
    code, out, err = _run_cli(["--dry-run", "--mock-ip", bad_ip])
    assert code == EXIT_USAGE_ERROR
    assert out == ""
    assert err.startswith("[ERR] Invalid --mock-ip value: ")

    code, out, err = _run_cli(
        ["--dry-run", "--mock-ip", "203.0.113.10", "--mock-prev-ip", bad_ip]
    )
    assert code == EXIT_USAGE_ERROR
    assert out == ""
    assert err.startswith("[ERR] Invalid --mock-prev-ip value: ")


@pytest.mark.parametrize(
    "argv",
    [
        ["--unknown"],
        ["--config"],
        ["--mock-ip"],
        ["--mock-prev-ip"],
        ["--dry"],
        ["--mock-i", "203.0.113.10"],
    ],
)
def test_parser_errors_return_exit_2_on_stderr(argv: list[str]) -> None:
    code, out, err = _run_cli(argv)
    assert code == EXIT_USAGE_ERROR
    assert out == ""
    assert "usage: ip-detector" in err
    assert "[ERR] ip-detector: error:" in err


def test_help_routes_to_injected_stdout_and_returns_0() -> None:
    code, out, err = _run_cli(["--help"])
    assert code == EXIT_OK
    assert "usage: ip-detector" in out
    assert "--config PATH" in out
    assert "--dry-run" in out
    assert "--mock-ip IPV4" in out
    assert "--mock-prev-ip IPV4" in out
    assert err == ""


def test_build_parser_zero_args_uses_active_sys_streams(
    capsys: pytest.CaptureFixture[str],
) -> None:
    parser = cli.build_parser()
    parser.print_help()
    captured = capsys.readouterr()
    assert "usage: ip-detector" in captured.out
    assert captured.err == ""


# ---------------------------------------------------------------------------
# Exit codes 1, 3, 4, 5, 6, ASCII sanitization, broken stderr, secret safety
# ---------------------------------------------------------------------------


def test_exit_1_unexpected_error_never_leaks_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = "TopSecretSmtpPass!98765"
    state_path = tmp_path / "state.json"
    cfg_path = _write_config(
        tmp_path / "config.toml", _smtp_config_toml(state_path)
    )
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", secret)

    # Unexpected error after config load.
    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: _FakeProvider(IPv4Address("203.0.113.10")),
    )
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda _cfg: _RecordingNotifier(error=RuntimeError(f"boom {secret}")),
    )
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_RUNTIME_ERROR
    assert out == ""
    assert err == "[ERR] Unexpected error (RuntimeError).\n"
    assert secret not in out
    assert secret not in err

    # Unexpected error inside load_config().
    monkeypatch.setattr(
        cli,
        "load_config",
        lambda *_a, **_kw: (_ for _ in ()).throw(RuntimeError(f"leak {secret}")),
    )
    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_RUNTIME_ERROR
    assert out == ""
    assert err == "[ERR] Unexpected error (RuntimeError).\n"
    assert secret not in out
    assert secret not in err


def test_exit_3_config_errors(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"

    # Missing --config.
    code, out, err = _run_cli(["--config", str(tmp_path / "missing.toml")])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert err.startswith("[ERR] ")

    # Empty string --config must not fall back to default config.
    code, out, err = _run_cli(["--config", ""])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert err.startswith("[ERR] ")

    # Insecure 0644 --config.
    bad_perm = _write_config(
        tmp_path / "bad_perm.toml", _smtp_config_toml(state_path), mode=0o644
    )
    code, out, err = _run_cli(["--config", str(bad_perm)])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "chmod 600" in err

    # Symlink --config.
    real_cfg = _write_config(
        tmp_path / "real.toml", _dry_run_config_toml(state_path)
    )
    link_cfg = tmp_path / "link.toml"
    os.symlink(real_cfg, link_cfg)
    code, out, err = _run_cli(["--config", str(link_cfg)])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "symlink" in err.lower()

    # Missing password_env in live mode.
    live_cfg = _write_config(
        tmp_path / "live.toml", _smtp_config_toml(state_path)
    )
    code, out, err = _run_cli(["--config", str(live_cfg)])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "IP_DETECTOR_SMTP_PASSWORD" in err

    # Malformed TOML.
    malformed = _write_config(tmp_path / "malformed.toml", "[broken")
    code, out, err = _run_cli(["--config", str(malformed)])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert err.startswith("[ERR] ")

    # Unknown key.
    unknown_key = _write_config(
        tmp_path / "unknown.toml",
        _dry_run_config_toml(state_path) + '\nextra_key = "nope"\n',
    )
    code, out, err = _run_cli(["--config", str(unknown_key)])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert "extra_key" in err


def test_exit_4_ip_detection_failure_routes_warnings_and_preserves_state(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    _write_state(state_path, last_ip="198.51.100.5")
    before_bytes = state_path.read_bytes()
    before_mtime = os.lstat(state_path).st_mtime_ns
    cfg_path = _write_config(
        tmp_path / "config.toml",
        _smtp_config_toml(
            state_path,
            providers=("https://fail-a.example", "https://fail-b.example"),
        ),
    )
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", "pw-not-used")

    class _FailingOpener:
        def open(self, _req: Any, timeout: float = 5.0) -> Any:
            _ = timeout
            raise OSError("network unreachable")

    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda providers, timeout_seconds, *, warn_stream=None: HttpsEchoIpProvider(
            providers,
            timeout_seconds,
            opener=_FailingOpener(),
            warn_stream=warn_stream,
        ),
    )
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda _cfg: _RecordingNotifier(
            error=AssertionError("Notifier must not run when detection fails.")
        ),
    )

    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_IP_DETECTION_ERROR
    assert out == ""
    assert "[WARN] IP provider https://fail-a.example failed:" in err
    assert "[WARN] IP provider https://fail-b.example failed:" in err
    assert "[ERR] All IP providers failed (2):" in err
    assert state_path.read_bytes() == before_bytes
    assert os.lstat(state_path).st_mtime_ns == before_mtime


def test_exit_5_notification_failure_preserves_state_and_dry_run_io_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    state_path = tmp_path / "state" / "state.json"
    _write_state(state_path, last_ip="198.51.100.5")
    before_bytes = state_path.read_bytes()
    before_mtime = os.lstat(state_path).st_mtime_ns
    cfg_path = _write_config(
        tmp_path / "config.toml", _smtp_config_toml(state_path)
    )
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", "secret-pw")

    monkeypatch.setattr(
        cli,
        "HttpsEchoIpProvider",
        lambda *_a, **_kw: _FakeProvider(IPv4Address("203.0.113.10")),
    )
    monkeypatch.setattr(
        cli,
        "SmtpNotifier",
        lambda _cfg: _RecordingNotifier(error=NotificationError("SMTP refused")),
    )

    code, out, err = _run_cli(["--config", str(cfg_path)])
    assert code == EXIT_NOTIFICATION_ERROR
    assert out == ""
    assert err == "[ERR] SMTP refused\n"
    assert state_path.read_bytes() == before_bytes
    assert os.lstat(state_path).st_mtime_ns == before_mtime

    # DryRunNotifier encountering OSError on stdout -> NotificationError -> Exit 5.
    err_buf = io.StringIO()
    code = cli.main(
        ["--dry-run", "--mock-ip", "203.0.113.10"],
        stdout=_BrokenOutStream(),
        stderr=err_buf,
    )
    assert code == EXIT_NOTIFICATION_ERROR
    assert "Failed to write dry-run notification output" in err_buf.getvalue()


def test_exit_6_state_errors(tmp_path: Path) -> None:
    # Corrupt JSON.
    corrupt_state = tmp_path / "corrupt" / "state.json"
    _write_state(corrupt_state, raw_content="{not-json")
    cfg = _write_config(
        tmp_path / "corrupt.toml", _dry_run_config_toml(corrupt_state)
    )
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_STATE_ERROR
    assert out == ""
    assert err.startswith("[ERR] ")

    # Insecure 0644 state file.
    perm_state = tmp_path / "perm" / "state.json"
    _write_state(perm_state, file_mode=0o644)
    cfg = _write_config(tmp_path / "perm.toml", _dry_run_config_toml(perm_state))
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_STATE_ERROR
    assert out == ""
    assert "chmod 600" in err

    # Symlink state file.
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir(mode=0o700)
    real_state = _write_state(tmp_path / "real_state" / "state.json")
    sym_state = sym_dir / "state.json"
    os.symlink(real_state, sym_state)
    cfg = _write_config(tmp_path / "sym.toml", _dry_run_config_toml(sym_state))
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_STATE_ERROR
    assert out == ""
    assert "symlink" in err.lower()

    # Dangling symlink state file.
    dangling_dir = tmp_path / "dangling"
    dangling_dir.mkdir(mode=0o700)
    dangling_state = dangling_dir / "state.json"
    os.symlink(tmp_path / "absent.json", dangling_state)
    cfg = _write_config(
        tmp_path / "dangling.toml", _dry_run_config_toml(dangling_state)
    )
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_STATE_ERROR
    assert out == ""
    assert "symlink" in err.lower()

    # Insecure 0755 state parent dir.
    bad_dir_state = tmp_path / "bad_dir" / "state.json"
    _write_state(bad_dir_state, dir_mode=0o755)
    cfg = _write_config(
        tmp_path / "bad_dir.toml", _dry_run_config_toml(bad_dir_state)
    )
    code, out, err = _run_cli(
        ["--dry-run", "--config", str(cfg), "--mock-ip", "203.0.113.10"]
    )
    assert code == EXIT_STATE_ERROR
    assert out == ""
    assert "chmod 700" in err


def test_non_ascii_and_crlf_sanitization_and_broken_stderr(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        cli,
        "load_config",
        lambda *_a, **_kw: (_ for _ in ()).throw(
            ConfigError("bad\r\n\u4e2d\u2028path")
        ),
    )
    code, out, err = _run_cli([])
    assert code == EXIT_CONFIG_ERROR
    assert out == ""
    assert err == "[ERR] bad \\u4e2d path\n"
    assert "\r" not in err
    assert err.count("\n") == 1

    # Non-ASCII unknown flag produces pure 7-bit ASCII stderr.
    code, out, err = _run_cli(["--h\u00e9llo"])
    assert code == EXIT_USAGE_ERROR
    assert out == ""
    assert err.isascii()
    assert "\\xe9" in err

    # Broken stderr must not mask deterministic exit codes.
    code = cli.main([], stdout=io.StringIO(), stderr=_BrokenErrStream())
    assert code == EXIT_CONFIG_ERROR

    code = cli.main(["--unknown"], stdout=io.StringIO(), stderr=_BrokenErrStream())
    assert code == EXIT_USAGE_ERROR


def test_broken_stderr_warn_streams_and_help_broken_stdout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import urllib.error

    # Broken stderr during dry-run config warning (unset password_env) -> Exit 0.
    cfg_path = _write_config(
        tmp_path / "broken_warn.toml", _smtp_config_toml(tmp_path / "state.json")
    )
    out_buf = io.StringIO()
    code = cli.main(
        ["--dry-run", "--config", str(cfg_path), "--mock-ip", "203.0.113.10"],
        stdout=out_buf,
        stderr=_BrokenErrStream(),
    )
    assert code == EXIT_OK
    assert "[DRY-RUN] INITIAL" in out_buf.getvalue()

    def _fallback_provider(*_args: Any, warn_stream: Any = None, **_kw: Any) -> Any:
        class _GlobalResp:
            status = 200

            def read(self, _n: int = -1) -> bytes:
                return b"8.8.8.8\n"

            def close(self) -> None:
                pass

        class _SeqOpener:
            def __init__(self) -> None:
                self.calls = 0

            def open(self, _req: Any, timeout: float = 0.0) -> Any:
                self.calls += 1
                if self.calls == 1:
                    raise urllib.error.URLError("down")
                return _GlobalResp()

        return HttpsEchoIpProvider(
            ("https://p1.example/ip", "https://p2.example/ip"),
            opener=_SeqOpener(),
            warn_stream=warn_stream,
        )

    monkeypatch.setattr(cli, "HttpsEchoIpProvider", _fallback_provider)
    out_buf = io.StringIO()
    code = cli.main(
        ["--dry-run", "--config", str(cfg_path)],
        stdout=out_buf,
        stderr=_BrokenErrStream(),
    )
    assert code == EXIT_OK
    assert "8.8.8.8" in out_buf.getvalue()

    def _all_fail_provider(*_args: Any, warn_stream: Any = None, **_kw: Any) -> Any:
        class _FailOpener:
            def open(self, _req: Any, timeout: float = 0.0) -> Any:
                raise urllib.error.URLError("down")

        return HttpsEchoIpProvider(
            ("https://p1.example/ip", "https://p2.example/ip"),
            opener=_FailOpener(),
            warn_stream=warn_stream,
        )

    monkeypatch.setattr(cli, "HttpsEchoIpProvider", _all_fail_provider)
    code = cli.main(
        ["--dry-run", "--config", str(cfg_path)],
        stdout=io.StringIO(),
        stderr=_BrokenErrStream(),
    )
    assert code == EXIT_IP_DETECTION_ERROR

    # Broken/closed stdout during --help returns Exit 1 cleanly.
    err_buf = io.StringIO()
    code = cli.main(["--help"], stdout=_BrokenOutStream(), stderr=err_buf)
    assert code == EXIT_RUNTIME_ERROR
    assert "[ERR] Unexpected error (OSError)." in err_buf.getvalue()

    closed_out = io.StringIO()
    closed_out.close()
    err_buf = io.StringIO()
    code = cli.main(["--help"], stdout=closed_out, stderr=err_buf)
    assert code == EXIT_RUNTIME_ERROR
    assert "[ERR] Unexpected error (ValueError)." in err_buf.getvalue()


def test_config_warn_stream_does_not_write_global_stderr(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg_path = _write_config(
        tmp_path / "config.toml", _smtp_config_toml(tmp_path / "state.json")
    )
    warn_buf = io.StringIO()
    loaded = config.load_config(
        cfg_path, require_secrets=False, warn_stream=warn_buf
    )
    captured = capsys.readouterr()
    assert loaded.notifier.smtp is not None
    assert loaded.notifier.smtp.password == ""
    assert "[WARN]" in warn_buf.getvalue()
    assert captured.err == ""


# ---------------------------------------------------------------------------
# Subprocess integration tests (python3.12 -m ip_detector)
# ---------------------------------------------------------------------------


def test_subprocess_dry_run_changed_agents_command(tmp_path: Path) -> None:
    proc = _run_subprocess(
        ["--dry-run", "--mock-ip", "203.0.113.10", "--mock-prev-ip", "198.51.100.5"],
        tmp_path,
    )
    assert proc.returncode == EXIT_OK
    assert "[DRY-RUN] CHANGED " in proc.stdout
    assert "ip=198.51.100.5 -> 203.0.113.10" in proc.stdout
    assert (
        "[OK] Public IPv4 changed: 198.51.100.5 -> 203.0.113.10 (mode=dry-run)\n"
        in proc.stdout
    )
    assert proc.stderr == ""
    assert list(tmp_path.rglob("*")) == []


def test_subprocess_dry_run_first_run_and_unchanged(tmp_path: Path) -> None:
    first = _run_subprocess(["--dry-run", "--mock-ip", "203.0.113.10"], tmp_path)
    assert first.returncode == EXIT_OK
    assert "[DRY-RUN] INITIAL " in first.stdout
    assert "ip=none -> 203.0.113.10" in first.stdout
    assert (
        "[OK] Initial public IPv4 detected: 203.0.113.10 (mode=dry-run)\n"
        in first.stdout
    )
    assert first.stderr == ""

    unchanged = _run_subprocess(
        ["--dry-run", "--mock-ip", "203.0.113.10", "--mock-prev-ip", "203.0.113.10"],
        tmp_path,
    )
    assert unchanged.returncode == EXIT_OK
    assert "[DRY-RUN]" not in unchanged.stdout
    assert (
        unchanged.stdout
        == "[INFO] Public IPv4 unchanged: 203.0.113.10 (mode=dry-run)\n"
    )
    assert unchanged.stderr == ""
    assert list(tmp_path.rglob("*")) == []


def test_subprocess_guard_invalid_mock_and_help(tmp_path: Path) -> None:
    guard = _run_subprocess(["--mock-ip", "203.0.113.10"], tmp_path)
    assert guard.returncode == EXIT_USAGE_ERROR
    assert guard.stdout == ""
    assert guard.stderr == "[ERR] --mock-ip and --mock-prev-ip require --dry-run.\n"

    invalid = _run_subprocess(["--dry-run", "--mock-ip", "10.0.0.1"], tmp_path)
    assert invalid.returncode == EXIT_USAGE_ERROR
    assert invalid.stdout == ""
    assert invalid.stderr.startswith("[ERR] Invalid --mock-ip value: ")

    help_proc = _run_subprocess(["--help"], tmp_path)
    assert help_proc.returncode == EXIT_OK
    assert "usage: ip-detector" in help_proc.stdout
    assert help_proc.stderr == ""
