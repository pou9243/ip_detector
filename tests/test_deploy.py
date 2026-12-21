"""Offline validation tests for systemd --user unit templates and config.example.toml."""

from __future__ import annotations

import configparser
import io
import os
import shutil
import socket
import subprocess
from pathlib import Path

import pytest

from ip_detector import cli
from ip_detector.config import load_config

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICE_UNIT_PATH = REPO_ROOT / "deploy" / "systemd" / "ip-detector.service"
TIMER_UNIT_PATH = REPO_ROOT / "deploy" / "systemd" / "ip-detector.timer"
CONFIG_EXAMPLE_PATH = REPO_ROOT / "config.example.toml"


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _deny(*args: object, **kwargs: object) -> object:
        raise AssertionError("Real network access is forbidden in offline tests")

    monkeypatch.setattr(socket, "create_connection", _deny)
    monkeypatch.setattr(socket, "getaddrinfo", _deny)


def _parse_unit(path: Path) -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None)
    parser.optionxform = str  # preserve systemd directive casing
    parser.read_string(path.read_text(encoding="utf-8"))
    return parser


def test_deploy_artifacts_exist_and_are_pure_ascii() -> None:
    for path in (SERVICE_UNIT_PATH, TIMER_UNIT_PATH, CONFIG_EXAMPLE_PATH):
        assert path.is_file(), f"Missing deploy artifact: {path}"
        content = path.read_text(encoding="utf-8")
        assert content.isascii(), f"Non-ASCII character found in {path.name}"
        assert "sudo" not in content.lower(), f"Forbidden 'sudo' reference in {path.name}"


def test_service_unit_contract_and_el9_rootless_hardening() -> None:
    unit = _parse_unit(SERVICE_UNIT_PATH)

    assert unit.has_section("Unit")
    assert unit.has_section("Service")
    # Timer-activated oneshot service should not have an [Install] section.
    assert not unit.has_section("Install")

    service = unit["Service"]
    assert service["Type"] == "oneshot"
    assert service["UMask"] == "0077"
    assert service["NoNewPrivileges"] == "yes"
    assert service["SyslogIdentifier"] == "ip-detector"
    assert service["EnvironmentFile"] == "-%h/.config/ip-detector/secrets.env"
    assert "antigravity" not in service["Environment"]
    assert service["Environment"].startswith("PYTHONPATH=%h/")
    assert service["ExecStart"].endswith(
        "-m ip_detector --config %h/.config/ip-detector/config.toml"
    )

    # EL9/rootless pitfalls must NOT be configured as active directives.
    assert "PrivateTmp" not in service
    for section_name in unit.sections():
        for key, value in unit.items(section_name):
            assert "network-online.target" not in value, (
                f"Forbidden network-online.target in [{section_name}] {key}"
            )


def test_timer_unit_contract() -> None:
    unit = _parse_unit(TIMER_UNIT_PATH)

    assert unit.has_section("Unit")
    assert unit.has_section("Timer")
    assert unit.has_section("Install")

    timer = unit["Timer"]
    assert timer["Unit"] == "ip-detector.service"
    assert timer["OnBootSec"] == "2min"
    assert timer["OnUnitActiveSec"] == "10min"
    assert timer["RandomizedDelaySec"] == "30s"
    assert "Persistent" not in timer

    install = unit["Install"]
    assert install["WantedBy"] == "timers.target"


def test_systemd_analyze_verify_passes_when_available() -> None:
    binary = shutil.which("systemd-analyze")
    if binary is None:
        pytest.skip("systemd-analyze is not installed on this host")

    proc = subprocess.run(
        [binary, "verify", str(SERVICE_UNIT_PATH), str(TIMER_UNIT_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"systemd-analyze verify failed:\n{proc.stderr}"
    assert proc.stderr.strip() == ""


def test_config_example_dry_run_without_secret_warns_and_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("IP_DETECTOR_SMTP_PASSWORD", raising=False)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(CONFIG_EXAMPLE_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    warn_buf = io.StringIO()
    cfg = load_config(cfg_path, require_secrets=False, warn_stream=warn_buf)
    assert cfg.notifier.smtp is not None
    assert cfg.notifier.smtp.password == ""
    assert "[WARN]" in warn_buf.getvalue()
    assert "IP_DETECTOR_SMTP_PASSWORD" in warn_buf.getvalue()

    stdout = io.StringIO()
    stderr = io.StringIO()
    code = cli.main(
        [
            "--dry-run",
            "--config",
            str(cfg_path),
            "--mock-ip",
            "203.0.113.10",
            "--mock-prev-ip",
            "198.51.100.5",
        ],
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    assert "[DRY-RUN] CHANGED" in stdout.getvalue()
    assert "198.51.100.5 -> 203.0.113.10" in stdout.getvalue()
    assert "[WARN]" in stderr.getvalue()


def test_config_example_dry_run_with_secret_has_clean_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret_value = "example-test-secret-not-leaked"
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", secret_value)
    monkeypatch.setenv("HOME", str(tmp_path / "home"))

    cfg_path = tmp_path / "config.toml"
    cfg_path.write_text(CONFIG_EXAMPLE_PATH.read_text(encoding="utf-8"), encoding="utf-8")
    os.chmod(cfg_path, 0o600)

    stdout = io.StringIO()
    stderr = io.StringIO()
    code = cli.main(
        [
            "--dry-run",
            "--config",
            str(cfg_path),
            "--mock-ip",
            "203.0.113.10",
            "--mock-prev-ip",
            "198.51.100.5",
        ],
        stdout=stdout,
        stderr=stderr,
    )
    assert code == 0
    assert "[DRY-RUN] CHANGED" in stdout.getvalue()
    assert secret_value not in stdout.getvalue()
    assert stderr.getvalue() == ""
