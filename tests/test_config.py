"""Offline unit tests for exceptions, TOML config loading, and safeguards."""

from __future__ import annotations

import os
from pathlib import Path
import socket

import pytest

from ip_detector import config
from ip_detector.config import (
    DEFAULT_CONFIG_PATH,
    DEFAULT_DETECTOR_TIMEOUT_SECONDS,
    DEFAULT_PROVIDERS,
    DEFAULT_SMTP_TIMEOUT_SECONDS,
    DEFAULT_STATE_PATH,
    DEFAULT_SUBJECT_PREFIX,
    AppConfig,
    NotifierConfig,
    SmtpConfig,
    default_config,
    load_config,
)
from ip_detector.exceptions import (
    EXIT_CONFIG_ERROR,
    EXIT_IP_DETECTION_ERROR,
    EXIT_NOTIFICATION_ERROR,
    EXIT_OK,
    EXIT_RUNTIME_ERROR,
    EXIT_STATE_ERROR,
    EXIT_USAGE_ERROR,
    ConfigError,
    IpDetectionError,
    IpDetectorError,
    NotificationError,
    StateError,
    exit_code_for,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_ENV_VAR = "IP_DETECTOR_TEST_SMTP_PASS"
TEST_SECRET = "s3cr3t-fake-smtp-password"


@pytest.fixture(autouse=True)
def _forbid_real_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def _blocked(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("Real network calls are forbidden in unit tests.")

    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


def _write_config(
    tmp_path: Path,
    content: str | bytes,
    *,
    mode: int = 0o600,
    name: str = "config.toml",
) -> Path:
    """Write a config file with explicit permissions independent of umask."""
    path = tmp_path / name
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


def _smtp_toml(
    *,
    detector_section: str = "",
    state_section: str = "",
    notifier_extra: str = "",
    smtp_overrides: dict[str, str] | None = None,
    include_password_env: bool = True,
    password_line: str | None = None,
) -> str:
    """Build a valid baseline SMTP TOML config with optional overrides."""
    smtp_fields: dict[str, str] = {
        "host": '"smtp.example.com"',
        "port": "587",
        "security": '"starttls"',
        "timeout_seconds": "15.0",
        "username": '"alerts@example.com"',
        "from_addr": '"alerts@example.com"',
        "to_addrs": '["admin@example.com"]',
        "subject_prefix": '"[ip-detector]"',
    }
    if include_password_env:
        smtp_fields["password_env"] = f'"{TEST_ENV_VAR}"'
    if smtp_overrides:
        for key, value in smtp_overrides.items():
            if value == "__DELETE__":
                smtp_fields.pop(key, None)
            else:
                smtp_fields[key] = value

    lines: list[str] = []
    if detector_section:
        lines.append(detector_section.strip())
        lines.append("")
    if state_section:
        lines.append(state_section.strip())
        lines.append("")
    lines.append("[notifier]")
    lines.append('backend = "smtp"')
    if notifier_extra:
        lines.append(notifier_extra)
    lines.append("")
    lines.append("[notifier.smtp]")
    for key, value in smtp_fields.items():
        lines.append(f"{key} = {value}")
    if password_line is not None:
        lines.append(password_line)
    return "\n".join(lines) + "\n"


def _assert_ascii(text: str) -> None:
    assert text.isascii(), f"Expected pure 7-bit ASCII text, got: {text!r}"


# ---------------------------------------------------------------------------
# Exception hierarchy & exit codes
# ---------------------------------------------------------------------------


def test_exception_hierarchy_and_exit_codes() -> None:
    assert EXIT_OK == 0
    assert EXIT_RUNTIME_ERROR == 1
    assert EXIT_USAGE_ERROR == 2
    assert EXIT_CONFIG_ERROR == 3
    assert EXIT_IP_DETECTION_ERROR == 4
    assert EXIT_NOTIFICATION_ERROR == 5
    assert EXIT_STATE_ERROR == 6

    expected = [
        (IpDetectorError, EXIT_RUNTIME_ERROR),
        (ConfigError, EXIT_CONFIG_ERROR),
        (IpDetectionError, EXIT_IP_DETECTION_ERROR),
        (NotificationError, EXIT_NOTIFICATION_ERROR),
        (StateError, EXIT_STATE_ERROR),
    ]
    for exc_cls, code in expected:
        assert issubclass(exc_cls, IpDetectorError)
        assert exc_cls.exit_code == code
        assert exit_code_for(exc_cls("boom")) == code

    assert exit_code_for(RuntimeError("unexpected")) == EXIT_RUNTIME_ERROR

    class CustomConfigError(ConfigError):
        pass

    assert exit_code_for(CustomConfigError("sub")) == EXIT_CONFIG_ERROR


# ---------------------------------------------------------------------------
# Defaults & config.example.toml
# ---------------------------------------------------------------------------


def test_default_paths_not_expanded_at_import_and_dynamic_home(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert str(DEFAULT_CONFIG_PATH).startswith("~/")
    assert str(DEFAULT_STATE_PATH).startswith("~/")

    fake_home = tmp_path / "fake-home"
    monkeypatch.setenv("HOME", str(fake_home))

    cfg = default_config()
    assert cfg.detector.providers == DEFAULT_PROVIDERS
    assert cfg.detector.timeout_seconds == DEFAULT_DETECTOR_TIMEOUT_SECONDS
    assert cfg.state.path == fake_home / ".local/state/ip-detector/state.json"
    assert cfg.notifier.backend == "dry_run"
    assert cfg.notifier.smtp is None


def test_config_example_toml_loads_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("IP_DETECTOR_SMTP_PASSWORD", TEST_SECRET)

    example_text = (REPO_ROOT / "config.example.toml").read_text(encoding="utf-8")
    cfg_path = _write_config(tmp_path, example_text, mode=0o600)

    cfg = load_config(cfg_path)
    assert isinstance(cfg, AppConfig)
    assert cfg.detector.providers == DEFAULT_PROVIDERS
    assert cfg.detector.timeout_seconds == 5.0
    assert cfg.state.path == fake_home / ".local/state/ip-detector/state.json"
    assert cfg.notifier.backend == "smtp"
    assert cfg.notifier.smtp is not None
    assert cfg.notifier.smtp.host == "smtp.example.com"
    assert cfg.notifier.smtp.port == 587
    assert cfg.notifier.smtp.security == "starttls"
    assert cfg.notifier.smtp.timeout_seconds == 15.0
    assert cfg.notifier.smtp.username == "alerts@example.com"
    assert cfg.notifier.smtp.password == TEST_SECRET
    assert cfg.notifier.smtp.from_addr == "alerts@example.com"
    assert cfg.notifier.smtp.to_addrs == ("admin@example.com",)
    assert cfg.notifier.smtp.subject_prefix == "[ip-detector]"


# ---------------------------------------------------------------------------
# Valid config variants & secret redaction
# ---------------------------------------------------------------------------


def test_valid_starttls_with_password_env_and_str_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, f"  {TEST_SECRET}  ")
    cfg_path = _write_config(
        tmp_path,
        _smtp_toml(
            detector_section=(
                "[detector]\n"
                'providers = ["HTTPS://api.ipify.org", "https://ipv4.icanhazip.com"]\n'
                "timeout_seconds = 10\n"
            ),
            state_section='[state]\npath = "~/custom dir/state.json"\n',
        ),
    )
    fake_home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(fake_home))

    cfg = load_config(str(cfg_path))
    assert cfg.detector.providers == (
        "HTTPS://api.ipify.org",
        "https://ipv4.icanhazip.com",
    )
    assert isinstance(cfg.detector.timeout_seconds, float)
    assert cfg.detector.timeout_seconds == 10.0
    assert cfg.state.path == fake_home / "custom dir/state.json"
    assert cfg.notifier.smtp is not None
    # Leading/trailing whitespace in passwords must be preserved verbatim.
    assert cfg.notifier.smtp.password == f"  {TEST_SECRET}  "


def test_valid_load_config_expands_tilde(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    _write_config(fake_home, _smtp_toml(), name="config.toml")

    cfg = load_config("~/config.toml")
    assert cfg.notifier.smtp is not None
    assert cfg.notifier.smtp.password == TEST_SECRET


def test_valid_smtps_inline_password_omitted_sections_and_repr_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake_home = tmp_path / "home"
    monkeypatch.setenv("HOME", str(fake_home))
    cfg_path = _write_config(
        tmp_path,
        _smtp_toml(
            include_password_env=False,
            smtp_overrides={
                "port": "465",
                "security": '"smtps"',
                "timeout_seconds": "__DELETE__",
                "password": f'" {TEST_SECRET} "',
                "subject_prefix": "__DELETE__",
            },
        ),
    )

    cfg = load_config(cfg_path)
    assert cfg.detector.providers == DEFAULT_PROVIDERS
    assert cfg.detector.timeout_seconds == DEFAULT_DETECTOR_TIMEOUT_SECONDS
    assert cfg.state.path == fake_home / ".local/state/ip-detector/state.json"
    smtp = cfg.notifier.smtp
    assert isinstance(smtp, SmtpConfig)
    assert isinstance(cfg.notifier, NotifierConfig)
    assert smtp.port == 465
    assert smtp.security == "smtps"
    assert smtp.timeout_seconds == DEFAULT_SMTP_TIMEOUT_SECONDS
    assert smtp.subject_prefix == DEFAULT_SUBJECT_PREFIX
    assert smtp.password == f" {TEST_SECRET} "

    for rendered in (repr(smtp), repr(cfg.notifier), repr(cfg)):
        assert TEST_SECRET not in rendered


@pytest.mark.parametrize(
    ("port", "host", "timeout_val", "prefix"),
    [
        (2525, "relay.example.com", "0.5", '"[host prod]"'),
        (1, "2001:db8::25", "60.0", '""'),
        (65535, "::1", "15", '"  spaced prefix  "'),
    ],
)
def test_valid_boundary_and_alternate_smtp_settings(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    port: int,
    host: str,
    timeout_val: str,
    prefix: str,
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(
        tmp_path,
        _smtp_toml(
            smtp_overrides={
                "host": f'"{host}"',
                "port": str(port),
                "timeout_seconds": timeout_val,
                "subject_prefix": prefix,
            }
        ),
    )
    cfg = load_config(cfg_path)
    assert cfg.notifier.smtp is not None
    assert cfg.notifier.smtp.port == port
    assert cfg.notifier.smtp.host == host
    assert isinstance(cfg.notifier.smtp.timeout_seconds, float)
    assert cfg.notifier.smtp.timeout_seconds == float(timeout_val)
    assert cfg.notifier.smtp.subject_prefix == prefix.strip('"')


def test_valid_dry_run_backend_with_and_without_smtp_section(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(TEST_ENV_VAR, raising=False)

    cfg_min = _write_config(tmp_path, '[notifier]\nbackend = "dry_run"\n', name="a.toml")
    loaded_min = load_config(cfg_min, require_secrets=True)
    assert loaded_min.notifier.backend == "dry_run"
    assert loaded_min.notifier.smtp is None

    cfg_with_smtp = _write_config(
        tmp_path,
        (
            '[notifier]\nbackend = "dry_run"\n\n'
            "[notifier.smtp]\n"
            f'password_env = "{TEST_ENV_VAR}"\n'
        ),
        name="b.toml",
    )
    loaded_with_smtp = load_config(cfg_with_smtp, require_secrets=True)
    assert loaded_with_smtp.notifier.backend == "dry_run"
    assert loaded_with_smtp.notifier.smtp is None


# ---------------------------------------------------------------------------
# File safety & 0600 permissions
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", [0o600, 0o400])
def test_allowed_file_permissions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(tmp_path, _smtp_toml(), mode=mode)
    cfg = load_config(cfg_path)
    assert cfg.notifier.smtp is not None


@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644, 0o666, 0o610, 0o601, 0o755])
def test_insecure_file_permissions_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: int
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(tmp_path, _smtp_toml(), mode=mode)
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_path)
    msg = str(exc_info.value)
    _assert_ascii(msg)
    assert "chmod 600" in msg


def test_symlink_and_dangling_symlink_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    target = _write_config(tmp_path, _smtp_toml(), mode=0o600, name="real.toml")
    link = tmp_path / "link.toml"
    link.symlink_to(target)
    with pytest.raises(ConfigError, match="symlink"):
        load_config(link)

    dangling = tmp_path / "dangling.toml"
    dangling.symlink_to(tmp_path / "does-not-exist.toml")
    with pytest.raises(ConfigError, match="symlink"):
        load_config(dangling)


def test_directory_fifo_missing_and_nul_path_rejected(tmp_path: Path) -> None:
    directory = tmp_path / "cfgdir"
    directory.mkdir()
    with pytest.raises(ConfigError, match="regular file"):
        load_config(directory)

    fifo = tmp_path / "cfg.fifo"
    os.mkfifo(fifo, 0o600)
    with pytest.raises(ConfigError, match="regular file"):
        load_config(fifo)

    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")

    with pytest.raises(ConfigError) as exc_info:
        load_config(f"{tmp_path}/bad\x00.toml")
    assert "\x00" not in str(exc_info.value)
    _assert_ascii(str(exc_info.value))


def test_oversized_invalid_utf8_and_malformed_toml_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(config, "MAX_CONFIG_BYTES", 64)
    big = _write_config(tmp_path, "a = 1\n" * 20, mode=0o600, name="big.toml")
    with pytest.raises(ConfigError, match="maximum allowed size"):
        load_config(big)

    bad_utf8 = _write_config(
        tmp_path,
        b'password = "inline-secret-utf8"\n\xff\xfe\x00',
        mode=0o600,
        name="utf8.toml",
    )
    with pytest.raises(ConfigError, match="UTF-8") as utf8_exc:
        load_config(bad_utf8)
    assert utf8_exc.value.__cause__ is None
    assert utf8_exc.value.__suppress_context__ is True
    assert "inline-secret-utf8" not in str(utf8_exc.value)
    _assert_ascii(str(utf8_exc.value))

    bad_toml = _write_config(
        tmp_path,
        '[notifier]\npassword = "inline-secret-toml\n',
        mode=0o600,
        name="bad.toml",
    )
    with pytest.raises(ConfigError, match="Invalid TOML syntax") as toml_exc:
        load_config(bad_toml)
    assert toml_exc.value.__cause__ is None
    assert toml_exc.value.__suppress_context__ is True
    assert "inline-secret-toml" not in str(toml_exc.value)
    assert "line 2" in str(toml_exc.value)
    _assert_ascii(str(toml_exc.value))

    dup_toml = _write_config(
        tmp_path,
        '[notifier]\n"inline-secret-dup" = 1\n"inline-secret-dup" = 2\n',
        mode=0o600,
        name="dup.toml",
    )
    with pytest.raises(ConfigError, match="Invalid TOML syntax") as dup_exc:
        load_config(dup_toml)
    assert dup_exc.value.__cause__ is None
    assert dup_exc.value.__suppress_context__ is True
    assert "inline-secret-dup" not in str(dup_exc.value)
    _assert_ascii(str(dup_exc.value))


# ---------------------------------------------------------------------------
# Unknown keys & section types
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        "[unknown]\nfoo = 1\n",
        '[detector]\nextra = true\n[notifier]\nbackend = "dry_run"\n',
        '[state]\nextra = "x"\n[notifier]\nbackend = "dry_run"\n',
        '[notifier]\nbackend = "dry_run"\nextra = 1\n',
        '[notifier]\nbackend = "dry_run"\n[notifier.smtp]\nunknown_key = 1\n',
        'detector = "bad"\n[notifier]\nbackend = "dry_run"\n',
        'state = 123\n[notifier]\nbackend = "dry_run"\n',
        "notifier = []\n",
        '[notifier]\nbackend = "smtp"\nsmtp = "bad"\n',
    ],
)
def test_unknown_keys_and_non_table_sections_rejected(
    tmp_path: Path, content: str
) -> None:
    cfg_path = _write_config(tmp_path, content)
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_path)
    _assert_ascii(str(exc_info.value))


def test_unknown_non_ascii_key_sanitized(tmp_path: Path) -> None:
    cfg_path = _write_config(
        tmp_path,
        '[notifier]\nbackend = "dry_run"\n"bad\\u001bkey\\u00e9" = 1\n',
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_path)
    msg = str(exc_info.value)
    _assert_ascii(msg)
    assert "\\x1b" in msg
    assert "\\xe9" in msg


# ---------------------------------------------------------------------------
# Missing sections & required keys
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "content",
    [
        "",
        '[notifier]\nbackend = "smtp"\n',
    ],
)
def test_missing_smtp_section_rejected(tmp_path: Path, content: str) -> None:
    cfg_path = _write_config(tmp_path, content)
    with pytest.raises(ConfigError, match=r"\[notifier\.smtp\]"):
        load_config(cfg_path)


@pytest.mark.parametrize(
    "missing_key",
    ["host", "port", "security", "username", "from_addr", "to_addrs"],
)
def test_missing_required_smtp_keys_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, missing_key: str
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(
        tmp_path, _smtp_toml(smtp_overrides={missing_key: "__DELETE__"})
    )
    with pytest.raises(ConfigError, match=missing_key):
        load_config(cfg_path)


# ---------------------------------------------------------------------------
# Numeric bool / NaN / Inf / range traps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_port", ["true", "false", "0", "65536", "587.0", '"587"'])
def test_invalid_port_values_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_port: str
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(tmp_path, _smtp_toml(smtp_overrides={"port": bad_port}))
    with pytest.raises(ConfigError, match="port"):
        load_config(cfg_path)


@pytest.mark.parametrize(
    "bad_timeout",
    ["true", "false", "0.4", "60.1", "nan", "inf", "-inf", str(10**400), '"5.0"'],
)
def test_invalid_timeout_values_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_timeout: str
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)

    det_cfg = _write_config(
        tmp_path,
        _smtp_toml(detector_section=f"[detector]\ntimeout_seconds = {bad_timeout}\n"),
        name="det.toml",
    )
    with pytest.raises(ConfigError, match="timeout_seconds"):
        load_config(det_cfg)

    smtp_cfg = _write_config(
        tmp_path,
        _smtp_toml(smtp_overrides={"timeout_seconds": bad_timeout}),
        name="smtp.toml",
    )
    with pytest.raises(ConfigError, match="timeout_seconds"):
        load_config(smtp_cfg)


# ---------------------------------------------------------------------------
# Detector URLs & state path validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "providers_toml",
    [
        "[]",
        '"https://api.ipify.org"',
        "[123]",
        '[""]',
        '["http://api.ipify.org"]',
        '["https:///ip"]',
        '["https://example.com:0"]',
        '["https://example.com:99999"]',
        '["https://example.com:abc"]',
        '["https://[invalid/"]',
        '["https://user:pass@example.com"]',
        '["https://@example.com"]',
        '["https://example.com/a b"]',
        '["https://example.com/\\r\\n"]',
        '["https://example.com/\\u0000"]',
        '["https://example.com/\\u2028"]',
        '["https://example.com/\\u2029"]',
    ],
)
def test_invalid_detector_providers_rejected(
    tmp_path: Path, providers_toml: str
) -> None:
    cfg_path = _write_config(
        tmp_path,
        f'[detector]\nproviders = {providers_toml}\n[notifier]\nbackend = "dry_run"\n',
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_path)
    _assert_ascii(str(exc_info.value))


@pytest.mark.parametrize(
    "state_path_toml",
    [
        '""',
        '"   "',
        "123",
        '"/tmp/bad\\u0000state.json"',
        '"/tmp/bad\\nstate.json"',
        '"/tmp/bad\\u2028state.json"',
        '"/tmp/bad\\u2029state.json"',
        '"/tmp/state-dir/"',
        '"/"',
        '"."',
        '".."',
        '"/tmp/."',
        '"/tmp/.."',
    ],
)
def test_invalid_state_path_rejected(tmp_path: Path, state_path_toml: str) -> None:
    cfg_path = _write_config(
        tmp_path,
        f'[state]\npath = {state_path_toml}\n[notifier]\nbackend = "dry_run"\n',
    )
    with pytest.raises(ConfigError, match=r"\[state\]\.path"):
        load_config(cfg_path)


def test_state_path_expanded_control_chars_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HOME", f"{tmp_path}/bad\u2028home")
    cfg_path = _write_config(
        tmp_path,
        '[state]\npath = "~/state.json"\n[notifier]\nbackend = "dry_run"\n',
    )
    with pytest.raises(ConfigError, match=r"\[state\]\.path"):
        load_config(cfg_path)


# ---------------------------------------------------------------------------
# Password resolution, conflicts & require_secrets behavior
# ---------------------------------------------------------------------------


def test_password_and_password_env_conflict_and_missing(tmp_path: Path) -> None:
    both = _write_config(
        tmp_path,
        _smtp_toml(smtp_overrides={"password": f'"{TEST_SECRET}"'}),
        name="both.toml",
    )
    with pytest.raises(ConfigError, match="not both"):
        load_config(both)

    neither = _write_config(
        tmp_path, _smtp_toml(include_password_env=False), name="neither.toml"
    )
    with pytest.raises(ConfigError, match="exactly one"):
        load_config(neither)


@pytest.mark.parametrize(
    "bad_env",
    ['""', '"BAD NAME"', '"123"', '"A=B"', '"FOO\\n"', "42"],
)
def test_invalid_password_env_name_rejected(tmp_path: Path, bad_env: str) -> None:
    cfg_path = _write_config(
        tmp_path, _smtp_toml(smtp_overrides={"password_env": bad_env})
    )
    with pytest.raises(ConfigError, match="password_env"):
        load_config(cfg_path, require_secrets=False)


def test_require_secrets_unset_and_empty_env_var(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg_path = _write_config(tmp_path, _smtp_toml())

    monkeypatch.delenv(TEST_ENV_VAR, raising=False)
    with pytest.raises(ConfigError, match="is not set"):
        load_config(cfg_path, require_secrets=True)

    dry_unset = load_config(cfg_path, require_secrets=False)
    assert dry_unset.notifier.smtp is not None
    assert dry_unset.notifier.smtp.password == ""
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[WARN]" in captured.err
    assert "not set" in captured.err
    _assert_ascii(captured.err)

    monkeypatch.setenv(TEST_ENV_VAR, "")
    with pytest.raises(ConfigError, match="is empty"):
        load_config(cfg_path, require_secrets=True)

    dry_empty = load_config(cfg_path, require_secrets=False)
    assert dry_empty.notifier.smtp is not None
    assert dry_empty.notifier.smtp.password == ""
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "[WARN]" in captured.err
    assert "empty" in captured.err
    _assert_ascii(captured.err)


def test_dry_run_still_validates_fields_and_inline_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv(TEST_ENV_VAR, raising=False)

    bad_host = _write_config(
        tmp_path,
        _smtp_toml(smtp_overrides={"host": '"bad host"'}),
        name="bad_host.toml",
    )
    with pytest.raises(ConfigError, match="host"):
        load_config(bad_host, require_secrets=False)

    empty_inline = _write_config(
        tmp_path,
        _smtp_toml(
            include_password_env=False,
            smtp_overrides={"password": '""'},
        ),
        name="empty_inline.toml",
    )
    with pytest.raises(ConfigError, match="password"):
        load_config(empty_inline, require_secrets=False)


@pytest.mark.parametrize("bad_char", ["\r", "\n", "\x00"])
def test_password_control_chars_rejected_without_leaking_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_char: str
) -> None:
    poisoned = f"{TEST_SECRET}{bad_char}tail"
    if bad_char == "\x00":
        # Real POSIX os.environ forbids NUL bytes; inject via dict replacement
        # to still exercise the defensive validation branch in load_config().
        monkeypatch.setattr(config.os, "environ", {TEST_ENV_VAR: poisoned})
    else:
        monkeypatch.setenv(TEST_ENV_VAR, poisoned)
    env_cfg = _write_config(tmp_path, _smtp_toml(), name="env.toml")
    with pytest.raises(ConfigError) as env_exc:
        load_config(env_cfg, require_secrets=False)
    assert TEST_SECRET not in str(env_exc.value)
    _assert_ascii(str(env_exc.value))

    escaped = {"\r": "\\r", "\n": "\\n", "\x00": "\\u0000"}[bad_char]
    inline_cfg = _write_config(
        tmp_path,
        _smtp_toml(
            include_password_env=False,
            smtp_overrides={"password": f'"{TEST_SECRET}{escaped}tail"'},
        ),
        name="inline.toml",
    )
    with pytest.raises(ConfigError) as inline_exc:
        load_config(inline_cfg, require_secrets=False)
    assert TEST_SECRET not in str(inline_exc.value)
    _assert_ascii(str(inline_exc.value))


# ---------------------------------------------------------------------------
# Email, header & SMTP field sanitization
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_email",
    [
        '""',
        '"Admin <admin@example.com>"',
        '"a@example.com,b@example.com"',
        '"a;b@example.com"',
        '"\\"a\\"@example.com"',
        '"a\\\\b@example.com"',
        '"no-at-sign.example.com"',
        '"a@b@example.com"',
        '"@example.com"',
        '"admin@localhost"',
        '"admin@.example.com"',
        '"admin@example.com."',
        '"admin@example..com"',
        '"admin @example.com"',
        '"admin@example.com\\r\\nBcc:evil@example.com"',
        '"admin@example.com\\u0000"',
        '"admin@example.com\\u001b"',
        '"admin@example.com\\u007f"',
        '"admin@example.com\\u2028"',
        '"admin@example.com\\u2029"',
        '"admin(comment)@example.com"',
        '"group:admin@example.com"',
        '"adm\u00e9n@example.com"',
        '"admin@ex\u00e9mple.com"',
    ],
)
def test_invalid_email_addresses_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_email: str
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)

    from_cfg = _write_config(
        tmp_path,
        _smtp_toml(smtp_overrides={"from_addr": bad_email}),
        name="from.toml",
    )
    with pytest.raises(ConfigError) as from_exc:
        load_config(from_cfg)
    assert "from_addr" in str(from_exc.value)
    _assert_ascii(str(from_exc.value))

    to_cfg = _write_config(
        tmp_path,
        _smtp_toml(smtp_overrides={"to_addrs": f"[{bad_email}]"}),
        name="to.toml",
    )
    with pytest.raises(ConfigError) as to_exc:
        load_config(to_cfg)
    assert "to_addrs[0]" in str(to_exc.value)
    _assert_ascii(str(to_exc.value))


def test_apostrophe_email_address_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(
        tmp_path,
        _smtp_toml(
            smtp_overrides={
                "from_addr": '"o\'brien@example.com"',
                "to_addrs": '["o\'brien@example.com"]',
            }
        ),
    )
    cfg = load_config(cfg_path)
    assert cfg.notifier.smtp is not None
    assert cfg.notifier.smtp.from_addr == "o'brien@example.com"
    assert cfg.notifier.smtp.to_addrs == ("o'brien@example.com",)


@pytest.mark.parametrize("bad_to_addrs", ['"admin@example.com"', "[]"])
def test_to_addrs_must_be_non_empty_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_to_addrs: str
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(
        tmp_path, _smtp_toml(smtp_overrides={"to_addrs": bad_to_addrs})
    )
    with pytest.raises(ConfigError, match="to_addrs"):
        load_config(cfg_path)


@pytest.mark.parametrize(
    ("key", "bad_value"),
    [
        ("security", '"none"'),
        ("security", '"STARTTLS"'),
        ("security", '"ssl"'),
        ("host", '""'),
        ("host", '"smtp example.com"'),
        ("host", '"smtp.example.com\\r\\n"'),
        ("host", '"smtp.example.com\\u0000"'),
        ("host", '"smtp.example.com\\u2028"'),
        ("host", '"smtp.example.com\\u2029"'),
        ("username", '""'),
        ("username", '"   "'),
        ("username", '"user\\r\\nname"'),
        ("username", '"user\\u0000"'),
        ("username", '"user\\u2028"'),
        ("username", '"user\\u2029"'),
        ("subject_prefix", '"[ip]\\r\\nBcc:x@example.com"'),
        ("subject_prefix", '"[ip]\\u0000"'),
        ("subject_prefix", '"[ip]\\u001b"'),
        ("subject_prefix", '"[ip]\\u007f"'),
        ("subject_prefix", '"[ip]\\u2028"'),
        ("subject_prefix", '"[ip]\\u2029"'),
        ("subject_prefix", '"[ip-\u4e2d]"'),
        ("subject_prefix", "123"),
    ],
)
def test_invalid_smtp_fields_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    key: str,
    bad_value: str,
) -> None:
    monkeypatch.setenv(TEST_ENV_VAR, TEST_SECRET)
    cfg_path = _write_config(
        tmp_path, _smtp_toml(smtp_overrides={key: bad_value})
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_path)
    assert key in str(exc_info.value)
    _assert_ascii(str(exc_info.value))


@pytest.mark.parametrize("bad_backend", ['"webhook"', '"SMTP"', "123"])
def test_invalid_notifier_backend_rejected(
    tmp_path: Path, bad_backend: str
) -> None:
    cfg_path = _write_config(tmp_path, f"[notifier]\nbackend = {bad_backend}\n")
    with pytest.raises(ConfigError, match="backend"):
        load_config(cfg_path)


# ---------------------------------------------------------------------------
# Audit regressions: warn_stream, control paths, recursion, ownership
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("err", [OSError(32, "Broken pipe"), ValueError("closed")])
@pytest.mark.parametrize("env_state", ["unset", "empty"])
def test_warn_stream_errors_suppressed_during_dry_run_config_load(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    err: Exception,
    env_state: str,
) -> None:
    class _BrokenStream:
        def write(self, _data: str) -> int:
            raise err

    if env_state == "unset":
        monkeypatch.delenv(TEST_ENV_VAR, raising=False)
    else:
        monkeypatch.setenv(TEST_ENV_VAR, "")
    cfg_path = _write_config(tmp_path, _smtp_toml())
    cfg = load_config(
        cfg_path, require_secrets=False, warn_stream=_BrokenStream()  # type: ignore[arg-type]
    )
    assert cfg.notifier.smtp is not None
    assert cfg.notifier.smtp.password == ""


@pytest.mark.parametrize("bad_char", ["\n", "\u2028", "\u2029", "\x1b"])
def test_config_path_control_chars_and_non_ascii_hint_sanitized(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_char: str
) -> None:
    with pytest.raises(ConfigError) as raw_exc:
        load_config(f"{tmp_path}/bad{bad_char}cfg.toml")
    _assert_ascii(str(raw_exc.value))

    monkeypatch.setenv("HOME", f"{tmp_path}/bad{bad_char}home")
    with pytest.raises(ConfigError) as exp_exc:
        load_config("~/config.toml")
    _assert_ascii(str(exp_exc.value))


def test_non_ascii_config_path_uses_safe_chmod_hint(tmp_path: Path) -> None:
    cfg_path = _write_config(
        tmp_path,
        '[notifier]\nbackend = "dry_run"\n',
        mode=0o644,
        name="caf\u00e9.toml",
    )
    with pytest.raises(ConfigError) as exc_info:
        load_config(cfg_path)
    msg = str(exc_info.value)
    _assert_ascii(msg)
    assert "chmod 600 <path>" in msg


def test_config_close_oserror_suppressed_and_recursion_error_wrapped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = _write_config(tmp_path, '[notifier]\nbackend = "dry_run"\n', mode=0o644)
    real_close = os.close

    def _failing_close(fd: int) -> None:
        real_close(fd)
        raise OSError(5, "simulated close failure")

    monkeypatch.setattr(config.os, "close", _failing_close)
    with pytest.raises(ConfigError, match="Insecure permissions"):
        load_config(cfg_path)

    valid_cfg = _write_config(
        tmp_path, '[notifier]\nbackend = "dry_run"\n', mode=0o600, name="ok.toml"
    )
    monkeypatch.setattr(config.os, "close", real_close)

    def _recurse(_text: str) -> dict[str, object]:
        raise RecursionError("deeply nested")

    monkeypatch.setattr(config.tomllib, "loads", _recurse)
    with pytest.raises(ConfigError, match="recursion limit") as rec_exc:
        load_config(valid_cfg)
    assert rec_exc.value.__cause__ is None
    _assert_ascii(str(rec_exc.value))


def test_config_file_wrong_owner_uid_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_path = _write_config(tmp_path, '[notifier]\nbackend = "dry_run"\n')
    monkeypatch.setattr(config.os, "geteuid", lambda: os.getuid() + 1000)
    with pytest.raises(ConfigError, match="owned by current user") as exc_info:
        load_config(cfg_path)
    _assert_ascii(str(exc_info.value))
