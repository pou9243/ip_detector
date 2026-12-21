# SPEC: Public IP Detector & Administrator Notifier (`ip-detector`)

## 1. Core Goals & Non-Goals [User-Only: Agents MUST NOT Modify]
- **Goal:** A lightweight, rootless CLI tool for Linux home servers on residential dynamic-IP internet connections that periodically detects changes to the host's public IPv4 address and securely notifies the server administrator via Email/SMTP.
- **Non-Goals (Not Implemented for Now):** Dynamic DNS (DDNS) record updates, IPv6 tracking, web UI dashboard, third-party chat/messenger integrations (Telegram, Discord, Slack), system-wide `sudo` daemon installation, or modifying host network/firewall configuration.

## 2. Current Milestone (`v0.1.0` — Initial IPv4 Detection & Email/SMTP Notification) [Locked Until Milestone Completion: Agents MUST NOT Modify Milestone Goals]
> **Scope Lock Policy:** Agents MUST NOT modify, weaken, or remove the goals or completion criteria of any active or planned milestone below prior to milestone completion without explicit user approval. Agents may only update task checkboxes upon verified completion.

- **Current Release Baseline:** `v0.1.0` ready (`M1`–`M8` completed; 658 offline unit, deployment, and CLI integration tests verified with `pytest`, independent `auditor` pass with zero open `P0`/`P1`/`P2` findings, and independent `reviewer` PASS).
- **Active Milestone:** None (`v0.1.0` milestones `M1`–`M8` completed).

### Planned Milestones (`v0.1.0`)
- *(None — all `v0.1.0` milestones completed.)*

## 3. Completed Milestones

### M1: Project Structure, Tech Stack & Initial Specification Decisions *(Completed)*
- [x] **Decided Tech Stack:** Python 3.12 standard library only at runtime (`urllib.request`, `ipaddress`, `smtplib`, `tomllib`, `json`, `argparse`, `email`, `ssl`) with `pytest` (`python3.12 -m pytest`) for offline testing.
- [x] **Decided Scope & Channels:** IPv4-only multi-provider HTTPS echo with sequential fallback; Email/SMTP (`STARTTLS`/`SMTPS`) as primary notification backend behind a pluggable `Notifier` interface + `DryRunNotifier`; first-run notification enabled; rootless `systemd --user` scheduling without `sudo`.
- [x] **Created Skeleton Directory Structure:** `src/ip_detector/`, `tests/test_skeleton.py`, `deploy/systemd/`, `config.example.toml`, and `.gitignore`; updated `AGENTS.md` `[Project Status]` and verified skeleton importability via `PYTHONPATH=src python3.12 -m pytest -v`.

### M2: Exception Hierarchy, Configuration Loader, Validation & Secret Permission Safeguards *(Completed)*
- [x] Finalized the custom exception hierarchy in `src/ip_detector/exceptions.py` (`IpDetectorError`, `ConfigError`, `IpDetectionError`, `NotificationError`, `StateError`) with exit code constants and `exit_code_for()` mapping deterministically to CLI exit codes `3`–`6`.
- [x] Implemented TOML configuration loading (`tomllib`), lazy `~` expansion, defaults (`default_config()`), `password_env` resolution & dry-run `require_secrets=False` warnings, `[notifier.smtp].timeout_seconds`, and strict schema validation in `src/ip_detector/config.py` (rejecting unknown keys/sections, `bool` traps, `NaN`/`Inf`, control/CRLF/Unicode line-separator characters, and invalid bare email addresses; protecting `SmtpConfig.password` with `field(repr=False)`).
- [x] Enforced `0600` regular non-symlink file checks (`O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `fstat`, `(mode & 0o077) == 0`) on loaded config files.
- [x] Added comprehensive offline unit tests in `tests/test_config.py`; verified with `pytest` and independent `reviewer` PASS (`9cd72ee`).

### M3: Multi-Provider IPv4 Detection & Strict Address Validation *(Completed)*
- [x] Implemented `HttpsEchoIpProvider` and `StaticIpProvider` in `src/ip_detector/detector.py` with sequential fallback, `socket.AF_INET`-only DNS/connect preserving TLS SNI and `ssl.create_default_context()` verification, isolated `OpenerDirector` without `ProxyHandler`, HTTP `3xx` redirect rejection, per-request timeout, `257`-byte bounded read (`> 256` rejected), and strict global IPv4 validation (excluding CGNAT `100.64.0.0/10`, private, loopback, link-local, multicast, reserved, unspecified, TEST-NET, IPv6, and HTML).
- [x] Implemented `validate_public_ipv4()` and `validate_mock_ipv4()` permitting RFC 5737 TEST-NET ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) in mock mode while keeping production global-only.
- [x] Added offline unit tests in `tests/test_detector.py` with zero real network calls; verified with `pytest` and independent `reviewer` PASS (`b2d038d`).

### M4: Atomic `0600` JSON State Persistence *(Completed)*
- [x] Implemented `JsonFileStateStore`, `ReadOnlyStateStore`, and `InMemoryStateStore` in `src/ip_detector/state.py` with `0700` parent directory creation/verification, `os.lstat()` + `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` + `os.fstat()` symlink/dangling-symlink rejection on load, atomic temp-file writes (`O_CREAT | O_EXCL | O_NOFOLLOW`, `fchmod(0o600)`, `fsync`, `os.replace`, temp cleanup), and strict JSON schema validation (`version == 1` rejecting `bool`, valid `IPv4Address`, ISO-8601 `updated_at`).
- [x] Added isolated `tmp_path` offline unit tests in `tests/test_state.py`; verified with `pytest` and independent `reviewer` PASS (`e12623b`).

### M5: Pluggable Notifiers — `DryRunNotifier` & Email/SMTP (`STARTTLS`/`SMTPS`) *(Completed)*
- [x] Implemented `DryRunNotifier` in `src/ip_detector/notifiers/dry_run.py` (recording events, pure 7-bit ASCII `[DRY-RUN]` output, zero network I/O) and `SmtpNotifier` in `src/ip_detector/notifiers/smtp.py` supporting `starttls` and `smtps` over verified TLS (`ssl.create_default_context()`), `config.timeout_seconds`, `with` context managers, no `set_debuglevel`, sanitized RFC-compliant `EmailMessage` initial vs. change templates, and full password scrubbing (`***REDACTED***`, `from None`) in `NotificationError`.
- [x] Added offline unit tests in `tests/test_notifiers.py` mocking `smtplib.SMTP` and `smtplib.SMTP_SSL`; verified with `pytest` (502 passed) and independent `reviewer` PASS (`4c780b9`).

### M6: Core Change-Detection & Retry Orchestration *(Completed)*
- [x] Implemented `IpMonitorService.run_once()` in `src/ip_detector/service.py` covering first run (`previous_ip is None` -> notify -> persist -> `CheckResult(changed=True, notified=True)`), unchanged IP (no notify -> no state overwrite -> `CheckResult(changed=False, notified=False)`), changed IP (notify -> persist -> `CheckResult(changed=True, notified=True)`), lookup failure (`IpDetectionError`, no notify, state preserved), state load failure (`StateError`), notification failure (`NotificationError`, state preserved for automatic retry), canonical UTC ISO-8601 timestamps, injectable call-time `hostname_fn`/`clock` hooks, and 7-bit ASCII `hostname` control-character sanitization.
- [x] Added 58 offline unit and collaborator-integration tests in `tests/test_service.py`; verified with `pytest` (560 passed) and independent `reviewer` PASS (`e302128`).

### M7: CLI Entrypoint, Safe Dry-Run Injection, Stream Separation & Exit Codes *(Completed)*
- [x] Implemented `src/ip_detector/cli.py`, `src/ip_detector/__main__.py`, and additive `warn_stream` support in `src/ip_detector/config.py`, wiring `--config`, `--dry-run`, `--mock-ip`, `--mock-prev-ip`, `allow_abbrev=False`, dry-run guards (Exit `2`), `SPEC.md §5.3` 6-row mode/dependency wiring (including zero-config Row 3 isolation, `os.lstat()` dangling-symlink rejection in Row 4, and non-mutating `backend = "dry_run"`), pure 7-bit ASCII `stdout`/`stderr` separation, and deterministic exit codes `0`–`6` with secret-safe Exit `1`.
- [x] Added 48 offline unit and subprocess integration tests in `tests/test_cli.py`; verified full `pytest` suite (608 passed) and `AGENTS.md` CLI `--dry-run` smoke command with zero real network calls or host modifications and independent `reviewer` PASS (`e2b18e2`).

### M8: Rootless `systemd --user` Deployment, Security Audit, Documentation & `v0.1.0` Finalization *(Completed)*
- [x] Finalized and validated `deploy/systemd/ip-detector.service`, `deploy/systemd/ip-detector.timer`, and `config.example.toml`, added deployment validation tests in `tests/test_deploy.py`, and authored end-user `README.md` (setup, `0600` config/`secrets.env`, `systemd --user` enablement without `PrivateTmp`/`network-online.target` pitfalls, `loginctl enable-linger`, SMTP port 587/465 notes, `--dry-run` testing, exit codes `0`–`6`).
- [x] Conducted an independent `auditor` pass across the entire codebase (zero IP/secret leakage, `0700`/`0600` permissions, `O_NOFOLLOW` symlink safety, `AF_INET` enforcement, dry-run isolation, `SPEC.md` compliance), consolidated shared validation helpers in `src/ip_detector/_validation.py`, and resolved all `P0`/`P1`/`P2` findings with regression tests.
- [x] Verified 100% offline test pass rate (`PYTHONPATH=src python3.12 -m pytest -v`: 658 passed) and CLI `--dry-run` smoke checks with host `~/.config/ip-detector` and `~/.local/state/ip-detector` untouched and independent `reviewer` PASS.

## 4. Finalized Architecture & Foundational Design Spec

### 4.1 Directory Structure
```text
ip_detector/
├── AGENTS.md
├── SPEC.md
├── README.md                          # Added in M8
├── config.example.toml                # Secret-free sample TOML config
├── .gitignore                         # Ignores real config.toml, state files, *.env, caches
├── deploy/
│   └── systemd/
│       ├── ip-detector.service        # Rootless systemd --user oneshot service template
│       └── ip-detector.timer          # Rootless systemd --user periodic timer template
├── src/
│   └── ip_detector/
│       ├── __init__.py                # Package version metadata
│       ├── __main__.py                # python3.12 -m ip_detector entrypoint
│       ├── _validation.py             # Shared internal validation & ASCII sanitization helpers
│       ├── exceptions.py              # IpDetectorError hierarchy (Exit 3-6 mapping)
│       ├── cli.py                     # CLI argument parsing, dry-run guards, exit codes
│       ├── config.py                  # TOML config loading, validation, 0600 checks
│       ├── detector.py                # IpProvider protocol, HttpsEchoIpProvider, StaticIpProvider
│       ├── state.py                   # StateStore protocol, JsonFileStateStore, ReadOnlyStateStore, InMemoryStateStore
│       ├── service.py                 # IpMonitorService change-detection & retry orchestration
│       └── notifiers/
│           ├── __init__.py
│           ├── base.py                # Notifier protocol & NotificationEvent model
│           ├── dry_run.py             # Safe local DryRunNotifier (zero network I/O)
│           └── smtp.py                # Email/SMTP STARTTLS/SMTPS notifier
└── tests/
    ├── test_skeleton.py               # Package smoke test
    ├── test_config.py                 # M2: Config parsing, validation & permission tests
    ├── test_detector.py               # M3: Multi-provider HTTPS fallback & IPv4 validation tests
    ├── test_state.py                  # M4: Atomic 0600 JSON state store tests
    ├── test_notifiers.py              # M5: DryRunNotifier & mocked SmtpNotifier tests
    ├── test_service.py                # M6: First-run, unchanged, changed, failure/retry tests
    ├── test_cli.py                    # M7: CLI flags, dry-run guards, streams & exit code tests
    └── test_deploy.py                 # M8: systemd --user unit & config.example.toml tests
```

### 4.2 Architecture, Exception Hierarchy & Host Safety Boundaries
- **Rootless Operation (No `sudo`):** The tool runs strictly under the user's own account via `systemd --user` timers and user-owned XDG paths (`~/.config/ip-detector/`, `~/.local/state/ip-detector/`). It MUST NEVER invoke `sudo` or modify host network interfaces, routing tables, or firewall rules.
- **Exception Hierarchy (`src/ip_detector/exceptions.py`):**
  - `IpDetectorError(Exception)` — base domain exception
  - `ConfigError(IpDetectorError)` — configuration parsing, validation, secret, or permission errors (Exit `3`)
  - `IpDetectionError(IpDetectorError)` — all configured providers failed or returned invalid/non-global IPv4 (Exit `4`)
  - `NotificationError(IpDetectorError)` — notifier delivery failure (Exit `5`)
  - `StateError(IpDetectorError)` — state read/write, permission, symlink, or corruption failure (Exit `6`)
- **Zero Accidental IP Exposure:**
  - Agents and automated tests MUST NEVER execute the program in live mode or transmit the real host's public IP address over the network.
  - All side-effecting boundaries are abstracted behind Python `Protocol` interfaces (`IpProvider`, `StateStore`, `Notifier`) so unit tests and `--dry-run` CLI runs are 100% offline and deterministic.
  - `--dry-run` (and `backend = "dry_run"`) MUST NEVER send real emails and MUST NEVER overwrite or create the real state file; when combined with `--mock-ip`, the tool MUST NEVER perform any outbound HTTPS requests.
- **Production vs. Dry-Run IP Validation Split:**
  - Production IP detection strictly requires globally routable IPv4 addresses (`IPv4Address.is_global == True`).
  - `--mock-ip` and `--mock-prev-ip` (permitted ONLY with `--dry-run`) additionally allow RFC 5737 documentation/TEST-NET IPv4 ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) so tests never need to embed real public IP addresses.

### 4.3 Configuration Schema, Secret Handling & Permission Rules
- **Format & Default Location:** TOML parsed with Python 3.12's standard `tomllib`; default path `~/.config/ip-detector/config.toml` (overridable via `--config`). Unknown top-level sections or unknown keys within any section MUST be strictly rejected with `ConfigError`.
- **Safe Config File Opening & Permissions:**
  - Any config file loaded (in both live mode and `--dry-run --config <path>`) MUST be opened with `os.open(path, os.O_RDONLY | os.O_NOFOLLOW)` and verified via `os.fstat(fd)` to be a regular file (`stat.S_ISREG`) with no group or world permissions (`(st.st_mode & 0o077) == 0`, i.e., `0600` or stricter). Symlinks, non-regular files, and looser permissions MUST fail with `ConfigError` (Exit `3`) instructing the user to fix permissions (`chmod 600 <path>`).
- **Schema Sections & Strict Type Validation:**
  - All integer/float fields MUST explicitly reject `bool` (`not isinstance(v, bool)`), and all floats MUST be finite (`math.isfinite(v)`).
  - `[detector]`:
    - `providers`: non-empty list of strings; each URL MUST use the `https` scheme with a non-empty hostname and no whitespace/control characters (default: `https://api.ipify.org`, `https://checkip.amazonaws.com`, `https://ipv4.icanhazip.com`).
    - `timeout_seconds`: finite `int`/`float` (not `bool`), `0.5 <= timeout_seconds <= 60.0` (default `5.0`).
  - `[state]`:
    - `path`: non-empty string (`~` expanded, no null/control characters; default `~/.local/state/ip-detector/state.json`).
  - `[notifier]`:
    - `backend`: `"smtp"` or `"dry_run"` (default `"smtp"`). Note: `backend = "dry_run"` uses `DryRunNotifier` and a non-mutating state store (`ReadOnlyStateStore`) so it never sends real emails or mutates `state.json`.
  - `[notifier.smtp]` (required when `backend == "smtp"`):
    - `host`: non-empty hostname/IP string without whitespace, `\r`, `\n`, `\x00`, or ASCII control characters (`<0x20`, `0x7f`).
    - `port`: `int` (not `bool`), `1 <= port <= 65535` (typically `587` for `starttls` or `465` for `smtps`).
    - `security`: `"starttls"` or `"smtps"` (plaintext unencrypted SMTP is NOT supported).
    - `timeout_seconds`: finite `int`/`float` (not `bool`), `0.5 <= timeout_seconds <= 60.0` (default `15.0`).
    - `username`: non-empty string without `\r`, `\n`, `\x00`, ASCII control chars (`<0x20`, `0x7f`), or Unicode line separators (`\u2028`, `\u2029`).
    - `password_env` / `password`: exactly one MUST be configured (setting both is rejected as ambiguous with `ConfigError`). `password_env` (recommended, e.g., `IP_DETECTOR_SMTP_PASSWORD`) resolves from `os.environ`. In live mode, the resolved password MUST be present, non-empty, and free of `\r`, `\n`, `\x00`. Under `--dry-run --config <path>`, if `password_env` is unset, `load_config(..., require_secrets=False)` logs a `[WARN]` to `stderr` and substitutes an empty placeholder without failing, while still validating all other SMTP fields.
    - `from_addr` and each entry in `to_addrs` (non-empty list): bare ASCII-only `local@domain` email address only — MUST reject non-ASCII chars, whitespace, `(`, `)`, `:`, `;`, `"`, `\`, commas `,`, angle brackets `<`/`>`, display names, `\r`, `\n`, `\x00`, ASCII control chars (`<0x20`, `0x7f`), and Unicode line separators (`\u2028`, `\u2029`), and require exactly one `@` with non-empty local part and a domain containing at least one `.` (no leading/trailing `.`). Apostrophe (`'`) remains permitted in `local` per RFC 5322 `atext`.
    - `subject_prefix`: optional single-line ASCII string (default `"[ip-detector]"`), rejecting non-ASCII chars, `\r`, `\n`, `\x00`, ASCII control chars, and `\u2028`/`\u2029`.
- **Credential Exposure Protection:**
  - `SmtpConfig.password` MUST be declared with `field(repr=False)` so default dataclass `repr()` never leaks passwords in tracebacks or debug logs.
  - SMTP passwords MUST NEVER appear in logs, error messages, tracebacks, or `--dry-run` output (always redacted as `***REDACTED***`).

### 4.4 Public IPv4 Detection & Validation
- **Sequential Fallback:** `HttpsEchoIpProvider` queries configured providers in order. On network error (`URLError`, `TimeoutError`, `OSError`), HTTP `3xx` redirect, non-`200` HTTP status, oversized body, or invalid/non-global IP payload, it logs a sanitized warning to `stderr` and tries the next provider.
- **IPv4-Only Transport & Redirect Safety:**
  - Enforce `socket.AF_INET`-only DNS resolution and TCP connection via a custom `urllib.request.HTTPSHandler` / `http.client.HTTPSConnection` subclass (resolving via `socket.getaddrinfo(..., socket.AF_INET, socket.SOCK_STREAM)` while preserving TLS SNI `server_hostname` and verified `ssl.create_default_context()`). This guarantees IPv4-only egress even on dual-stack hosts or if a user configures a dual-stack hostname.
  - Disable/reject all HTTP `3xx` redirects via a custom `urllib.request.HTTPRedirectHandler` raising an error on any redirect response (preventing downgrade to `http://`, redirect to IPv6, or captive-portal hijacking).
- **Strict Response Validation:**
  - Send `User-Agent: ip-detector/0.1.0`.
  - Read `257` bytes (`MAX_RESPONSE_BYTES + 1`, with `MAX_RESPONSE_BYTES = 256`) and immediately reject responses exceeding `256` bytes (never silently truncating).
  - Decode UTF-8 strictly and `.strip()`.
  - Parse via `ipaddress.IPv4Address` (explicitly rejecting IPv6 addresses, hostnames, HTML snippets, or multi-line responses).
  - Require `ip.is_global` and explicitly reject RFC 6598 CGNAT (`100.64.0.0/10`), private, loopback, link-local, multicast, reserved, and unspecified ranges.
- **All-Providers-Failed Behavior:** Raise `IpDetectionError` so `IpMonitorService` aborts without modifying state or triggering any notification (Exit `4`).

### 4.5 Atomic State Persistence & Failure/Retry Semantics
- **JSON Schema:**
  ```json
  {
    "version": 1,
    "last_ip": "203.0.113.10",
    "updated_at": "2026-12-21T05:00:00Z"
  }
  ```
- **Atomic `0700`/`0600` File I/O & Symlink Defense:**
  - **Parent directory:** If missing, create with `0700` permissions (rejecting any symlink target). If already existing, verify via `os.lstat()` that it is a real directory (not a symlink) and enforce `(st.st_mode & 0o077) == 0`, raising `StateError` with actionable `chmod 700` guidance if looser.
  - **On load:** Call `os.lstat(path)` first — return `None` **only** on `FileNotFoundError` (so a dangling symlink is caught and rejected rather than silently treated as a first run!). Reject symlinks and non-regular files, then open via `os.open(path, os.O_RDONLY | os.O_NOFOLLOW)` and verify `stat.S_ISREG(st.st_mode)` and `(st.st_mode & 0o077) == 0` via `os.fstat(fd)`. Parse JSON strictly: require a JSON object containing `version` (`type(version) is int and version == 1`, rejecting `bool`), `last_ip` (valid `IPv4Address` string), and `updated_at` (non-empty valid ISO-8601 timestamp string via `datetime.fromisoformat`). Malformed/corrupt state files MUST fail loudly with `StateError` (Exit `6`).
  - **On save:** Reject if `target_path` already exists as a symlink (`os.lstat()`). Create a temporary file in the **same directory** using `os.open(..., os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)`, enforce `os.fchmod(fd, 0o600)`, write UTF-8 JSON, `os.fsync(fd)`, close, and atomically replace via `os.replace(tmp_path, target_path)`. Clean up temp file in `finally` on any write failure.
- **State Update Ordering & Retry Semantics:**
  1. Fetch current IPv4 address (`provider.fetch_ip()`). If this fails (`IpDetectionError`), do **not** notify and do **not** touch state.
  2. Load previous state (`state_store.load()`).
  3. Compare `previous_ip` (may be `None` on first run) with `current_ip`:
     - **Unchanged (`previous_ip == current_ip`):** Do not notify and do not rewrite state. Return `CheckResult(previous_ip=previous_ip, current_ip=current_ip, changed=False, notified=False)`.
     - **First run (`previous_ip is None`) or Changed (`previous_ip != current_ip`):**
       1. Sanitize `socket.gethostname()` (strip/reject `\r`, `\n`, `\x00`, ASCII control chars `<0x20`/`0x7f`, and `\u2028`/`\u2029`; fallback to `"unknown-host"` if empty) and build `NotificationEvent` with UTC ISO-8601 `detected_at`.
       2. Call `notifier.notify(event)`. If this fails (`NotificationError`), propagate the error and do **not** update state — the next timer invocation will automatically retry delivery.
       3. Only after `notifier.notify(event)` succeeds, call `state_store.save(IpState(last_ip=current_ip, updated_at=detected_at))` and return `CheckResult(previous_ip=previous_ip, current_ip=current_ip, changed=True, notified=True)` (`changed=True` for both first run and IP change).

### 4.6 Notification Architecture & Email/SMTP Backend
- **Pluggable `Notifier` Interface:** Every backend implements `Notifier.notify(event: NotificationEvent) -> None`, enabling future notification channels without changing `IpMonitorService`.
- **`DryRunNotifier`:** Appends the `NotificationEvent` to `self.events` and prints a clear, 7-bit ASCII `[DRY-RUN]` summary (hostname, event type `INITIAL` vs. `CHANGED`, previous IP, current IP, timestamp) with zero network activity.
- **`SmtpNotifier`:**
  - Uses `config.timeout_seconds` and context managers (`with smtplib.SMTP(host, port, timeout=config.timeout_seconds) as client:` for `starttls`, followed by `ehlo()` -> `starttls(context=ssl_ctx)` -> `ehlo()` -> `login()`; or `with smtplib.SMTP_SSL(host, port, timeout=config.timeout_seconds, context=ssl_ctx) as client:` -> `login()` for `smtps`).
  - Always verifies TLS via `ssl.create_default_context()` and MUST NEVER call `set_debuglevel(...)`.
  - Constructs RFC-compliant emails via `email.message.EmailMessage` (`From`, `To`, `Subject`, plain-text body) using sanitized `hostname` and `subject_prefix`.
  - Distinguishes first-run vs. change in subject and body:
    - First run: `<subject_prefix> Initial public IPv4 detected on <hostname>`
    - IP changed: `<subject_prefix> Public IPv4 changed on <hostname>` (body includes hostname, previous IP, new IP, UTC timestamp).
  - Wraps SMTP/socket/auth errors in `NotificationError` after scrubbing `config.password` (if non-empty) from the exception message so credentials can never leak.

### 4.7 Rootless Scheduling & Deployment (`systemd --user`)
- Unit templates live in `deploy/systemd/ip-detector.service` and `deploy/systemd/ip-detector.timer`.
- Service hardening & EL9 rootless compatibility:
  - `Type=oneshot`, `UMask=0077`, `NoNewPrivileges=yes`, optional `EnvironmentFile=-%h/.config/ip-detector/secrets.env` (`0600`) for `IP_DETECTOR_SMTP_PASSWORD`.
  - **`PrivateTmp=yes` is intentionally omitted:** On EL9/hardened Linux hosts, unprivileged `systemd --user` managers commonly fail mount-namespace directives (`status=226/NAMESPACE`), and `ip-detector` never uses `/tmp` (atomic temp files live in `~/.local/state/ip-detector/`).
  - **`network-online.target` is intentionally omitted:** System-bus `network-online.target` does not reliably synchronize inside `systemd --user`'s separate unit namespace; early-boot transient network unavailability is handled safely via `OnBootSec=2min` plus Exit `4` non-mutating automatic retry on the next tick.
- Timer schedule: `OnBootSec=2min`, `OnUnitActiveSec=10min`, `RandomizedDelaySec=30s` (`OnBootSec=2min` handles post-boot catch-up; `Persistent=true` is omitted as ineffective with `OnUnitActiveSec=`).
- Headless persistence without `sudo`: user enables the timer with `systemctl --user enable --now ip-detector.timer` and enables lingering with `loginctl enable-linger "$USER"` so the timer continues running without an active login session.

---

## 5. Program Execution Stages, CLI Contract & Exit Codes

### 5.1 CLI Output, Encoding & Stream Separation Policy
- **Language & Encoding:** All CLI help text, status lines, warnings, and errors MUST be in **English** and **pure 7-bit ASCII** (`[OK]`, `[INFO]`, `[WARN]`, `[ERR]`, `[DRY-RUN]`, `->`) for reliable parsing in `journald` and `LC_ALL=C` environments.
- **Stream Separation:**
  - **`stdout`:** Concise execution result line(s) and `--dry-run` notification preview only.
  - **`stderr`:** Diagnostic warnings (e.g., individual provider fallback warnings, missing `password_env` warning in `--dry-run`), permission/configuration errors, and unexpected error messages.

### 5.2 CLI Flag Matrix

| Flag | Default | Permitted Modes | Notes |
| :--- | :--- | :--- | :--- |
| `--config <path>` | `~/.config/ip-detector/config.toml` | Live & `--dry-run` | Optional in `--dry-run` (see §5.3 matrix) |
| `--dry-run` | `False` | Safe test mode | Uses `DryRunNotifier` and non-mutating state store; never sends real emails or modifies real state file |
| `--mock-ip <ipv4>` | `None` | **`--dry-run` ONLY** | Injects current IPv4 (RFC 5737 TEST-NET permitted); specifying without `--dry-run` MUST fail with Exit `2` |
| `--mock-prev-ip <ipv4>` | `None` | **`--dry-run` ONLY** | Injects previous IPv4 in `InMemoryStateStore`; specifying without `--dry-run` MUST fail with Exit `2` |

### 5.3 Execution Pipeline & `--dry-run` Behavioral Matrix
1. **Parse & Guard:** Parse CLI flags; reject `--mock-ip` or `--mock-prev-ip` if `--dry-run` is not set (Exit `2`). Validate mock IPv4 syntax and allow global or RFC 5737 TEST-NET addresses (invalid IP -> Exit `2`).
2. **Mode & Dependency Wiring Matrix:**

| Mode Combination | Config Loading & Validation | `IpProvider` | `StateStore` | `Notifier` |
| :--- | :--- | :--- | :--- | :--- |
| **Live (`backend = "smtp"`)** | Load `--config` (or default `~/.config/ip-detector/config.toml`); strict `0600` & secret checks (Exit `3`) | `HttpsEchoIpProvider` | `JsonFileStateStore` | `SmtpNotifier` |
| **Live (`backend = "dry_run"`)** | Load `--config` (or default); strict `0600` check (Exit `3`); SMTP not required | `HttpsEchoIpProvider` | `ReadOnlyStateStore` *(never mutates disk)* | `DryRunNotifier` |
| **`--dry-run` + no `--config` + `--mock-ip`** *(zero-config offline)* | **Ignore** host `~/.config/...` and `~/.local/state/...`; use built-in defaults | `StaticIpProvider(mock_ip)` | `InMemoryStateStore(mock_prev_ip)` (`None` if omitted) | `DryRunNotifier` |
| **`--dry-run` + no `--config` + no `--mock-ip`** | Load default config if it exists (`require_secrets=False`, `0600` enforced), else use built-in defaults | `HttpsEchoIpProvider` | `InMemoryStateStore(mock_prev_ip)` if `--mock-prev-ip` set, else `ReadOnlyStateStore` | `DryRunNotifier` |
| **`--dry-run` + `--config <path>` + `--mock-ip`** | Load & validate `<path>` (`0600` enforced, `require_secrets=False` warns on unset `password_env`) | `StaticIpProvider(mock_ip)` | `InMemoryStateStore(mock_prev_ip)` if `--mock-prev-ip` set, else `ReadOnlyStateStore` | `DryRunNotifier` |
| **`--dry-run` + `--config <path>` + no `--mock-ip`** | Load & validate `<path>` (`0600` enforced, `require_secrets=False` warns on unset `password_env`) | `HttpsEchoIpProvider` | `InMemoryStateStore(mock_prev_ip)` if `--mock-prev-ip` set, else `ReadOnlyStateStore` | `DryRunNotifier` |

*(Note: During development, testing, and agent verification, ALWAYS use `--dry-run --mock-ip ...` so zero network requests occur.)*

3. **Execute `IpMonitorService.run_once()`:**
   - First run (`previous_ip is None`) -> notify (`INITIAL`) -> save state (no-op/in-memory in dry-run) -> Exit `0`.
   - Unchanged (`previous_ip == current_ip`) -> no notification -> no state write -> Exit `0`.
   - Changed (`previous_ip != current_ip`) -> notify (`CHANGED`) -> save state (no-op/in-memory in dry-run) -> Exit `0`.

### 5.4 Exit Code Specification
- **`0`**: Success (no change detected, notification delivered and state saved, or `--dry-run` completed cleanly).
- **`1`**: Unexpected runtime error.
- **`2`**: CLI usage or argument validation error (e.g., `--mock-ip`/`--mock-prev-ip` used without `--dry-run`, invalid mock IPv4 address).
- **`3`**: Configuration error (`ConfigError`: missing/invalid TOML, unknown keys, invalid field values, missing SMTP password env var in live mode, or symlink/insecure config file permissions).
- **`4`**: IP detection failure (`IpDetectionError`: all configured HTTPS providers failed or returned invalid/non-global responses; previous state preserved).
- **`5`**: Notification delivery failure (`NotificationError`: SMTP connection/TLS/auth/send error; previous state preserved for automatic retry on next run).
- **`6`**: State persistence error (`StateError`: corrupted state JSON, invalid schema/`version`/`updated_at`, symlink/dangling-symlink or insecure permissions on state file/parent dir, or atomic write failure).

---

## 6. Open Questions [Added by `planner` -> Promoted to Milestone After User Answer]
- *(Items to confirm or promote as needed before/during `v0.1.0` implementation:)*
  1. **Corrupt `state.json` policy:** Currently specified to fail loudly with Exit `6` rather than silently resetting and firing a spurious initial alert.
  2. **Timer interval default:** Currently `10min` (`OnUnitActiveSec=10min` + `RandomizedDelaySec=30s`) in `deploy/systemd/ip-detector.timer`.
  3. **Zero-config offline dry-run:** `--dry-run --mock-ip ...` without `--config` runs using built-in defaults (ignoring host `~/.config/...` and `~/.local/state/...`) so tests and agent verification work without creating a real `config.toml`.
  4. **Concurrent execution protection (`P3`):** Should `run_once()` acquire an advisory non-blocking `fcntl.flock` lock file in `~/.local/state/ip-detector/` to prevent duplicate notifications if a manual run overlaps a slow `systemd` timer run, or rely on single-instance timer execution?
  5. **CLI `--version` flag, unchanged dry-run test & `secrets.env` docs (`P3`):** Should we add a `--version` CLI flag (printing `ip-detector <version>`), an explicit `--mock-ip == --mock-prev-ip` unchanged dry-run test case in `M7`, and explicit `chmod 600 ~/.config/ip-detector/secrets.env` guidance in `M8` `README.md`?

## 7. Backlog / Future Ideas [Agents MAY Record Proposals Only; MUST NOT Implement Without Authorization]
- Independent IPv6 public address tracking alongside IPv4 (configurable `ipv4` / `ipv6` / `both`)
- Additional pluggable `Notifier` backends (Telegram Bot API, private Discord/Slack webhook, Pushover, authenticated self-hosted ntfy)
- Multi-provider quorum mode (require at least `N` of `M` echo providers to agree before triggering an alert)
- Notification rate-limiting / flap suppression (cooldown window if ISP flaps repeatedly)
- `--json` structured stdout output mode and optional `pyproject.toml` packaging (`ip-detector` console script)
