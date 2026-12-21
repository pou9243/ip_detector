# ip-detector

A lightweight, rootless CLI tool for Linux home servers on residential dynamic-IP connections that periodically detects changes to the host's public IPv4 address and notifies the administrator via Email/SMTP.

## Key Features

- **Zero runtime dependencies:** Uses Python 3.12 standard library only (`urllib.request`, `ipaddress`, `smtplib`, `tomllib`, `json`, `argparse`, `email`, `ssl`).
- **Rootless operation (no `sudo`):** Runs under your regular user account with `systemd --user` timers and XDG user directories (`~/.config/ip-detector/`, `~/.local/state/ip-detector/`). Never modifies host network or firewall settings.
- **IPv4-only multi-provider fallback:** Queries HTTPS echo providers sequentially over `AF_INET` with verified TLS, rejects HTTP `3xx` redirects, caps response size at 256 bytes, and accepts only globally routable IPv4 addresses (rejecting CGNAT `100.64.0.0/10`, private, loopback, link-local, and IPv6 addresses).
- **Safe notification & retry semantics:** Sends an initial alert on first run and whenever the public IPv4 address changes. Transient IP lookup failures (Exit `4`) and SMTP delivery failures (Exit `5`) leave the saved state untouched so the next timer run retries automatically.
- **Atomic `0600` state persistence:** Stores the last known IPv4 address in a `0600` JSON file inside a `0700` directory using atomic temp-file writes (`fsync` + `os.replace`) and `O_NOFOLLOW` symlink checks.
- **Offline dry-run support:** Built-in `--dry-run`, `--mock-ip`, and `--mock-prev-ip` flags let you test every state transition without outbound network requests, real emails, or disk writes.

## Requirements

- Linux host with **Python 3.12** (`/usr/bin/python3.12`)
- **systemd user manager** (`systemd --user`) for periodic scheduling (optional; can also be invoked manually)
- **pytest** (`python3.12 -m pytest`) for running the offline test suite (development/testing only)

## Quick Start & Dry-Run Testing

You can verify the tool immediately without creating a config file, touching host state, or making any network requests. When `--dry-run` is combined with `--mock-ip` and no `--config` flag, `ip-detector` ignores `~/.config/ip-detector/` and `~/.local/state/ip-detector/` completely and accepts RFC 5737 TEST-NET addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`):

```bash
# 1. Simulate a public IPv4 change
PYTHONPATH=src python3.12 -m ip_detector \
  --dry-run --mock-ip 203.0.113.10 --mock-prev-ip 198.51.100.5
```

Example output:

```text
[DRY-RUN] CHANGED host=my-server ip=198.51.100.5 -> 203.0.113.10 at=2026-12-21T13:38:05Z
[OK] Public IPv4 changed: 198.51.100.5 -> 203.0.113.10 (mode=dry-run)
```

Other offline dry-run scenarios:

```bash
# 2. Simulate first run (no previous state)
PYTHONPATH=src python3.12 -m ip_detector --dry-run --mock-ip 203.0.113.10

# 3. Simulate unchanged IPv4 (no notification emitted)
PYTHONPATH=src python3.12 -m ip_detector \
  --dry-run --mock-ip 203.0.113.10 --mock-prev-ip 203.0.113.10

# 4. Validate a real 0600 config.toml offline (warns on stderr if password_env is unset)
PYTHONPATH=src python3.12 -m ip_detector \
  --dry-run --config ~/.config/ip-detector/config.toml \
  --mock-ip 203.0.113.10 --mock-prev-ip 198.51.100.5
```

> **Note:** `--mock-ip` and `--mock-prev-ip` are rejected with Exit `2` unless `--dry-run` is set.

## Configuration (`config.toml` & `secrets.env`)

Create the user configuration directory and copy the sample configuration with strict `0600` permissions:

```bash
mkdir -p -m 700 ~/.config/ip-detector
cp config.example.toml ~/.config/ip-detector/config.toml
chmod 600 ~/.config/ip-detector/config.toml
```

Store your SMTP password in a separate `0600` environment file (recommended over putting a literal `password` inside `config.toml`):

```bash
cat <<'EOF' > ~/.config/ip-detector/secrets.env
IP_DETECTOR_SMTP_PASSWORD=your-app-password-here
EOF
chmod 600 ~/.config/ip-detector/secrets.env
```

> **Note (`systemd.exec(5)` `EnvironmentFile=` quoting):** If your SMTP password contains spaces, `#`, `;`, quotes, or backslashes, wrap the value in double quotes (`"..."`) and escape literal `\` as `\\` and `"` as `\"` inside `secrets.env`.

Edit `~/.config/ip-detector/config.toml` with your SMTP settings. Unknown sections or keys are strictly rejected with Exit `3`.

### Configuration Reference

| Section | Key | Default | Notes |
| :--- | :--- | :--- | :--- |
| `[detector]` | `providers` | `api.ipify.org`, `checkip.amazonaws.com`, `ipv4.icanhazip.com` | Non-empty list of `https://` URLs queried sequentially |
| `[detector]` | `timeout_seconds` | `5.0` | Per-request timeout in seconds (`0.5` to `60.0`) |
| `[state]` | `path` | `~/.local/state/ip-detector/state.json` | Atomic JSON state file (`0700` parent dir, `0600` file enforced) |
| `[notifier]` | `backend` | `"smtp"` | `"smtp"` or `"dry_run"` (`"dry_run"` never sends emails or mutates state) |
| `[notifier.smtp]` | `host` | *(required for `smtp`)* | SMTP server hostname or IP |
| `[notifier.smtp]` | `port` | *(required for `smtp`)* | `1`–`65535` (typically `587` for `starttls`, `465` for `smtps`) |
| `[notifier.smtp]` | `security` | *(required for `smtp`)* | `"starttls"` or `"smtps"` (plaintext SMTP is not supported) |
| `[notifier.smtp]` | `timeout_seconds` | `15.0` | SMTP connection/operation timeout (`0.5` to `60.0`) |
| `[notifier.smtp]` | `username` | *(required for `smtp`)* | SMTP authentication username |
| `[notifier.smtp]` | `password_env` / `password` | *(exactly one required)* | Set `password_env` (recommended, e.g., `"IP_DETECTOR_SMTP_PASSWORD"`) **or** literal `password`, never both |
| `[notifier.smtp]` | `from_addr` | *(required for `smtp`)* | Bare `local@domain` email address (no display names or `<...>`) |
| `[notifier.smtp]` | `to_addrs` | *(required for `smtp`)* | Non-empty list of bare `local@domain` email addresses |
| `[notifier.smtp]` | `subject_prefix` | `"[ip-detector]"` | Single-line prefix prepended to email subjects |

### SMTP Port & Security Notes

- Use **port `587` with `security = "starttls"`** or **port `465` with `security = "smtps"`**. Residential ISPs frequently block outbound port `25`, and unencrypted SMTP is intentionally unsupported.
- TLS certificates are always verified via Python's `ssl.create_default_context()`.
- Prefer an application-specific password stored in `~/.config/ip-detector/secrets.env` (`chmod 600`) and referenced via `password_env = "IP_DETECTOR_SMTP_PASSWORD"`.
- Both `config.toml` and `state.json` must be regular files (not symlinks) with no group/world permissions (`0600` or stricter). Looser permissions fail loudly with Exit `3` (`config.toml`) or Exit `6` (`state.json`).

## Rootless Deployment (`systemd --user`)

Unit templates are provided in [deploy/systemd/ip-detector.service](deploy/systemd/ip-detector.service) and [deploy/systemd/ip-detector.timer](deploy/systemd/ip-detector.timer).

1. **Install the user units:**

   ```bash
   mkdir -p ~/.config/systemd/user
   cp deploy/systemd/ip-detector.service deploy/systemd/ip-detector.timer ~/.config/systemd/user/
   ```

2. **Adjust checkout and Python paths if needed:**

   Edit `~/.config/systemd/user/ip-detector.service` so `Environment=PYTHONPATH=...` points to your local `ip_detector/src` directory (template default: `%h/ip_detector/src`) and `ExecStart=` points to your `python3.12` binary (template default: `/usr/bin/python3.12`).

3. **Reload systemd and enable the timer (not the service directly):**

   ```bash
   systemctl --user daemon-reload
   systemctl --user enable --now ip-detector.timer
   ```

   > `ip-detector.service` intentionally omits an `[Install]` section because it is a timer-activated `Type=oneshot` unit.

4. **Enable lingering for headless servers (no `sudo` required):**

   Without lingering, `systemd --user` stops when you log out. Enable lingering so the timer continues running across reboots without an active login session:

   ```bash
   loginctl enable-linger "$USER"
   ```

5. **Inspect schedule and logs:**

   ```bash
   systemctl --user list-timers ip-detector.timer
   journalctl --user -u ip-detector.service -n 50 --no-pager
   ```

### Timer Schedule & EL9 / Rootless Pitfalls

- **Default schedule:** Runs `2min` after boot (`OnBootSec=2min`) and every `10min` thereafter (`OnUnitActiveSec=10min`) with up to `30s` jitter (`RandomizedDelaySec=30s`). `OnBootSec=2min` handles post-boot catch-up (`Persistent=true` is omitted because it has no effect with monotonic `OnUnitActiveSec=` timers).
- **Why `PrivateTmp=yes` is omitted:** On EL9 and hardened Linux hosts, mount-namespace directives such as `PrivateTmp=yes` frequently fail with `status=226/NAMESPACE` under unprivileged `systemd --user` managers. `ip-detector` never uses `/tmp` (atomic state temp files are created inside `~/.local/state/ip-detector/`).
- **Why `network-online.target` is omitted:** The system-bus `network-online.target` unit does not reliably synchronize inside `systemd --user`'s separate unit namespace. Early-boot network unavailability is handled safely by `OnBootSec=2min` combined with non-mutating Exit `4` automatic retry on the next timer tick.

## CLI Reference & Exit Codes

```text
usage: ip-detector [-h] [--config PATH] [--dry-run] [--mock-ip IPV4]
                   [--mock-prev-ip IPV4]
```

| Flag | Default | Permitted Modes | Description |
| :--- | :--- | :--- | :--- |
| `--config PATH` | `~/.config/ip-detector/config.toml` | Live & `--dry-run` | Path to TOML configuration file (optional in `--dry-run`) |
| `--dry-run` | `False` | Safe test mode | Uses `DryRunNotifier` and non-mutating state; never sends real emails or modifies `state.json` |
| `--mock-ip IPV4` | `None` | `--dry-run` only | Injects current IPv4 address (RFC 5737 TEST-NET allowed); skips all outbound HTTPS requests |
| `--mock-prev-ip IPV4` | `None` | `--dry-run` only | Injects previous IPv4 address in memory |

### Stream Separation & Encoding

- All CLI output is English and pure 7-bit ASCII (`[OK]`, `[INFO]`, `[WARN]`, `[ERR]`, `[DRY-RUN]`, `->`) for clean `journald` and `LC_ALL=C` parsing.
- **`stdout`:** Execution result line(s) and `--dry-run` notification preview.
- **`stderr`:** Provider fallback warnings, missing `password_env` warnings in `--dry-run`, and error diagnostics.

### Exit Codes

| Code | Meaning | State File Impact |
| :--- | :--- | :--- |
| `0` | Success (no change, notification delivered & state saved, or `--dry-run` completed) | Updated only on live initial/changed run after notification succeeds |
| `1` | Unexpected runtime error | Unchanged |
| `2` | CLI usage or argument validation error (e.g., `--mock-ip` without `--dry-run`, invalid IPv4) | Unchanged |
| `3` | Configuration error (`ConfigError`: missing/invalid TOML, unknown keys, invalid field values or state path, missing password env in live mode, non-owner uid, symlink, or insecure file permissions) | Unchanged |
| `4` | IP detection failure (`IpDetectionError`: all HTTPS providers failed or returned invalid/non-global IPv4) | Unchanged (retried on next timer run) |
| `5` | Notification delivery failure (`NotificationError`: SMTP connection, TLS, auth, or send error) | Unchanged (retried on next timer run) |
| `6` | State persistence error (`StateError`: corrupt JSON, invalid schema, symlink/dangling symlink, insecure permissions, or write failure) | Unchanged |

## Security & Safety Design

- **Permission & symlink hardening:** Config and state files are opened with `O_NOFOLLOW` and verified with `fstat` to be regular files with `(mode & 0o077) == 0` (`0600` or stricter). The state parent directory is created/verified as a real directory with `0700` permissions. Dangling symlinks on `state.json` are caught via `lstat()` and rejected with Exit `6`.
- **Network safety:** `HttpsEchoIpProvider` forces `socket.AF_INET` DNS/TCP connections with verified TLS and SNI, disables environment proxy handlers, rejects HTTP `3xx` redirects, and rejects responses larger than 256 bytes.
- **Credential protection:** `SmtpConfig.password` is excluded from dataclass `repr()`, SMTP debug output is never enabled, password values are scrubbed as `***REDACTED***` in `NotificationError` messages, and unexpected Exit `1` errors omit raw exception messages.

## Development & Offline Verification

Run the full offline unit and CLI integration test suite (zero real network calls, zero host modifications):

```bash
PYTHONPATH=src python3.12 -m pytest -v
```

Run the CLI dry-run smoke check and validate the systemd unit templates:

```bash
PYTHONPATH=src python3.12 -m ip_detector --dry-run --mock-ip 203.0.113.10 --mock-prev-ip 198.51.100.5
systemd-analyze verify deploy/systemd/ip-detector.service deploy/systemd/ip-detector.timer
```

### Repository Layout

```text
ip_detector/
├── README.md                          # End-user setup and operations guide
├── SPEC.md                            # Project architecture & milestone specification
├── config.example.toml                # Secret-free sample TOML configuration
├── deploy/systemd/
│   ├── ip-detector.service            # Rootless systemd --user oneshot service template
│   └── ip-detector.timer              # Rootless systemd --user periodic timer template
├── src/ip_detector/                   # Core Python 3.12 package (stdlib only)
└── tests/                             # Offline pytest suite
```
