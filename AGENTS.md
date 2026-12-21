# ip detector & notify — AGENTS.md

## [Immutable Rules: Agents MUST NOT modify or delete this section]
1. **Project Goal:** Develop a tool that can detect current host's ip and notify the administrator if it's changed.
2. **Security & Safety Boundaries:**
   - Agents MUST NOT directly modify the real host's ip configuration, firewall, or network configuration using `sudo`.
   - ip MUST NOT be exposed to public network or sent to unauthorized users.
   - Agents MUST NOT directly run the implemented program and send the actual ip information to someone without user consent.
   - If feature verification / implementation tests are needed, agents MUST use the dry run command to prevent any accidental ip leakage.
3. **Testable Design:** All features MUST be written to support dry run test.
4. **AGENTS.md Update Policy:**
   - Agents MAY propose updates ONLY to the `[Project Status]` section below.
   - Updates MUST ONLY be proposed upon completion of a feature milestone and ONLY when a new tech stack decision, directory change, new verification command, or recurring pitfall (OS/firewall issue) arises.
   - One-off work logs or completed to-do lists MUST NOT be recorded here, and the total file length MUST be kept within 150 lines.
5. **Communication Language Policy:**
   - Agents MUST communicate with the user in the language used by the user. All code, comments, documentation, and commit messages MUST be written in English.
6. **Branch Isolation Policy:**
   - Agents MUST NOT directly modify, commit to, or push to the main / master branch. All modifications and changes MUST be performed exclusively on the branch active in the current conversation session.

---

## [Project Status: Agent proposes updates upon milestone completion]
- **Selected Tech Stack:**
  - **Runtime:** Python 3.12 (standard library only: `urllib.request`, `ipaddress`, `smtplib`, `tomllib`, `json`, `argparse`)
  - **Testing:** `pytest` (`python3.12 -m pytest`)
  - **IP Detection:** IPv4-only multi-provider HTTPS echo with sequential fallback and strict global IPv4 validation
  - **Notification:** Pluggable `Notifier` interface with Email/SMTP (`STARTTLS`/`SMTPS`) as primary channel and `DryRunNotifier` for safe testing
  - **Scheduling & State:** Rootless `systemd --user` timer + oneshot service (no `sudo`); atomic JSON state file (`0600`) under `~/.local/state/ip-detector/`
- **Core Directory Structure:**
  - `src/ip_detector/` — core package (`_validation.py`, `exceptions.py`, `cli.py`, `config.py`, `detector.py`, `state.py`, `service.py`, `notifiers/`)
  - `tests/` — offline `pytest` unit, deployment (`test_deploy.py`), and CLI `--dry-run` tests
  - `deploy/systemd/` — rootless `systemd --user` unit templates (`ip-detector.service`, `ip-detector.timer`)
  - `config.example.toml` — sample TOML configuration without secrets (real config and state files are gitignored)
  - `README.md` — end-user setup, rootless `systemd --user` deployment, `--dry-run`, and exit-code guide
- **Verification / Test Command:**
  - Offline test suite: `PYTHONPATH=src python3.12 -m pytest -v`
  - Offline CLI dry-run: `PYTHONPATH=src python3.12 -m ip_detector --dry-run --mock-ip 203.0.113.10 --mock-prev-ip 198.51.100.5`
- **Known Caveats / Design Decisions:**
  - **IPv4-only scope:** Use IPv4-specific HTTPS endpoints to avoid dual-stack/Happy Eyeballs false-positive alerts.
  - **First-run behavior:** Send an initial notification on the very first run (no existing state file), persisting state only after notification succeeds.
  - **Failure & retry semantics:** Transient IP lookup failures must not overwrite state or trigger alerts; failed notifications keep the previous IP so the next timer run retries automatically.
  - **Rootless operation & SMTP:** Runs without `sudo` via `systemd --user` (user should enable linger via `loginctl enable-linger` for headless persistence); omit `PrivateTmp=yes` (prevents `status=226/NAMESPACE` on EL9) and `network-online.target` (unreliable on user bus); use SMTP port 587 (`STARTTLS`) or 465 (`SMTPS`) since residential ISPs often block port 25; enforce `0600` permissions on config, `secrets.env`, and state files.
  - **Dry-run mock IPs:** `--mock-ip` explicitly allows RFC 5737 TEST-NET IPv4 addresses (which Python's `ipaddress.is_global` marks `False`), while normal mode strictly requires globally routable IPv4 addresses.
