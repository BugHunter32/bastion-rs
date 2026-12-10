# Project Overview: Bastion-RS

## What We Are Building

**Bastion-RS** is an open-source, rule-driven Linux server auditing and hardening CLI tool written in **Rust**.

Its goal is to let sysadmins, developers, and homelab operators audit a Linux machine for common security misconfigurations and safely apply fixes in seconds—without manually editing system config files or writing custom hardening scripts from scratch.

Instead of hardcoding security checks in Rust, Bastion-RS separates the **execution engine** (Rust) from the **security rules** (YAML). This makes the tool fast, safe to run repeatedly, and easy for the broader community to extend without needing to know Rust.

---

## Core Design Principles

1. **Idempotent**
   Running `bastion apply` once or ten times produces the exact same system state. It must never duplicate lines in configuration files or corrupt existing settings.
2. **Fail-Safe (Backup & Rollback)**
   Before modifying any system file (such as `/etc/ssh/sshd_config`), Bastion-RS creates a timestamped backup under `/var/backups/bastion/`. If a change breaks something, users can revert via `bastion rollback`.
3. **Data-Driven & Community-Friendly**
   Hardening rules live as declarative YAML files in a `rules/` directory. Anyone familiar with Linux administration can contribute a new rule via a pull request without writing Rust code.

---

## How It Works

### 1. CLI Commands
Bastion-RS exposes three core commands built with `clap`:

| Command | Privilege Required | Purpose |
| :--- | :--- | :--- |
| `bastion audit` | Read-only | Loads all YAML rules, runs each rule's check against the system, tallies a pass/fail score, and renders a color-coded scorecard table. |
| `bastion apply` | Root (`sudo`) | Verifies root privileges, backs up target files with timestamps, applies the remediation steps defined in failing rules, and restarts affected services (e.g., `systemctl restart ssh`). |
| `bastion rollback` | Root (`sudo`) | Restores backed-up configuration files to undo changes if something breaks. |

### 2. YAML Rule Engine
Each rule in `rules/` defines:
- **Metadata**: `id`, `name`, `description`, `category`, `os_targets` (e.g., Ubuntu, Debian), and `severity` (e.g., Critical).
- **`check`**: How to detect whether the system is vulnerable (e.g., checking if `/etc/ssh/sshd_config` contains `PermitRootLogin yes`).
- **`apply`**: How to remediate the issue (e.g., replacing `PermitRootLogin yes` with `PermitRootLogin no` and restarting the `ssh` service).

The Rust engine deserializes these YAML files into strongly typed structs (`Rule`, `CheckAction`, `ApplyAction`) and executes them against the host OS.

---

## Tech Stack (Rust / Cargo)

| Crate | Purpose |
| :--- | :--- |
| `clap` | CLI argument and subcommand parsing (`audit`, `apply`, `rollback`) |
| `serde` & `serde_yaml` | Deserializing YAML rule files into Rust structs |
| `colored` | Color-coded terminal output (green for pass, red for fail) |
| `comfy-table` | Formatted audit scorecard tables |
| `sysinfo` | Detecting the host Linux distribution (Ubuntu, Debian, CentOS, etc.) |
| `anyhow` | Clean, ergonomic error handling |
| `chrono` | Generating timestamps for configuration backups |

---

## MVP Scope (First 5 Base Rules)

To be immediately useful on day one, the initial release targets five foundational Linux hardening areas:

1. **SSH Security** — Disable root login and password authentication (enforce SSH keys).
2. **Firewall (`ufw`)** — Ensure `ufw` is installed, enabled, and restricts open ports to 22, 80, and 443.
3. **Fail2Ban** — Install and configure `fail2ban` to block IPs after 5 consecutive failed SSH login attempts.
4. **Shared Memory** — Secure `/run/shm` in `/etc/fstab` to mitigate memory-based malware execution.
5. **Sysctl Network Protections** — Harden `/etc/sysctl.conf` against IP spoofing and SYN flood attacks.

---

## Future Roadmap

Once the core engine and MVP rules are stable, the project can expand into:
- **Custom Profiles**: Targeted rule sets such as `bastion apply --profile webserver` or `--profile database`.
- **Docker Integration**: Auditing running containers for security issues (e.g., containers running as `root`).
- **Daemon / Cron Mode**: A `bastion daemon` background mode that detects configuration drift and alerts the user if a security setting is reverted.
- **Broader OS & Community Rule Support**: Expanding `sysinfo` OS support (e.g., Arch Linux) and welcoming community-contributed YAML rules (Nginx hardening, disabling unused IPv6, etc.).
