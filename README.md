# 🛡️ Bastion-RS

**Secure and manage your Linux server from a single Rust binary.**

Bastion-RS is an idempotent, YAML rule-driven Linux server auditing, hardening, user/group management, dual-pane file transfer, and release-drop console built in Rust.

## Features

- **Idempotent Hardening Engine (`bastion audit` / `bastion apply` / `bastion rollback`)**
  - Data-driven YAML rules in `rules/` (SSH hardening, `ufw` firewall, `fail2ban`, `/run/shm`, `sysctl` SYN flood & IP spoofing protections).
  - Automatic timestamped backups + JSON manifest under `/var/backups/bastion/` with instant rollback.
  - Built-in `--dry-run` preview and OS detection (`sysinfo`).
- **Embedded Web Security Console (`bastion ui`)**
  - **Audit & Harden**: Live security score, per-rule dry-run & apply.
  - **Rule Builder**: Create, validate, inspect, and delete custom YAML hardening rules directly from the browser.
  - **Users, Groups & Scoped Sudo**: Manage Linux users, groups, `sudo` rights (with anti-lockout protection), `visudo -cf`-validated command-scoped `/etc/sudoers.d/` policies, full SSH `authorized_keys`, and a `SUDO_USER`-aware UI access allowlist (`/etc/bastion/allowed_users`).
  - **User File & Folder Access Explorer**: Browse server directories as any Linux user to inspect exact effective POSIX read/write/execute rights and update ownership/modes or per-user ACLs (`setfacl`).
  - **Ports & IP Firewall Manager**: Inspect live listening ports (`ss -tulnp`) and manage per-IP/CIDR UFW allow/deny/limit rules.
  - **Dual-Pane File Transfer (FTP)**: Local-to-server file & folder uploads (up to 512 MB), downloads, folder creation, and deletion.
  - **Shareable Release Drops**: Generate expiring, folder-scoped upload links (`/drop/<token>`) for developers/vendors with a DevOps confirmation queue and Slack/Discord webhook alerts.
  - **Health, Logs & Services**: Live CPU/RAM/Disk metrics, pending APT updates, `systemd` service control, SSH journal logs, and Fail2Ban/UFW IP banning.
  - **Docker, Nginx & SSL**: Auto-detected Docker container/image manager & security audit, plus Nginx reverse-proxy routes and SSL certificate expiry viewer.
  - **24/7 Daemon**: `sudo bastion install-service --port 9443` installs a persistent `systemd` service.

## Quick Start

```bash
# Build release binary
cargo build --release

# Read-only security audit
./target/release/bastion audit

# Preview fixes without changing files
./target/release/bastion apply --dry-run

# Apply hardening rules (requires root)
sudo ./target/release/bastion apply

# Roll back changes
sudo ./target/release/bastion rollback --list
sudo ./target/release/bastion rollback --latest

# Launch the embedded Web Console (localhost-only by default)
sudo ./target/release/bastion ui --port 9443
```

## Remote Server Access (Recommended)

Tunnel the Web Console securely over SSH:
```bash
ssh -t -L 9443:127.0.0.1:9443 <user>@<server> 'sudo bastion --rules-dir /opt/bastion/rules ui --port 9443'
```
Open `http://127.0.0.1:9443/` and enter the access token printed in the terminal.

## Testing

```bash
cargo test
```
