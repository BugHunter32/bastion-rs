# 🛡️ Bastion-RS

**Secure, harden, deploy, and manage Linux servers from a single static Rust binary.**

Bastion-RS is an all-in-one Linux server auditing, hardening, infrastructure operations, and deployment console built in Rust. It ships as a single self-contained executable with an embedded **ISO 9241 / WCAG 2.1 AA Web Console** featuring Dark/Light themes, a `Ctrl+K` Quick Jump Command Palette, automatic backups with rollback, and zero external runtime dependencies.

---

## Screenshots

### Security Posture & Compliance Audit (Emerald Dark Mode)
![Bastion-RS Dashboard — Dark Mode](docs/screenshots/dashboard-dark.png)

### Light Mode (Slate + Indigo)
![Bastion-RS Dashboard — Light Mode](docs/screenshots/dashboard-light.png)

### Cilium Tetragon eBPF Runtime Security
![Bastion-RS — Tetragon eBPF](docs/screenshots/ebpf-tetragon.png)

### Ports & UFW Firewall Manager
![Bastion-RS — Ports & Firewall](docs/screenshots/ports-firewall.png)

### One-Click Spring Boot JAR + PM2 Deployer (Auto-JDK)
![Bastion-RS — Spring Boot JAR Deployer](docs/screenshots/spring-boot.png)

### Local AI DevOps Assistant (Ollama — RAM-Aware & On/Off Toggle)
![Bastion-RS — Local AI DevOps Assistant](docs/screenshots/ai-assistant.png)

---

## Features

### 🔒 Security
- **Audit & Harden (`bastion audit` / `bastion apply` / `bastion rollback`)**: Data-driven YAML rule engine (`rules/`) covering SSH hardening, UFW firewall, Fail2Ban, `/run/shm`, and `sysctl` SYN flood / IP spoofing protections, with live security scoring, `--dry-run` previews, OS detection, and instant rollback from `/var/backups/bastion/`.
- **Hardening Rules Builder**: Create, validate, inspect, and delete custom YAML hardening rules directly from the Web Console.
- **Ports & UFW Firewall**: Inspect live listening sockets (`ss -tulnp`) and manage per-IP/CIDR UFW `allow`, `deny`, and `limit` rules.
- **Interactive Fail2Ban & SSH Intrusion Control**: Real-time offender aggregation across jails and auth logs, one-click **Ban IP** / **Unban IP** across Fail2Ban and UFW, and a persistent **Trusted IP Whitelist** (`trusted_ips.json` + `/etc/fail2ban/jail.d/95-bastion-whitelist.local`).
- **File Integrity Monitoring (FIM) & SSH Login Alerts**: Pure-Rust FIPS-180-4 SHA-256 baseline tracking for critical system files (`/etc/ssh/sshd_config`, `passwd`, `group`, `shadow`, `sudoers*`, `authorized_keys`, `allowed_users`, `crontab`, and custom paths) paired with an SSH accepted-login watcher firing deduplicated **Slack / Discord / Telegram** webhook alerts.
- **One-Click WireGuard VPN (`wg0`)**: Bootstrap a WireGuard interface with `qrencode`, generate Split-Tunnel or Full-Tunnel client profiles with downloadable `.conf` files and inline SVG QR codes, view live peer RX/TX counters, revoke peers, and enable guarded `wg0`-only SSH (`22`) & Bastion (`9443`) UFW lockdown.

### 👥 Identity & Access
- **Users & Sudo Management**: Manage Linux users, groups, password resets, `NOPASSWD` toggles, `visudo -cf`-validated command-scoped `/etc/sudoers.d/` policies, full SSH `authorized_keys`, and a `SUDO_USER`-aware UI allowlist (`/etc/bastion/allowed_users`) with anti-lockout protection.
- **Folder Permissions Explorer**: Browse server directories as any Linux user to inspect effective POSIX `rwx` permissions and modify ownership, chmod modes, or per-user ACLs (`setfacl`).

### 🌐 Web & Deployments
- **DigitalOcean Domain Deployment Manager (`🌊 DigitalOcean Domain Deployment Manager`)**: One-click Nginx + Certbot installation, static `dist/` or reverse-proxy virtual host creation, SPA fallback routing, raw Nginx config viewer/editor, safe `nginx -t` + reload controls, DigitalOcean DNS API sync/dedupe, **Wipe Saved DO Token**, and **Zero-Token Self-Hosted Wildcard SSL (`NS` Delegation)** using Bastion's built-in RFC-1035 + EDNS0 + DNS `0x20` UDP/TCP port-53 ACME DNS-01 responder (`bastion acme-hook`).
- **GoDaddy Deployment Manager (`🌍 GoDaddy Deployment Manager`)**: Dedicated GoDaddy console with **Sites & SSL**, **Deploy Site / dist**, **Wildcard DNS & SSL** (Zero-Token GoDaddy `NS` delegation + built-in GoDaddy DNS-01 hooks), and **Account Domains & DNS**. Supports modern Personal Access Tokens (`gd_pat_...`) and legacy `KEY:SECRET` (`0600` `/etc/letsencrypt/secrets/godaddy.ini`), live domain discovery, full zone DNS CRUD (`A`, `AAAA`, `CNAME`, `TXT`, `NS`, `MX`), and one-click/auto token wiping.
- **Cloud vs. Local / Offline Server Mode (`--mode auto|cloud|local`) & Local LAN SSL Manager (`🏢 Local LAN & Offline SSL`)**: Auto-detects Cloud VPS vs. On-Prem/LAN hardware, public vs. private RFC-1918 IPs, and online vs. air-gapped connectivity, with a live topbar mode switcher, an **Environment Analyzer** (exposed DB/control-plane checks + Cloud vs. Local feature matrix), a **Built-in 10-Year Local Root CA** + offline SAN HTTPS certificate generator (`.lan` hostnames & LAN IPv4s + downloadable `.crt`), one-click offline Local LAN Nginx deployment, 1-click UFW LAN subnet allowlisting, and an offline `.deb` package installer (`dpkg -i`).
- **Systemd App Runner & `.env` Secrets Manager**: Create and manage custom `bastion-app-<name>.service` units for Node.js, Python, Go, or Rust backends with `0600` `.env` secret editing (`/etc/bastion/apps/<name>.env`), live PID/RAM telemetry, journal logs, and one-click Nginx reverse-proxy + SSL wiring.
- **PM2 Manager**: One-click Node.js, npm, and PM2 installation, per-user daemon switching, fork or cluster process launching, reload/restart/stop/delete/save actions, `--nostream` log viewer, and systemd boot persistence.
- **Dual-Pane File Transfer (FTP)**: Browser-to-server file and directory uploads, downloads, folder creation, and deletion.
- **Shareable Release Drops**: Generate expiring, directory-scoped upload links (`/drop/<token>`) for developers and vendors with a confirmation queue and webhook notifications.

### 🖥️ System & Runtime
- **Health, Updates & Logs**: Real-time CPU, RAM, and disk metrics, pending APT security updates and unattended-upgrades setup, systemd service management + `journalctl` logs, and Cron job management.
- **Live Process Explorer (`htop` in UI)**: Sortable live process list with CPU/RAM metrics, listening port/PID correlation (`ss -tulnpH`), and guarded `SIGTERM` / `SIGKILL` controls.
- **Always-Visible Docker Manager**: One-click Docker Engine installation, container lifecycle management, custom container launcher, container security audit, log viewer, image list, and prune utilities.
- **Always-Visible Databases Manager**: One-click installation for **PostgreSQL**, **MariaDB**, and **Redis**, DB + User + Password provisioning wizard with ready-to-use connection URLs, compressed `.gz` snapshot backup/restore, and scheduled nightly backups with automatic retention cleanup.
- **Compliance & Activity**: Export Audit & Compliance Reports in **PDF/HTML**, **CSV**, or **JSON**, and review configuration backups and UI activity logs.

---

## Complete Deployment Process

### 1. Prerequisites
On your local build machine:
- Rust toolchain (`cargo`, `rustup`)
- `musl` cross-compile target for zero-dependency deployment to Ubuntu/Debian/Alpine Linux servers:

```bash
rustup target add x86_64-unknown-linux-musl
```

On the target Linux server:
- Ubuntu 22.04 / 24.04 or Debian 11 / 12 (`x86_64`)
- `ssh` access with `sudo` or `root` privileges

### 2. Build Static Release Binary (Local Machine)

```bash
git clone https://github.com/BugHunter32/bastion-rs.git
cd bastion-rs
cargo build --release --target x86_64-unknown-linux-musl
```

The static binary will be produced at:
`target/x86_64-unknown-linux-musl/release/bastion`

### 3. Upload Binary & Rules to Server

```bash
scp -r target/x86_64-unknown-linux-musl/release/bastion rules <user>@<server-ip>:/tmp/
```

### 4. Install Binary & 24/7 `systemd` Service (On Server)

SSH into your server and install the binary, default YAML rules, and persistent `bastion-ui` service bound to localhost (`127.0.0.1:9443`):

```bash
ssh <user>@<server-ip>

sudo mkdir -p /opt/bastion /var/backups/bastion
sudo mv /tmp/bastion /usr/local/bin/bastion
sudo chmod 755 /usr/local/bin/bastion
sudo rm -rf /opt/bastion/rules && sudo mv /tmp/rules /opt/bastion/rules

sudo /usr/local/bin/bastion --rules-dir /opt/bastion/rules install-service \
  --bind 127.0.0.1 \
  --port 9443
```

Retrieve the generated console access token:

```bash
sudo cat /etc/bastion/ui.token
```

Verify the service is running:

```bash
sudo systemctl status bastion-ui --no-pager
```

### 5. Securely Access the Web Console

Bastion-RS binds to `127.0.0.1:9443` by default so the control plane is never exposed directly to the public internet.

Open an SSH port-forward tunnel from your local workstation:

```bash
ssh -N -L 9443:127.0.0.1:9443 <user>@<server-ip>
```

Then open **`http://127.0.0.1:9443/`** in your browser and sign in with the token from `/etc/bastion/ui.token` (or connect over your WireGuard `wg0` tunnel once configured).

### 6. Upgrading an Existing Deployment

When deploying a new build to a server already running `bastion-ui`:

```bash
# Local machine: build & upload new binary
cargo build --release --target x86_64-unknown-linux-musl
scp target/x86_64-unknown-linux-musl/release/bastion <user>@<server-ip>:/tmp/bastion

# Remote server: swap binary & restart daemon
ssh -t <user>@<server-ip> '
  sudo systemctl stop bastion-ui &&
  sudo mv /tmp/bastion /usr/local/bin/bastion &&
  sudo chmod 755 /usr/local/bin/bastion &&
  sudo systemctl start bastion-ui &&
  sudo systemctl status bastion-ui --no-pager
'
```

### 7. Zero-Token Wildcard SSL Setup (`*.example.com`)

To issue and auto-renew wildcard certificates without keeping cloud API keys on your server:
1. Open **Web, Nginx & SSL → Wildcard DNS & SSL** in the Bastion UI.
2. Enter your base domain (e.g., `logs.example.com`) and server public IPv4.
3. Click **1. Enable Port-53 Responder & Show One-Time DNS Records** (opens UFW `53/udp` + `53/tcp` and starts Bastion's ACME responder).
4. Add the two displayed DNS records (`A` glue record + `_acme-challenge` `NS` record) once in your DNS provider while keeping your domain and nameservers on your provider.
5. Click **2. Verify NS Delegation Live**, then **3. Issue Zero-Token Wildcard SSL + Nginx Routing**.
6. If any cloud API token was previously saved on disk, click **Wipe Saved DO Token** so zero provider credentials remain on the machine.

---

## CLI Quick Start

Bastion-RS can also be operated directly from the terminal:

```bash
# Read-only security audit
bastion --rules-dir /opt/bastion/rules audit

# Preview hardening fixes without modifying system files
bastion --rules-dir /opt/bastion/rules apply --dry-run

# Apply YAML hardening rules (creates backups automatically)
sudo bastion --rules-dir /opt/bastion/rules apply

# List and roll back previous hardening snapshots
sudo bastion rollback --list
sudo bastion rollback --latest

# Run Web Console interactively in foreground
sudo bastion --rules-dir /opt/bastion/rules ui --bind 127.0.0.1 --port 9443
```

---

## Development & Testing

```bash
# Run unit and integration test suite
cargo test
```

---

## Roadmap & Contributing

Want to help build Bastion-RS? Check out:
- [ROADMAP.md](ROADMAP.md) — Pending features (multi-distro support, CIS rule packs, k3s/Kubernetes, RBAC, Prometheus metrics, fleet mode)
- [CONTRIBUTORS.md](CONTRIBUTORS.md) — Maintainers, community contributors, and basic contributor rules
- [CONTRIBUTING.md](CONTRIBUTING.md) — How to add YAML rules, run tests, and submit Pull Requests

---

## License

Copyright (C) 2026 BugHunter32

Bastion-RS is free software: you can redistribute it and/or modify it under the terms of the **GNU Affero General Public License v3.0 (AGPL-3.0)** as published by the Free Software Foundation. See [LICENSE](LICENSE) for the full text.
