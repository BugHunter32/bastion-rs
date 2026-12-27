# Bastion-RS Roadmap (What's Pending)

This roadmap tracks upcoming priorities and open areas where community contributors can make an immediate impact. Want to claim an item? Open an issue or comment on an existing one before starting a large PR.

---

## P0 — Multi-Distro Support & Hardening Rule Packs (High Priority)
- [ ] **RHEL / Rocky / AlmaLinux / Fedora Support**: Abstract package manager (`apt` vs `dnf`/`yum`), firewall (`ufw` vs `firewalld`), and SELinux status checks.
- [ ] **Arch Linux & Alpine Support**: Package & service abstractions for `pacman` / `apk`.
- [ ] **Expanded CIS Benchmark YAML Rules (`rules/`)**:
  - SSH advanced hardening (disable X11Forwarding, MaxAuthTries, strong ciphers/MACs, idle timeout).
  - Kernel `sysctl` hardening (disable IP forwarding when unused, ICMP redirects, ASLR, `ptrace_scope`).
  - Service hardening rules for Nginx, PostgreSQL, Redis, and Docker daemon.
  - Password aging & PAM complexity checks.
- [ ] **ARM64 (`aarch64`) & Musl Release Builds**: Automated GitHub Actions release matrix publishing `x86_64` and `aarch64` static binaries.

## P1 — Kubernetes & Container Orchestration
- [ ] **One-Click k3s Cluster Setup**: Install, configure, and inspect lightweight Kubernetes (`k3s`) single-node or worker nodes directly from the Web Console.
- [ ] **Kubernetes Workload Viewer**: View namespaces, pods, deployments, services, ingress rules, and live pod logs, plus apply/rollback YAML manifests.
- [ ] **Docker Compose Stack Manager**: Upload/edit `docker-compose.yml` stacks with `.env` management and one-click `up` / `down` / `logs`.

## P2 — Security, Auth & Observability
- [ ] **Role-Based Access Control (RBAC) for Web Console**: Separate Read-Only Auditor, Operator, and Superadmin roles instead of a single shared token.
- [ ] **TOTP 2FA / Passkey Login**: Optional second factor on top of the bearer token for Web Console sessions.
- [ ] **Prometheus `/metrics` Exporter**: Expose host health, audit pass/fail score, FIM alerts, and Falco/Tetragon event counters for Grafana dashboards.
- [ ] **Scheduled Compliance Audits & Drift Alerts**: Periodic cron/timer-driven audits that fire Slack, Discord, Telegram, or SMTP alerts if a passing rule drifts to FAIL.

## P3 — Multi-Server Fleet & Developer Experience
- [ ] **Multi-Node Fleet Mode**: Connect and manage multiple Bastion-RS servers from one central dashboard over WireGuard or SSH.
- [ ] **Scoped In-Browser WebSocket Terminal**: Optional PTY terminal inside the Web Console restricted to allowlisted OS users with full session audit logging.
- [ ] **Containerized Integration Test Suite**: Automated CI tests running `audit` → `apply` → `rollback` inside ephemeral Ubuntu/Debian/Rocky Docker containers.
- [ ] **Frontend Modularization**: Split the embedded Web Console JS/CSS into clean modular files compiled into the single binary at build time (`build.rs`).

---

## How to Pick Up a Task
1. Pick any unchecked item above (or propose a new one via GitHub Issues).
2. Read the **Basic Rules for Contributors** in [CONTRIBUTORS.md](CONTRIBUTORS.md) and setup guide in [CONTRIBUTING.md](CONTRIBUTING.md).
3. Fork, build, test (`cargo test`), and open a PR!
