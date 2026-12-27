# Contributing to Bastion-RS

Thank you for your interest in contributing to **Bastion-RS**! Whether you're adding a new YAML hardening rule or improving the Rust engine/Web Console, contributions are welcome.

## Ways to Contribute

### 1. Add a New YAML Hardening Rule (No Rust Required!)
Hardening rules live in `rules/`. Create a new `.yaml` file following this schema:

```yaml
id: "NGINX-001"
name: "Hide Nginx Server Tokens"
description: "Prevents Nginx from exposing version numbers in HTTP headers."
category: "Web"
profiles: ["webserver"]
os_targets: ["Ubuntu", "Debian"]
severity: "Medium"

check:
  type: "file_contains"
  path: "/etc/nginx/nginx.conf"
  expect_present: "server_tokens off;"

apply:
  type: "file_ensure_line"
  path: "/etc/nginx/nginx.conf"
  line: "server_tokens off;"
  restart_service: "nginx"
```

Verify your YAML parses cleanly:
```bash
cargo test
```

### 2. Contribute to the Rust Engine or Embedded Web Console
1. Check [ROADMAP.md](ROADMAP.md) for pending features and open issues, and review the **Basic Rules for Contributors** in [CONTRIBUTORS.md](CONTRIBUTORS.md).
2. Fork the repository and create a feature branch:
   ```bash
   git checkout -b feat/your-feature
   ```
3. Run the full test suite and ensure zero compiler warnings:
   ```bash
   cargo test
   cargo clippy --all-targets
   cargo build --release
   ```
4. Never commit secrets, real IP addresses, personal hostnames/emails, or system backups.
5. Open a Pull Request describing what your change does, how you tested it, and optionally add your handle to [CONTRIBUTORS.md](CONTRIBUTORS.md).

## Pull Request Checklist
- [ ] Changes are idempotent and create backups before modifying any host config file.
- [ ] All user inputs (paths, IPs, domains, usernames, commands) are strictly validated.
- [ ] Unit tests added/updated and `cargo test` passes (`0` failures).
- [ ] Zero secrets, personal domains, or private IPs included.

## License
By contributing to Bastion-RS, you agree that your contributions will be licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)**.
