# Contributors

Thank you to everyone helping build **Bastion-RS** into a complete, open-source Linux hardening, eBPF runtime security, and DevOps console.

## Maintainer

| Handle | Role | Focus Areas |
| :--- | :--- | :--- |
| [@BugHunter32](https://github.com/BugHunter32) | Creator & Lead Maintainer | Rust engine, eBPF (Falco/Tetragon), Web Console, Architecture |

## Community Contributors

*Want to see your name here? Pick an item from [ROADMAP.md](ROADMAP.md) or open a PR and add yourself to this table!*

| Handle | Contribution |
| :--- | :--- |
| *(Your GitHub handle here)* | *(e.g. CIS YAML rules, RHEL/dnf support, k3s module, UI polish)* |

---

## Basic Rules for Contributors

To keep Bastion-RS fast, safe, and trustworthy on production Linux servers, every contribution must follow these core rules:

1. **Single-Binary Philosophy**: Bastion-RS ships as one self-contained Rust executable with embedded UI assets. Avoid adding heavy external runtime dependencies (no Node/Python backend services required to run Bastion itself).
2. **Safety & Idempotency First**:
   - Every hardening rule or config edit **must be idempotent** (running `apply` twice must produce no extra changes).
   - Every file modification **must create a timestamped backup** in `/var/backups/bastion/` so `rollback` always works.
   - Never execute unvalidated shell input — sanitize all user inputs (usernames, paths, domains, IPs, ports, package names) and prefer `Command::new(...).args(...)` over string interpolation.
3. **Zero Secrets or Personal Data**:
   - Never commit real IP addresses, private domains, tokens, SSH keys, passwords, or personal emails. Use RFC 5737 IPs (`203.0.113.x`, `192.0.2.x`) and `example.com` in tests and placeholders.
4. **Tests & Zero Warnings**:
   - Add unit tests for new parsers, validators, and rules.
   - `cargo test` and `cargo clippy -- -D warnings` (or zero compiler warnings) must pass before opening a PR.
5. **Small, Focused Pull Requests**:
   - Keep each PR focused on one feature, rule pack, or bug fix.
   - Include a clear description of what changed and how you tested it (e.g. unit tests, Docker container, or VM).
6. **Respectful Collaboration**:
   - Follow our [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Be constructive in code reviews and discussions.
7. **License Agreement**:
   - All contributions are licensed under **GNU AGPL-3.0** (see [LICENSE](LICENSE)).

For step-by-step setup and PR instructions, see [CONTRIBUTING.md](CONTRIBUTING.md). To see what needs building next, check [ROADMAP.md](ROADMAP.md).
