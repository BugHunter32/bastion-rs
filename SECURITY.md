# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.2.x` | Yes |
| `< 0.2.0` | Upgrade to latest release |

## Reporting a Vulnerability

Bastion-RS runs with privileged (`root` / `sudo`) access on Linux servers, so we take security vulnerabilities seriously.

**Please do not report security vulnerabilities through public GitHub issues.**

Instead, please report them privately using GitHub's **Security Advisories** feature (`Security → Advisories → Report a vulnerability` on this repository).

Please include:
- A clear description of the vulnerability and affected component (CLI, YAML engine, Web Console API, Falco/Tetragon/Spring Boot modules).
- Steps to reproduce or a minimal proof of concept.
- Potential impact and any suggested remediation.

We will acknowledge receipt within 72 hours and work with you on a coordinated fix and release.
