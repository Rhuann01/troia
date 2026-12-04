# Security Policy

## Supported Versions

Troia is currently in active early development (`0.1.x`). Security fixes are applied to the latest minor release on the `main` branch.

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |
| < 0.1.0 | :x:                |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

If you discover a security vulnerability in Troia (such as a whitelist scope bypass, command injection in scanner wrappers, local secret leakage, Tauri IPC privilege escalation, or unsafe deserialization), please report it privately:

1. **GitHub Security Advisories (Preferred):** Use the [Private Vulnerability Reporting](https://github.com/Rhuann01/troia/security/advisories/new) feature on the repository.
2. **Direct Contact:** If you cannot use GitHub Security Advisories, open a minimal issue titled `[Security] Requesting private contact` with **no vulnerability details** so a maintainer can establish a private channel.

### What to Include in Your Report

To help us reproduce, triage, and resolve the issue quickly, please include:
- A clear description of the vulnerability and its potential impact.
- Step-by-step reproduction instructions or a minimal Proof of Concept (PoC).
- Affected component (`crates/troia-core`, `crates/troia-mcp`, `src-tauri`, or `src/`).
- Environment details (OS, Rust version, Node version, Troia commit/tag).
- Any suggested remediation or patch ideas, if available.

### Response & Disclosure Timeline

- **Acknowledgment:** Within **48 hours** of receiving your report.
- **Triage & Assessment:** Within **5 business days**, we will confirm whether the issue is reproducible and share an initial severity assessment.
- **Fix & Advisory:** We aim to release a patch and publish a security advisory within **30 days** for critical/high issues, coordinating disclosure timing with the reporter.

## Security Design Principles in Troia

Because Troia is an Application Security studio that interacts with target URLs, local repositories, and external security tools, contributors and users should be aware of its core guardrails:

- **Whitelist Scope Enforcement:** All HTTP audits and Pentest Lab checks in `crates/troia-core` are strictly restricted to domains explicitly registered in an asset's `whitelist`.
- **Profile Isolation:** Production targets use the `passive_prod` profile (non-intrusive checks), while active/local checks require `active_local`.
- **Masked Secret Evidence:** Detected tokens and credentials are masked before persistence and report generation.
- **Responsible Use:** Troia is intended strictly for authorized security assessments on systems you own or have explicit permission to test.
