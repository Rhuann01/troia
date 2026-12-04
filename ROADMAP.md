# Troia Roadmap

This roadmap outlines the planned evolution of **Troia · AppSec Studio**. Priorities may shift based on community feedback, bug reports, and security research.

---

## v0.1.x — Open-Source Foundation & Hardening (Current)

- [x] Shared Rust core (`troia-core`) with SQLite persistence and domain whitelist guardrails
- [x] Native auditors (Headers/CORS, JS Bundles & Source Maps, API/Auth/HAR, Database/RLS, Fingerprinting, Supply Chain)
- [x] Non-destructive Pentest Lab (Clickjacking, Dev Leftovers, Cookie X-Ray, Open Redirect, Auth Bypass, Rate Limit Burst, Defacement Preconditions)
- [x] External scanner integrations (`nuclei`, `semgrep`, `gitleaks`, `trivy`, `nmap`, `testssl.sh`, etc.)
- [x] `troia-mcp` JSON-RPC/stdio server with 10 AppSec tools
- [x] Markdown, HTML, and SARIF report exporters
- [x] GitHub Actions CI (`cargo test --workspace`, `cargo clippy`, `tsc && vite build`)
- [ ] Expand unit and integration test coverage across all `troia-core` auditors
- [ ] Resolve all `cargo clippy` warnings and enforce `cargo fmt` in CI

---

## v0.2.0 — Guided Pentesting & Professional Workflows

- [ ] **Guided OWASP WSTG Checklist (`#11`):** Interactive per-asset pentest checklist linking automated Troia checks with manual verification notes
- [ ] **Mini HTTP Request Repeater (`#12`):** Edit and replay discovered routes or `.har` requests inside Pentest Lab with whitelist enforcement
- [ ] **OWASP Top 10 & CWE Mapping (`#13`):** Standardized `CWE-xxx` and `OWASP A01..A10` tags in Findings and Markdown/HTML/SARIF reports
- [ ] **Didactic Finding Explanations & Safe `curl` PoC (`#15`):** Plain-language impact explanations and copyable non-destructive verification commands
- [ ] **Complete Bilingual UI (`#14`):** Full `pt-BR` / `en` translation across remaining modals, tables, and drawers
- [ ] **SARIF Diff & Baseline Mode:** Compare scans over time to highlight newly introduced findings vs. baseline
- [ ] **Scheduled / Watch Scans:** Periodic passive monitoring for registered assets with webhook alerts on regressions
- [ ] **Expanded Pentest Lab:**
  - [ ] CSRF token & `SameSite` verification helper
  - [ ] Subdomain takeover signal checks (DNS/CNAME dangling checks)
  - [ ] Enhanced JWT algorithm confusion & weak-secret checks
- [ ] **Custom Rule Packs:** Allow users to load custom YAML/JSON patterns for secret and endpoint detection
- [ ] **Cross-Platform Packaging:** Automated AppImage / `.deb` release artifacts via GitHub Actions

---

## v0.3.0 — Ecosystem & Team Workflows

- [ ] **CLI Runner (`troia-cli`):** Headless CI/CD binary for running `troia-core` audits in pipelines without launching the desktop UI
- [ ] **Expanded MCP Capabilities:** Resources and prompt templates for AI-assisted triage and automated remediation PRs
- [ ] **Plugin / Auditor SDK:** Clean trait interface in `troia-core` for community-contributed auditors
- [ ] **macOS & Windows Support:** Cross-platform build verification and external scanner path resolution

---

## How to Influence the Roadmap

- **Vote or comment** on existing [Feature Requests](https://github.com/Rhuann01/troia/issues).
- **Open a well-documented issue** proposing a new auditor, Pentest Lab check, or UX improvement.
- **Submit a PR** for any `[ ]` item above—check `CONTRIBUTING.md` to get started!
