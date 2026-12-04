# Changelog

All notable changes to **Troia** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- Open-source governance files: `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `ROADMAP.md`, and `CHANGELOG.md`.
- Technical documentation in `docs/ARCHITECTURE.md` and `docs/MCP.md`.
- GitHub issue templates (Bug Report, Feature Request, Security Check Idea) and Pull Request template.
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) running Rust workspace tests, Clippy, TypeScript type-check, and Vite production build.

---

## [0.1.0] - 2026-12-04

### Added
- **Shared Rust Core (`crates/troia-core`):**
  - SQLite persistence for assets, findings, evidence, discovered routes, tech stacks, notifications, and settings.
  - Strict domain `whitelist` scope enforcement and `passive_prod` / `active_local` scan profiles.
  - Native auditors for security headers/CORS, JS bundles & source maps, API/Auth/HAR replay, Supabase/Firebase/DB exposure, tech stack fingerprinting, and local supply chain.
  - Non-destructive Pentest Lab checks (Clickjacking iframe PoC, Dev Leftovers, Cookie X-Ray, Open Redirect, Auth Bypass, Storage/CORS, GraphQL/OpenAPI, 8x Rate Limit Burst, Defacement Risk).
  - External scanner detection, Linux installation helpers, and output parsers (`nmap`, `naabu`, `subfinder`, `dnsx`, `httpx`, `feroxbuster`, `katana`, `nuclei`, `testssl.sh`, `semgrep`, `gitleaks`, `trufflehog`, `trivy`, `checkov`, `mitmdump`, `promptfoo`).
  - Deterministic FNV-1a fingerprint deduplication and masked secret evidence.
  - Report exporters for **Markdown**, **HTML**, and **SARIF**.
  - Discord/Slack webhook notification support.
- **MCP Server (`crates/troia-mcp`):**
  - JSON-RPC over stdio server exposing 10 tools (`troia_list_assets`, `troia_run_scan`, `troia_get_findings`, `troia_get_evidence`, `troia_update_finding`, `troia_retest_finding`, `troia_export_report`, `troia_get_routes`, `troia_clear_asset_results`, `troia_import_har`).
- **Desktop App (`src-tauri` + `src/`):**
  - Tauri v2 desktop application with React 19, TypeScript, Tailwind CSS v4, and Motion.
  - Dashboard Command Center, Assets manager, Findings table with batch actions, Pentest Lab, Tools manager, Reports modal viewer, Command Palette (`Ctrl+Space` / `Ctrl+K`), Privacy Mode, and Dark/Light theme persistence.
- **Licensing:**
  - Released under the MIT License (`LICENSE`).
