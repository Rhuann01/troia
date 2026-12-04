<div align="center">

<img src="src-tauri/icons/icon.png" alt="Troia Logo" width="88" />

# Troia · AppSec Studio

**Local-first application security studio for Linux, built with Rust, Tauri v2, React 19, and MCP.**

[![CI](https://github.com/Rhuann01/troia/actions/workflows/ci.yml/badge.svg)](https://github.com/Rhuann01/troia/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Workspace-orange.svg)](Cargo.toml)
[![Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8D8.svg)](src-tauri/tauri.conf.json)
[![React 19](https://img.shields.io/badge/React-19-61DAFB.svg)](package.json)

</div>

---

## Overview

**Troia** is a local-first Application Security (AppSec) desktop app and **Model Context Protocol (MCP)** server for beginner and intermediate pentesters, developers, and security engineers. You can audit web apps, APIs, local repositories, and cloud backends from one workspace.

- For beginners, Troia keeps tests bounded by an asset domain `whitelist`, separates non-intrusive `passive_prod` scans from `active_local` checks, provides visual Pentest Lab checks, and supports both `English` and `Português (Brasil)` in the UI.
- For intermediate and advanced workflows, it pairs a fast Rust engine with `.har` replay, IDOR testing, external scanner orchestration (`nuclei`, `semgrep`, `gitleaks`, `trivy`), SARIF/HTML/Markdown exports, and MCP integration for AI-assisted triage.

All business logic, SQLite persistence, native auditors, and scanner wrappers live in `crates/troia-core`, which backs both the Tauri desktop app (`src-tauri`) and the `troia-mcp` server (`crates/troia-mcp`).

---

## Screenshots

### Dashboard · AppSec Command Center
![Troia Dashboard](docs/screenshots/dashboard.png)

### Pentest Lab · Non-Destructive Active Verification
![Troia Pentest Lab](docs/screenshots/pentest-lab.png)

### Settings & MCP Server (Dark Mode)
![Troia Settings and MCP](docs/screenshots/settings-mcp-dark.png)

---

## Key Features

### 1. Asset & Whitelist Scope Guardrails
- Register targets with `prod_url`, `local_url`, `local_path`, and test credentials (`auth_config` for User A / User B IDOR testing).
- **Domain whitelist:** `troia-core` blocks any HTTP audit or Pentest Lab request outside the asset's registered domains.
- Dual scan profiles: **`passive_prod`** (non-intrusive) and **`active_local`**.

### 2. Native Rust Auditors (`crates/troia-core`)
- **Headers & Exposed Files:** Checks security headers (`CSP`, `HSTS`, `X-Frame-Options`, etc.), CORS, and exposed files.
- **JS Bundles & Source Maps:** Scans HTML (`__NEXT_DATA__` / RSC), `.js`, `.js.map`, and local frontend files for leaked secrets (`service_role`, `DATABASE_URL`, tokens) and extracts API routes.
- **API, Auth & HAR Replay:** Audits unauthenticated routes, Next.js Server Actions, IDOR/BOLA, missing rate limits, JWT weaknesses, GraphQL introspection, and replays `.har` captures.
- **Database & Storage:** Audits Supabase/RLS exposure, Firebase RTDB, open DB ports, and local SQL migrations.
- **Tech Stack Fingerprinting:** Identifies frameworks, web servers, and OS signals.
- **Local Supply Chain:** Audits local project dependencies and CI/CD configurations.

### 3. Pentest Lab (Non-Destructive Active Checks)
- **Clickjacking Visual (Iframe):** Checks `X-Frame-Options` / `CSP frame-ancestors` with a 100% local iframe PoC preview.
- **Dev Leftovers:** Probes for exposed `/.git/HEAD`, `/.env`, `/swagger`, `/docs`, `/graphiql`, and `/phpinfo.php`.
- **Cookie X-Ray:** Inspects `Set-Cookie` headers for missing `HttpOnly`, `Secure`, and `SameSite` flags.
- **Open Redirect Check:** Tests `?next=`, `?redirect=`, `?returnTo=`, and `?url=` without following redirects.
- **Auth Bypass & Routes:** Probes discovered API/admin routes without credentials.
- **Storage, Upload & CORS:** Sends `OPTIONS` probes to detect permissive CORS and exposed `PUT`/`DELETE`/`TRACE` methods.
- **Database, RLS & GraphQL:** Checks GraphQL introspection (`__schema`) and exposed OpenAPI/Swagger specs.
- **Headers & Rate Limit (8x Burst):** Sends 8 lightweight `HEAD` requests, plots per-request latency, and checks `429`, Rate-Limit headers, `CSP`, and `HSTS`.

### 4. External Scanners & Tools Manager
Troia detects, installs on Linux, and parses results from external security tools:
- **Recon & Network:** `nmap`, `naabu`, `subfinder`, `dnsx`, `httpx`, `feroxbuster`
- **Web & DAST:** `katana`, `nuclei`, `testssl.sh`
- **Code, Secrets & Infra:** `semgrep`, `gitleaks`, `trufflehog`, `trivy`, `checkov`
- **Proxy & AI Security:** `mitmdump` (mitmproxy), `promptfoo`

### 5. Findings, Reports & MCP Integration
- **Findings Management:** Deterministic FNV-1a fingerprint deduplication, masked secret evidence, status workflow, individual retesting, and batch actions.
- **Reports:** Export and save reports in **Markdown**, **HTML**, and **SARIF**.
- **Notifications & Webhooks:** In-app notifications and configurable Discord/Slack webhooks.
- **Command Palette & Privacy Mode:** Quick navigation via `Ctrl+Space` (or `Ctrl+K`) and **Modo Privacidade** to blur domains/URLs during demos.
- **MCP Server (`troia-mcp`):** Exposes 10 tools over JSON-RPC/stdio (`troia_list_assets`, `troia_run_scan`, `troia_get_findings`, `troia_get_evidence`, `troia_update_finding`, `troia_retest_finding`, `troia_export_report`, `troia_get_routes`, `troia_clear_asset_results`, `troia_import_har`).

---

## Architecture

```text
Troia/
├── crates/
│   ├── troia-core/     # SQLite DB, native auditors, scanner wrappers, reports, webhooks
│   └── troia-mcp/      # JSON-RPC / stdio MCP server sharing troia-core
├── src-tauri/          # Tauri v2 desktop backend
├── src/                # React 19 + TypeScript + Tailwind CSS v4 frontend
└── docs/screenshots/   # UI screenshots
```

---

## Getting Started

### Quick Install or Update (Linux x86_64)

Downloads the latest release binaries (`troia` and `troia-mcp`), checks their SHA-256 sums, and installs them to `~/.local/bin`:

```bash
curl -sSfL https://raw.githubusercontent.com/Rhuann01/troia/main/scripts/install.sh | bash
```

### Build from Source

#### Prerequisites
- **Rust** (stable toolchain)
- **Node.js** (18+) & **npm**
- **Linux Tauri v2 dependencies** (`webkit2gtk-4.1`, `libssl-dev`, `pkg-config`, etc.)

#### Development

```bash
npm install
cargo test --workspace
npm run tauri dev
```

### Build & Local Binary Install (Linux)

```bash
cargo build --release -p troia-mcp
npm run tauri build -- --no-bundle

install -m 755 target/release/troia-desktop ~/.local/bin/troia
install -m 755 target/release/troia-mcp ~/.local/bin/troia-mcp
```

---

## Documentation & Community

- [Architecture Overview](docs/ARCHITECTURE.md): Workspace layout, native auditors, and security guardrails
- [MCP Server Guide](docs/MCP.md): Setup and reference for the 10 `troia-mcp` tools
- [Roadmap](ROADMAP.md): Planned milestones and upcoming features
- [Changelog](CHANGELOG.md): Release history and notable changes
- [Contributing Guide](CONTRIBUTING.md): How to report bugs, investigate issues, and submit PRs
- [Security Policy](SECURITY.md): Responsible vulnerability disclosure process
- [Code of Conduct](CODE_OF_CONDUCT.md): Community standards

---

## License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for more information.
