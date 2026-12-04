# Troia Architecture

Troia is structured as a **Rust workspace** paired with a **Tauri v2 + React 19** desktop frontend. All domain logic, persistence, auditors, and scanner wrappers live in a single shared crate (`troia-core`) so both the desktop GUI and the headless MCP server behave identically.

## High-Level Overview

```text
+----------------------------------+     +----------------------------------+
|     Tauri Desktop App (GUI)      |     |       troia-mcp (MCP Server)     |
|  React 19 + TS + Tailwind CSS v4 |     |       JSON-RPC 2.0 / stdio       |
|         src/  <->  src-tauri/    |     |        crates/troia-mcp/         |
+----------------+-----------------+     +----------------+-----------------+
                 |                                        |
                 +-------------------+--------------------+
                                     |
                                     v
                     +-------------------------------+
                     |    troia-core (Shared Core)   |
                     |      crates/troia-core/       |
                     +-------------------------------+
                     | - db.rs (SQLite persistence)  |
                     | - orchestrator.rs             |
                     | - auditors/* (native checks)  |
                     | - scanners.rs (CLI parsers)   |
                     | - tools.rs (tool installer)   |
                     | - reports.rs (MD/HTML/SARIF)  |
                     | - notify.rs (webhooks)        |
                     +-------------------------------+
```

## Workspace Crates

### 1. `crates/troia-core`
The heart of Troia. Key modules:

- **`models.rs`**: Core data structures (`Asset`, `Finding`, `Evidence`, `RouteRecord`, `DashboardStats`, scan profiles).
- **`db.rs`**: SQLite persistence layer using `rusqlite` (bundled SQLite). Stores assets, findings, masked evidence, discovered routes, tech stacks, notifications, and app settings.
- **`orchestrator.rs`**: Coordinates native audits (`run_native_audit_for_asset`, `run_audit_with_progress`), deduplicates findings via deterministic FNV-1a fingerprints, and persists results.
- **`auditors/`**:
  - `mod.rs`: Shared HTTP client builder, `is_url_in_whitelist` scope guardrail, and fingerprint helpers.
  - `headers.rs`: Security headers (`CSP`, `HSTS`, `X-Frame-Options`), CORS, and exposed file checks.
  - `bundles.rs`: HTML (`__NEXT_DATA__`, RSC), `.js`, `.js.map`, and local frontend secret/route extraction.
  - `api_auth.rs`: Unauthenticated API routes, Next.js Server Actions, IDOR/BOLA (User A vs. User B), JWT checks, and `.har` replay.
  - `database.rs`: Supabase/RLS exposure, Firebase RTDB, open DB ports, and local SQL migration checks.
  - `fingerprint.rs`: Framework, web server, backend, and OS fingerprinting.
  - `supply_chain.rs`: Local dependency and CI/CD configuration auditing.
  - `attack_lab.rs`: Non-destructive Pentest Lab active verification checks (Clickjacking, Dev Leftovers, Cookie X-Ray, Open Redirect, Auth Bypass, Storage/CORS, GraphQL/OpenAPI, 8x Rate Limit Burst, Defacement Preconditions).
- **`scanners.rs`**: Wrappers and output parsers for external CLI security tools (`nuclei`, `semgrep`, `gitleaks`, `trivy`, `nmap`, etc.).
- **`tools.rs`**: Linux tool detection and installation helpers.
- **`reports.rs`**: Exporters for Markdown, HTML, and SARIF.
- **`notify.rs`**: Discord/Slack webhook dispatcher.

### 2. `crates/troia-mcp`
A standalone binary exposing `troia-core` capabilities over the **Model Context Protocol (MCP)** using JSON-RPC 2.0 over `stdio`. See [docs/MCP.md](MCP.md) for the full tool reference.

### 3. `src-tauri`
The Tauri v2 desktop backend (`troia-desktop`), bridging frontend commands to `troia-core`, managing scan cancellation flags, and triggering desktop notifications.

### 4. `src/`
The React 19 + TypeScript + Tailwind CSS v4 frontend, featuring the Dashboard Command Center, Assets manager, Findings table, Pentest Lab, Tools Manager, Reports viewer, Command Palette, and Privacy Mode.

## Security Guardrails

1. **Domain Whitelist Enforcement:** Every outbound HTTP check in `troia-core` validates the target URL against the `Asset`'s `whitelist` via `is_url_in_whitelist`. Requests outside the whitelist are blocked.
2. **Scan Profiles:**
   - `passive_prod`: Non-intrusive checks safe for production targets.
   - `active_local`: Active verification and local filesystem/repo checks.
3. **Secret Masking:** Sensitive values discovered in JS bundles, source maps, or configs are masked before being stored in SQLite or exported in reports.
