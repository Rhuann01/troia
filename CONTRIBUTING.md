# Contributing to Troia

Thank you for considering contributing to **Troia**! Whether you are reporting a bug, investigating an issue, improving documentation, or submitting a pull request, your contributions help make Troia a stronger open-source AppSec studio.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [How to Contribute](#how-to-contribute)
- [Development Setup](#development-setup)
- [Project Architecture](#project-architecture)
- [Pull Request Process](#pull-request-process)
- [Commit & Style Guidelines](#commit--style-guidelines)
- [Testing & Verification](#testing--verification)

## Code of Conduct

This project follows the [Contributor Covenant Code of Conduct](CODE_OF_CONDUCT.md). By participating, you are expected to uphold this standard.

## How to Contribute

### 1. Reporting & Investigating Bugs
- Check [existing issues](https://github.com/Rhuann01/troia/issues) before opening a new one.
- Use the **Bug Report** issue template and include environment details, reproduction steps, and observed vs. expected behavior.
- Helping reproduce, isolate root causes, or suggest fixes on open issues is just as valuable as writing code.

### 2. Proposing Features or Security Checks
- Use the **Feature Request** or **Security Check Idea** issue template.
- Explain the use case, whether the check belongs in `passive_prod` or `active_local`, and how false positives are minimized.

### 3. Submitting Code Changes
1. Fork the repository and create a branch from `main` (e.g., `fix/header-parser-panic` or `feat/csp-evaluator`).
2. Keep changes focused and scoped to a single issue or feature.
3. Add or update unit/integration tests for your changes.
4. Run the verification suite before opening a PR.

## Development Setup

### Prerequisites
- **Rust** (stable toolchain via [rustup](https://rustup.rs/))
- **Node.js** (18+) and **npm**
- **Linux Tauri v2 dependencies** (Debian/Ubuntu):
  ```bash
  sudo apt-get update
  sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file \
    libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev pkg-config
  ```

### Local Workflow
```bash
# 1. Clone your fork
git clone https://github.com/<your-username>/troia.git
cd troia

# 2. Install frontend dependencies
npm install

# 3. Run Rust workspace tests
cargo test --workspace

# 4. Run frontend type-check & build
npm run build

# 5. Launch the Tauri desktop app in dev mode
npm run tauri dev
```

## Project Architecture

Troia is organized as a Rust workspace + React/Tauri frontend:

- `crates/troia-core/`: Shared business logic, SQLite persistence, native Rust auditors, external scanner wrappers, report exporters, and webhook notifications.
- `crates/troia-mcp/`: Model Context Protocol (MCP) server over JSON-RPC/stdio, sharing `troia-core`.
- `src-tauri/`: Tauri v2 desktop backend bridging `troia-core` to the UI.
- `src/`: React 19 + TypeScript + Tailwind CSS v4 frontend.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for more details.

> **Important Security Rule:** Never bypass an asset's domain `whitelist` check in `troia-core` or execute intrusive checks under the `passive_prod` profile.

## Pull Request Process

1. Link the related issue in your PR description (e.g., `Fixes #12` or `Relates to #15`).
2. Fill out the [Pull Request Template](.github/PULL_REQUEST_TEMPLATE.md) completely.
3. Ensure all CI checks (`cargo test --workspace`, `cargo clippy`, `tsc`, `vite build`) pass.
4. Respond to review feedback promptly and keep commits clean.

## Commit & Style Guidelines

- **Conventional Commits** are required:
  - `feat(scope): ...` — new feature or security check
  - `fix(scope): ...` — bug fix
  - `docs(scope): ...` — documentation updates
  - `test(scope): ...` — adding or fixing tests
  - `refactor(scope): ...` — code refactoring without behavior change
  - `chore(scope): ...` — maintenance, CI, dependencies
- Examples: `fix(core): prevent false positive in React detector`, `docs(mcp): document troia_import_har tool`.
- Format Rust code with `cargo fmt` before committing.

## Testing & Verification

Every PR must pass:
```bash
cargo test --workspace
cargo clippy --workspace --all-targets
npm run build
```
