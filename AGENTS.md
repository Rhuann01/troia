# Troia — Instruções do Projeto

## Design & UI (Obrigatório)
- **Sempre ler e aplicar a skill `/apple-design`** (`/home/rhuann/.gemini/config/skills/apple-design/SKILL.md`) em qualquer criação ou alteração de interface, componentes, animações, toasts, modais, drawers, dropdowns e tipografia.
- Manter materiais translúcidos (`apple-glass-*` com `backdrop-filter`), física de mola (`motion` com `bounce: 0` por padrão), feedback instantâneo no `pointer-down` (`apple-pressable`), origens ancoradas em popovers/dropdowns e suporte a `prefers-reduced-motion` / `prefers-reduced-transparency`.

## Arquitetura
- **Rust Workspace:** toda regra de negócio, banco SQLite, auditores nativos e wrappers de scanners ficam em `crates/troia-core` para serem compartilhados entre `src-tauri` (Desktop Linux) e `crates/troia-mcp` (MCP Server).
- **Segurança & Escopo:** nunca executar scanners fora dos domínios cadastrados na `whitelist` do `Asset`. Respeitar sempre o perfil `passive_prod` (não-intrusivo) vs `active_local`.

## Verificação
- Após alterações, validar sempre com `cargo test --workspace` e `npm run build`.

## Git & Commits
- Usar sempre o padrão **Conventional Commits** (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`) com escopo claro (ex.: `feat(core): ...`, `fix(ui): ...`).

