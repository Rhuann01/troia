# Troia — Instruções do Projeto

## Design & UI (Obrigatório)
- **Sempre ler e aplicar a skill `/apple-design`** (`/home/rhuann/.gemini/config/skills/apple-design/SKILL.md`) em qualquer criação ou alteração de interface, componentes, animações, toasts, modais, drawers, dropdowns e tipografia.
- Manter materiais translúcidos (`apple-glass-*` com `backdrop-filter`), física de mola (`motion` com `bounce: 0` por padrão), feedback instantâneo no `pointer-down` (`apple-pressable`), origens ancoradas em popovers/dropdowns e suporte a `prefers-reduced-motion` / `prefers-reduced-transparency`.
- **Internacionalização (`i18n`):** toda nova string visível na interface deve usar `useI18n()` (`src/lib/i18n.tsx`) com suporte a `pt-BR` e `en` — nunca misturar idiomas na UI.
- **Isolamento de Webview:** manter CSP restritiva em `src-tauri/tauri.conf.json` (nunca `csp: null`) e usar `sandbox=""` + `referrerPolicy="no-referrer"` em `<iframe>` de previews/relatórios.

## Documentação & Textos
- Ao criar ou editar `README.md` e documentações voltadas ao usuário, **sempre ler e aplicar a skill `/humanizer`** (`/home/rhuann/.gemini/config/skills/humanizer/SKILL.md`), preservando estrutura técnica, comandos, blocos de código e links.

## Arquitetura & Segurança (`crates/troia-core`, `src-tauri`, `crates/troia-mcp`)
- **Rust Workspace:** toda regra de negócio, banco SQLite, auditores nativos e wrappers de scanners ficam em `crates/troia-core` para serem compartilhados entre `src-tauri` (Desktop Linux) e `crates/troia-mcp` (MCP Server).
- **Whitelist Fail-Closed:** `is_url_in_whitelist` deve falhar fechada (`false` quando vazia), aceitar apenas `http`/`https`, e ser validada **em cada requisição e em cada hop de redirect HTTP** (nunca seguir redirect para fora da whitelist nem vazar `Cookie` cross-host).
- **Isolamento de Perfil (`passive_prod` vs `active_local`):**
  - `active_local` **nunca** pode fazer fallback para `prod_url`.
  - Em `passive_prod`, bloquear scanners intrusivos (`feroxbuster`, `nmap`, brute-force) e replay de métodos mutáveis (`POST`/`PUT`/`PATCH`/`DELETE`) em `.har`.
- **Segredos & Credenciais:** nunca expor senhas, tokens, cookies ou `.env` em texto puro no MCP (`troia_list_assets`), logs ou evidências (`masked: true` exige mascaramento real). Restringir permissões do diretório/arquivo SQLite (`0700`/`0600`).
- **Subprocessos & Scanners Externos:**
  - Nunca interpolar caminhos ou entradas do usuário em `bash -c` / `sh -c`; passar argumentos via `Command::args` com `--` e validar/canonicalizar caminhos.
  - Sempre configurar `.kill_on_drop(true)` em subprocessos Tokio com timeout/cancelamento.
  - Nunca listar um scanner como "ativo" se ele não estiver conectado em `scanners.rs`.
- **Confiabilidade Rust & SQLite:**
  - Nunca fazer slice por índice de byte fixo em `&str` (usar char boundary / `floor_char_boundary` para evitar panic UTF-8).
  - Sempre limitar o tamanho de leitura de body HTTP (nunca `resp.text().await` sem cap).
  - Não executar I/O síncrono bloqueante (`std::fs`, escritas SQLite pesadas) diretamente em `async fn` no Tokio — usar `tokio::fs` ou `spawn_blocking`.
  - Usar `PRAGMA busy_timeout`, índices e transações em operações multi-statement no SQLite.
- **Zero "Falsos Verdes":**
  - Nunca reportar alvo como "limpo" (`status_code: 200` / `fixed`) quando todas as requisições falharem por rede/timeout ou quando o scanner responsável não tiver sido executado.
  - Em parsers (ex.: Trivy, Supabase), sempre filtrar antes de aplicar `.take(N)` para não descartar achados críticos.
  - Em handlers React `async`, sempre tratar erros com `try/catch` (nunca silenciar falhas reais do Tauri com `.catch(() => {})`), limpar listeners/timers no unmount (`StrictMode`-safe) e proteger contra race conditions.

## Verificação (Obrigatória após alterações)
- Validar sempre com:
  ```bash
  cargo fmt --all -- --check
  cargo test --workspace
  cargo clippy --workspace --all-targets -- -D warnings
  npm run build
  ```

## Git & Commits
- Usar sempre o padrão **Conventional Commits** (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`, `chore:`) com escopo claro (ex.: `feat(core): ...`, `fix(ui): ...`).
