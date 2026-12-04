# Auditoria Técnica Completa — Troia AppSec Studio

> **Objetivo deste documento:** Relatório consolidado de auditoria de segurança, lógica, falsos positivos/negativos, scanners desconectados, estabilidade e performance em todo o workspace (`crates/troia-core`, `crates/troia-mcp`, `src-tauri` e `src/`).  
> Cada achado contém **ID**, **Severidade**, **Arquivos e linhas exatas**, **Causa raiz** e **Plano de correção direto** para ser executado por outro agente/desenvolvedor em etapas ordenadas.

---

## Resumo Executivo

| Severidade | Quantidade | Foco Principal |
| :--- | :---: | :--- |
| **Crítico** | 9 | Bypass de `whitelist` e `passive_prod`, injeção de comando em `tools.rs`, vazamento de credenciais via MCP/SQLite, `csp: null`, panic de slicing UTF-8 |
| **Alto** | 14 | 7 scanners externos listados mas não conectados, falsos positivos graves em IDOR/BFLA/Nmap/Secret detection, processos zumbis sem `kill_on_drop`, iframes inseguros, race conditions no React |
| **Médio** | 17 | Leituras HTTP sem limite de memória, loops sequenciais lentos, SQLite sem índices/transações/`busy_timeout`, SARIF inválido, bundle JS >500KB, conformidade JSON-RPC MCP |
| **Baixo** | 11 | Escaping incompleto em relatórios, caminhos hardcoded de dev, UX/modais/i18n incompletos, dependências não usadas |

### Ordem Recomendada de Correção
1. **Lote 1 (Segurança & Crash):** `AUD-01` a `AUD-09`
2. **Lote 2 (Precisão dos Auditores & Scanners):** `AUD-10` a `AUD-23`
3. **Lote 3 (Performance, Banco & Protocolo):** `AUD-24` a `AUD-40`
4. **Lote 4 (Polimento, UX & i18n):** `AUD-41` a `AUD-51`

---

## Fase 1 — Crítico (Segurança, Guardrails, Panics e Credenciais)

### AUD-01 · Whitelist vazia falha aberta (`fail-open`) e aceita esquemas arbitrários
- **Severidade:** Crítico
- **Arquivos:**
  - `crates/troia-core/src/auditors/mod.rs:48-63` (`is_url_in_whitelist`)
  - `src-tauri/src/main.rs:43-63` (`create_asset`, `update_asset`)
  - `crates/troia-core/src/orchestrator.rs:58-65`
- **Problema:**
  - Quando `asset.whitelist` está vazia, `is_url_in_whitelist` retorna `true` para **qualquer URL** (inclusive `http://169.254.169.254/...`, `127.0.0.1` e domínios de terceiros em replay de `.har`).
  - `parsed.scheme()` não é validado (aceita `file://`, `ftp://`, etc.).
  - Entradas vazias/espaços em `asset.whitelist` não são filtradas (`allowed.trim()` vazio casa com FQDNs terminando em ponto).
- **Como corrigir:**
  1. Em `is_url_in_whitelist`, validar `matches!(parsed.scheme(), "http" | "https")`.
  2. Filtrar entradas vazias e normalizar `allowed` (remover espaços, `*.` inicial e `.` final).
  3. Se a whitelist normalizada estiver vazia, retornar **`false`** (fail-closed) — ou derivar exclusivamente do host exato de `prod_url`/`local_url` se definido, nunca retornando `true` incondicionalmente.
  4. Em `Database::create_asset` / `update_asset` (em `troia-core`), validar `name` não vazio, `scan_profile` em `["passive_prod", "active_local"]` e exigir `whitelist` não vazia quando `prod_url` ou `local_url` existir.

### AUD-02 · Cliente HTTP segue redirects para fora da whitelist e vaza `Cookie` entre hosts
- **Severidade:** Crítico
- **Arquivos:**
  - `crates/troia-core/src/auditors/mod.rs:65-71` (`build_http_client`)
  - `crates/troia-core/src/auditors/api_auth.rs:135-145` (`apply_session`)
- **Problema:**
  - `reqwest` segue até 10 redirects por padrão. Um alvo na whitelist respondendo `302 Location: http://169.254.169.254/...` ou `https://terceiro.com` faz o Troia requisitar destinos fora do escopo (SSRF).
  - O header manual `Cookie` adicionado em `apply_session` **não** é removido pelo `reqwest` em redirects cross-host, vazando cookies de User A/B.
  - `.unwrap_or_else(|_| reqwest::Client::new())` cria um cliente **sem timeout** em caso de erro.
- **Como corrigir:**
  1. Criar `build_http_client_for_asset(asset: &Asset) -> reqwest::Client` usando `reqwest::redirect::Policy::custom(...)` que valida cada hop com `is_url_in_whitelist(attempt.url().as_str(), &asset_clone)` e interrompe (`attempt.stop()`) se sair da whitelist ou mudar de host com credenciais.
  2. Adicionar `.connect_timeout(Duration::from_secs(5))` e evitar fallback para `Client::new()` sem timeout.

### AUD-03 · `active_local` faz fallback silencioso para `prod_url` e Pentest Lab / HAR ignoram `passive_prod`
- **Severidade:** Crítico
- **Arquivos:**
  - `crates/troia-core/src/orchestrator.rs:51-56` (`run_audit_with_progress`)
  - `src-tauri/src/main.rs:163-210` (`run_scan`), `344-358` (`import_har`), `550-564` (`run_pentest_check`)
  - `crates/troia-core/src/auditors/api_auth.rs:924, 976-1135` (`extract_har_requests`, `replay_har_entries`)
  - `crates/troia-core/src/auditors/attack_lab.rs` (`run_pentest_vector`)
- **Problema:**
  - Em `orchestrator.rs:52-53`, quando `profile == "active_local"` e `local_url` é `None`, o código faz fallback para `asset.prod_url`, rodando scans intrusivos em produção.
  - `run_scan` permite sobrescrever um asset `passive_prod` com `profile: Some("active_local")` sem validação.
  - `run_pentest_check` e `run_pentest_vector` não verificam `asset.scan_profile` (e preferem `prod_url`).
  - `replay_har_entries` reenvia métodos destrutivos (`POST`, `PUT`, `PATCH`, `DELETE`) **duas vezes** mesmo em `passive_prod`.
- **Como corrigir:**
  1. Em `orchestrator.rs`, para `profile == "active_local"`, usar **somente** `asset.local_url.as_deref()`. Se ausente (e sem `local_path`), retornar `Err(TroiaError::Validation(...))`.
  2. Validar `profile` contra `["passive_prod", "active_local"]` em `run_scan` e `troia_run_scan`, bloqueando escalação para `active_local` sem `local_url`.
  3. Em `replay_har_entries`, quando `asset.scan_profile != "active_local"`, restringir replay apenas a `GET`/`HEAD` (e impor limite de tamanho em `har_json`, ex.: 25 MB).
  4. Em `run_pentest_check` / `run_pentest_vector`, exigir `active_local` para vetores ativos (ou bloquear explicitamente em `passive_prod`).

### AUD-04 · Injeção de comando shell e `curl | sh` sem checksum em `install_tool_linux`
- **Severidade:** Crítico
- **Arquivo:** `crates/troia-core/src/tools.rs:97-175` (`install_tool_linux`)
- **Problema:**
  - `bin_dir_str`, `npm_dir` e `install_dir_str` (derivados de `XDG_DATA_HOME` / `HOME`) são interpolados diretamente em strings com aspas simples passadas para `bash -c`. Uma aspa simples no caminho quebra o quoting e executa comandos arbitrários.
  - `trivy` (linha 113) e `feroxbuster` (linha 164) executam `curl ... | sh` diretamente da branch mutável `main` sem verificação SHA-256.
- **Como corrigir:**
  1. Substituir `bash -c` com `format!()` por download direto via `reqwest`, validação de SHA-256 contra checksums fixados e extração via `Command::new("tar").args([...])` (passando `OsStr`, nunca via shell).
  2. Onde `bash -c` ainda for necessário (`uv`/`pipx`/`npm`), passar caminhos como argumentos posicionais (`bash -c '... "$1" ...' -- <path>`).

### AUD-05 · Credenciais em texto puro no SQLite com permissões abertas e vazadas no MCP `troia_list_assets`
- **Severidade:** Crítico
- **Arquivos:**
  - `crates/troia-core/src/db.rs:16-24, 117-132, 145-160`
  - `crates/troia-mcp/src/protocol.rs:150-153` (`call_tool("troia_list_assets")`)
- **Problema:**
  - `AssetAuthConfig` (`user_a_password`, `user_b_password`, tokens, cookies, `admin_token`) é salvo em texto puro em `~/.local/share/troia/troia.db` sem restringir permissões do diretório (`0700`) ou arquivo (`0600`).
  - `troia_list_assets` no MCP serializa o `Asset` completo, enviando todas as senhas e tokens em texto puro para o contexto/logs do agente de IA.
- **Como corrigir:**
  1. Ao criar/abrir o banco em `db.rs`, aplicar `0700` na pasta e `0600` no arquivo SQLite (Unix `PermissionsExt`).
  2. Em `troia-mcp/src/protocol.rs:150`, retornar um DTO sanitizado removendo senhas/tokens/cookies de `auth_config` (expondo apenas `auth_mode`, `login_url` e `has_credentials: bool`).
  3. Planejar criptografia em repouso de `auth_config` usando o keyring do SO (`secret-service` / crate `keyring`).

### AUD-06 · Content Security Policy desabilitada no Tauri (`"csp": null`)
- **Severidade:** Crítico
- **Arquivo:** `src-tauri/tauri.conf.json:27-29`
- **Problema:** Com `"csp": null`, qualquer XSS no frontend (ex.: via dados de scan/relatórios) pode carregar scripts externos e invocar diretamente comandos IPC privilegiados (`install_tool`, `run_scan`, `run_pentest_check`, `test_webhook`).
- **Como corrigir:** Definir uma CSP restritiva em `src-tauri/tauri.conf.json`:
  ```json
  "security": {
    "csp": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: asset: https://asset.localhost; font-src 'self' data:; connect-src ipc: http://ipc.localhost https://ipc.localhost; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
  }
  ```

### AUD-07 · Panic em runtime por slicing UTF-8 em `audit_web_bundles`
- **Severidade:** Crítico
- **Arquivo:** `crates/troia-core/src/auditors/bundles.rs:184, 234-237, 244` (`audit_web_bundles`)
- **Problema:** `&html[start..html.len().min(start + 24000)]` e `&after[..end]` usam índices de **byte** fixos (`24000`). Se cair no meio de um caractere UTF-8 multibyte (comum em páginas em português/Unicode), o Rust dá **panic** (`byte index is not a char boundary`) e derruba o scan.
- **Como corrigir:** Criar um helper `fn floor_char_boundary(s: &str, mut idx: usize) -> usize { idx = idx.min(s.len()); while idx > 0 && !s.is_char_boundary(idx) { idx -= 1; } idx }` e usar em ambos os slices.

### AUD-08 · Busca de scripts e source maps de terceiros fora da whitelist em `bundles.rs`
- **Severidade:** Crítico
- **Arquivo:** `crates/troia-core/src/auditors/bundles.rs:270-325, 391-392` (`audit_web_bundles`)
- **Problema:** `audit_web_bundles(base_url)` não recebe `Asset` nem valida `whitelist`. Todos os `<script src="...">` de CDNs/terceiros (Google, Stripe, Intercom) ou URLs SSRF são baixados junto com `.map`, violando a whitelist, consumindo o limite de 35 bundles e gerando falsos positivos atribuídos ao alvo.
- **Como corrigir:** Passar `asset: &Asset` para `audit_web_bundles` e filtrar todas as URLs de scripts e chunks com `is_url_in_whitelist(&url, asset)` antes de enfileirar ou baixar.

### AUD-09 · Bypass de whitelist no login automático e sondagem de API/GraphQL (`api_auth.rs`)
- **Severidade:** Crítico
- **Arquivo:** `crates/troia-core/src/auditors/api_auth.rs:16-36, 345-496, 734-898`
- **Problema:**
  - `login_with_password` envia `email` e `password` via POST para `login_url` absoluta sem validar `is_url_in_whitelist` (exfiltração de credenciais / SSRF).
  - `audit_runtime_api_auth` e os probes GraphQL (`line 860`) não validam URLs na whitelist.
  - Em `probe_discovered_routes_and_graphql` (`lines 759-779`), URLs inválidas (`Url::parse` falhando) pulam o bloco `if let Some(uhost)` e ainda assim entram em `candidates`.
- **Como corrigir:** Passar `asset: &Asset` para `login_with_password` e validar todas as URLs com `is_url_in_whitelist` antes de qualquer requisição; descartar URLs não parseáveis.

---

## Fase 2 — Alto (Scanners Falsos/Desconectados, Falsos Positivos/Negativos, SSRF e Bugs React)

### AUD-10 · 7 das 16 ferramentas externas em `tools.rs` não estão conectadas em `scanners.rs` ("Scanners não conectados")
- **Severidade:** Alto
- **Arquivos:**
  - `crates/troia-core/src/tools.rs:227-324` (`list_tool_statuses`)
  - `crates/troia-core/src/scanners.rs:333-526` (`run_recon_discovery`, `run_external_scanners`)
- **Problema:** `tools.rs` lista e permite instalar **16** scanners externos, mas `scanners.rs` só executa **9** (`gitleaks`, `trivy`, `semgrep`, `checkov`, `katana`, `feroxbuster`, `subfinder`, `nuclei`, `nmap`). Os outros **7** (`naabu`, `dnsx`, `httpx`, `testssl.sh`, `trufflehog`, `mitmdump`, `promptfoo`) nunca são invocados em lugar nenhum (há até um comentário `Subfinder + HTTPx` na linha 389 onde `httpx` não é chamado).
- **Como corrigir:** Conectar os scanners suportados (`httpx`, `dnsx`, `testssl.sh`, `trufflehog`, `naabu`) com parsers reais e controle de perfil (`passive_prod` vs `active_local`), ou marcar explicitamente na UI/modelo `ToolStatus` os que são manuais/em breve para não induzir o usuário a erro.

### AUD-11 · `passive_prod` ainda executa scanners ativos (`feroxbuster`, `nmap`, `katana`)
- **Severidade:** Alto
- **Arquivos:**
  - `crates/troia-core/src/scanners.rs:333-387, 483-520`
  - `crates/troia-core/src/orchestrator.rs:132-138`
- **Problema:** Mesmo com `profile == "passive_prod"`, o Troia dispara brute-force de diretórios (`feroxbuster -t 10`), port scan (`nmap -F --open`), spidering ativo (`katana -d 2 -jc`) e probes de API sem passar `profile`.
- **Como corrigir:** Restringir `feroxbuster` e `nmap` estritamente a `if profile == "active_local"`. Em `passive_prod`, limitar a recon passivo (`subfinder`, `nuclei -tags exposure,misconfig -rl 5`) e passar `profile` para `probe_discovered_routes_and_graphql` e `audit_runtime_api_auth`.

### AUD-12 · Injeção de flags CLI em `scanners.rs` e arquivos temporários previsíveis em `/tmp`
- **Severidade:** Alto
- **Arquivo:** `crates/troia-core/src/scanners.rs:354-359, 461-471, 513-519`
- **Problema:**
  - `lp` (`local_path`) e `host` são passados para `trivy`, `semgrep` e `nmap` sem `--` e sem validação contra strings começando com `-`.
  - `run_recon_discovery` escreve em `/tmp/troia_routes_wl.txt` (caminho fixo sujeito a symlink attack CWE-377 e colisão em scans simultâneos).
- **Como corrigir:** Canonicalizar `lp` (`std::fs::canonicalize`) garantindo ser diretório existente, validar caracteres de `host` e usar `--` antes de argumentos posicionais. Mover a wordlist para `~/.local/share/troia/wordlists/` (`0700`) ou usar `tempfile::NamedTempFile`.

### AUD-13 · Processos zumbis de scanners externos em timeout/cancelamento (`kill_on_drop` ausente)
- **Severidade:** Alto
- **Arquivo:** `crates/troia-core/src/scanners.rs:9-22` (`run_cmd_timeout`)
- **Problema:** `tokio::process::Command::output()` não mata o processo filho quando o `timeout` expira ou o future é cancelado. `nuclei`, `feroxbuster`, `nmap` e `semgrep` continuam rodando no sistema e atingindo o alvo.
- **Como corrigir:** Configurar `command.kill_on_drop(true)` antes de executar `command.output()`.

### AUD-14 · SSRF via Webhook URL não validada (`notify.rs` e `src-tauri`)
- **Severidade:** Alto
- **Arquivos:**
  - `crates/troia-core/src/notify.rs:6-39, 66`
  - `src-tauri/src/main.rs:626-640` (`save_webhook_url`, `test_webhook`)
- **Problema:** `webhook_url` aceita qualquer esquema/IP (ex.: `http://127.0.0.1:...`, `http://169.254.169.254/...`), segue redirects por padrão e detecta Discord por substring (`url.contains("discordapp.com")`).
- **Como corrigir:** Validar com `Url::parse` exigindo `https`, bloquear IPs loopback/link-local/privados, desabilitar redirects (`.redirect(Policy::none())`) e verificar `parsed.host_str()` para Discord/Slack.

### AUD-15 · Falsos positivos graves em IDOR/BOLA e BFLA (`/api/admin`) em `api_auth.rs`
- **Severidade:** Alto
- **Arquivo:** `crates/troia-core/src/auditors/api_auth.rs:406-493, 1086-1134`
- **Problema:**
  - Em `audit_runtime_api_auth` e `replay_har_entries`, qualquer `HTTP 200` com JSON iniciando com `{` retornado para User B vira **Crítico (IDOR/BOLA)** — mesmo para endpoints públicos (`/api/products`), próprios do User B (`/api/me`) ou erros (`{"error": "not found"}`).
  - O check de BFLA em `/api/admin` só verifica `status.is_success()`, gerando falso positivo **Crítico** em qualquer SPA com fallback `/* -> index.html` (HTTP 200 HTML).
- **Como corrigir:**
  1. Ignorar IDOR se a requisição sem autenticação já retornou `200` com corpo equivalente, descartar JSONs de erro (`{"error": ...}`) e comparar se o payload do User B realmente expõe dados privados do User A (ou IDs pertencentes ao User A).
  2. Em `/api/admin`, rejeitar respostas `text/html` / `<!doctype` / `<html` e validar contra uma rota inexistente de baseline (`/api/nonexistent-troia-probe`).

### AUD-16 · Falsos positivos em detecção de segredos e vazamentos SSR (`bundles.rs`)
- **Severidade:** Alto
- **Arquivo:** `crates/troia-core/src/auditors/bundles.rs:117-152, 183-268`
- **Problema:**
  - `find_secret_matches` dispara **Crítico** para substrings genéricas como `"service_role"`, `"AKIA"`, `"postgres://"` em mensagens de erro, tipos TS ou código minificado, e dá `break` no primeiro match (escondendo chaves reais depois).
  - Checks em `__NEXT_DATA__` / RSC buscam `"cpf"`, `"credit_card"` como substring no HTML inteiro, disparando em labels de formulário (`"Digite seu CPF"`).
- **Como corrigir:** Validar formato real com regex/estrutura (`AKIA[0-9A-Z]{16}`, `sk_live_[0-9a-zA-Z]{24,}`, `postgres(ql)?://[^:\s]+:[^@\s]+@`, JWT decodificado com `"role":"service_role"`). Para `__NEXT_DATA__`, fazer parse do JSON e verificar chaves com valores não vazios.

### AUD-17 · Falso negativo no Supabase quando há >= 15 RPCs e bypass de escopo/JWT em `database.rs`
- **Severidade:** Alto
- **Arquivo:** `crates/troia-core/src/auditors/database.rs:8-57, 168-171, 410-438`
- **Problema:**
  - `paths.keys().take(15)` roda **antes** do filtro `if path_key == "/" || path_key.starts_with("/rpc/")`, pulando **todas as tabelas** se existirem >= 15 RPCs.
  - `extract_supabase_creds` associa a primeira URL `.supabase.co` ao primeiro `eyJ...` encontrado em qualquer lugar sem checar `"iss": "supabase"`, podendo enviar JWTs de terceiros para o Supabase.
  - `extract_firebase_rtdb_url` ignora endpoints modernos `*.firebasedatabase.app`.
- **Como corrigir:** Aplicar `.filter(|k| *k != "/" && !k.starts_with("/rpc/")).take(15)`; validar payload do JWT (`iss == "supabase"`) antes de usar; adicionar suporte a `.firebasedatabase.app`.

### AUD-18 · Evidências marcadas como `masked: true` armazenam cookies e `.env` em texto puro
- **Severidade:** Alto
- **Arquivos:**
  - `crates/troia-core/src/auditors/headers.rs:164-170, 257-266`
  - `crates/troia-core/src/auditors/attack_lab.rs:30, 509`
- **Problema:** `Set-Cookie` completos e linhas brutas de `.env` (`DATABASE_URL=...`) são gravados sem mascaramento dentro de `payload_json` e `headers_preview` com `masked: true`.
- **Como corrigir:** Mascarar o valor de cada cookie (manter apenas `nome=***; flags`) e mascarar os valores após `=` em `.env` usando `mask_secret` antes de persistir.

### AUD-19 · `retest_finding` (MCP e Tauri) marca vulnerabilidades ativas como `fixed` erroneamente
- **Severidade:** Alto
- **Arquivos:**
  - `crates/troia-mcp/src/protocol.rs:223-260`
  - `src-tauri/src/main.rs:302-326`
- **Problema:**
  - No MCP, `troia_retest_finding` chama `run_native_audit_for_asset` (`include_external = false`). Para achados de `gitleaks`, `trivy`, `semgrep`, `nuclei`, `nmap` ou `har_replay`, o scanner nunca roda, `still_present` é `false` e o achado é marcado como `fixed`.
  - No Tauri e no MCP, se o alvo estiver offline/timeout durante o retest, os auditores retornam vetor vazio e o achado é falsamente marcado como `fixed`; além disso, `let _ = persist_scan_results(...)` descarta erros do SQLite.
- **Como corrigir:** Respeitar `finding.tool` no MCP (rodar `include_external = true` quando aplicável e recusar retest automático para `har_replay`), validar conectividade do alvo antes de concluir `fixed`, e propagar erros de `persist_scan_results` / `update_finding_status`.

### AUD-20 · `headers_ratelimit` sequencial com falso positivo em queda de rede e `cookie_xray` ignorando `custom_path`
- **Severidade:** Alto
- **Arquivo:** `crates/troia-core/src/auditors/attack_lab.rs:245-373, 506, 526, 572-628`
- **Problema:**
  - `headers_ratelimit` envia 8 `HEAD` sequenciais (não testa burst), marca vulnerável (`status_code: 0`) se todas as 8 requisições falharem por rede, cobra HSTS em `http://` e CSP em `HEAD`.
  - `cookie_xray`, `open_redirect`, `clickjacking` e `headers_ratelimit` ignoram `custom_path` (mesmo `cookie_xray` sugerindo na UI testar a rota de login em `Rota Específica`).
- **Como corrigir:** Executar o burst com `join_all`, retornar erro/inconclusivo se `statuses.is_empty()`, exigir HSTS apenas em `https://`, checar CSP/HSTS em `GET` e honrar `custom_path` (validado na whitelist) nesses vetores.

### AUD-21 · Leitura arbitrária de arquivos e OOM DoS em `troia_import_har` (MCP)
- **Severidade:** Alto
- **Arquivo:** `crates/troia-mcp/src/protocol.rs:300-315`
- **Problema:** `std::fs::read_to_string(har_path)` lê qualquer arquivo/FIFO (`/dev/zero`, arquivos sensíveis, arquivos multi-GB) sem verificar tipo regular, extensão `.har`/`.json` ou limite de tamanho.
- **Como corrigir:** Checar `metadata.is_file()`, extensão `.har`/`.json` e `metadata.len() <= 50 * 1024 * 1024` antes de ler.

### AUD-22 · `<iframe>` sem sandbox em Clickjacking PoC e `sandbox="allow-same-origin"` no viewer de relatórios HTML
- **Severidade:** Alto
- **Arquivos:**
  - `src/pages/AttackLabView.tsx:320-324`
  - `src/pages/ReportsView.tsx:408-413`
- **Problema:**
  - O `<iframe>` do PoC de Clickjacking não tem `sandbox`, `referrerPolicy` nem validação de protocolo `http:`/`https:`, permitindo que o alvo redirecione `window.top` e sequestre a webview do Tauri.
  - O `<iframe>` de `ReportsView` usa `sandbox="allow-same-origin"` em `srcDoc`, colocando HTML não confiável na mesma origem do app Tauri.
- **Como corrigir:** Validar protocolo `http:`/`https:` em `AttackLabView` e usar `sandbox=""` + `referrerPolicy="no-referrer"` em ambos os iframes.

### AUD-23 · Vazamento de listener Tauri no `StrictMode`, race condition no drawer de Findings e promises sem `try/catch`
- **Severidade:** Alto
- **Arquivos:**
  - `src/components/apple/ActivityContext.tsx:65-81` (`listen("troia://scan-progress")`)
  - `src/pages/FindingsView.tsx:68-69, 96-114, 133-157`
  - `src/App.tsx:319-322`, `src/pages/AssetsView.tsx:185-203, 356, 412-449`, `src/pages/ReportsView.tsx:154-161`, `src/pages/SettingsView.tsx:52-74, 104-111`
- **Problema:**
  - No `React.StrictMode`, o cleanup de `ActivityContext` roda antes da Promise de `listen()` resolver, duplicando o listener permanentemente.
  - `openDetail` em `FindingsView` não cancela requisições anteriores (clique A → B pode sobrescrever B com A) e guarda snapshot `Finding` em vez de `selectedId`.
  - Vários handlers `async` não têm `try/catch` (e `toggleWebhook` não reverte estado otimista em erro).
- **Como corrigir:** Usar flag `disposed` no cleanup de `listen()`, trocar `selected` por `selectedId` + `useEffect` cancelável em `FindingsView`, e envolver handlers IPC/clipboard em `try/catch` com toast de erro e rollback em `toggleWebhook`.

---

## Fase 3 — Médio (Performance, SQLite, Precisão de Parsers, SARIF e MCP)

### AUD-24 · `parse_trivy_json` corta `.take(40)` antes de filtrar severidade (descarta CVEs Críticos/Altos)
- **Severidade:** Médio
- **Arquivo:** `crates/troia-core/src/scanners.rs:63-115`
- **Problema:** `.take(40)` ocorre antes do `if sev_raw != "critical" && sev_raw != "high"`. Se as primeiras 40 entradas forem `LOW`/`MEDIUM`, todos os `CRITICAL`/`HIGH` subsequentes somem. `Misconfigurations` também é ignorado.
- **Como corrigir:** Filtrar `critical`/`high` antes de `.take(40)` (priorizando `critical`) e parsear `res["Misconfigurations"]`.

### AUD-25 · `parse_nmap_open_ports` rotula qualquer servidor web 80/443 como Cloudflare e `gitleaks` falha sem `.git`
- **Severidade:** Médio
- **Arquivo:** `crates/troia-core/src/scanners.rs:215-223, 442-459`
- **Problema:**
  - `only_cf_edge_ports` retorna `true` para qualquer host que exponha apenas 80/443, gerando falso rótulo de Cloudflare.
  - `gitleaks detect` sem `--no-git` falha silenciosamente em pastas locais sem `.git`.
- **Como corrigir:** Só rotular Cloudflare com evidência real (headers/DNS ou todas as portas edge); checar `Path::new(lp).join(".git").exists()` e adicionar `"--no-git"` quando ausente.

### AUD-26 · SQLite sem `busy_timeout`, sem índices secundários, sem transações e escrita a cada `open()`
- **Severidade:** Médio
- **Arquivos:** `crates/troia-core/src/db.rs:23-73, 323-371, 411-663`, `crates/troia-core/migrations/001_init.sql`, `crates/troia-core/src/orchestrator.rs:182-255`
- **Problema:**
  - Acesso simultâneo entre Tauri e `troia-mcp` gera `SQLITE_BUSY` imediato.
  - `Database::open()` executa DDL e `DELETE FROM discovered_routes ...` a cada chamada MCP.
  - Faltam índices em `findings(asset_id, fingerprint)`, `evidence(finding_id)`, `findings(severity, status)`, `discovered_routes(asset_id)`.
  - Operações multi-statement (`upsert_finding`, `persist_scan_results_full`, `clear_asset_results`) rodam sem transação.
  - `get_dashboard_stats` faz 8 queries `COUNT(*)` separadas.
- **Como corrigir:** Configurar `conn.busy_timeout(Duration::from_secs(5))`, versionar migração com `PRAGMA user_version`, criar os índices acima, envolver escritas multi-statement em transações explícitas e consolidar `get_dashboard_stats` em uma query com `SUM(CASE WHEN ...)`.

### AUD-27 · Leituras de body HTTP sem limite de tamanho e loops HTTP sequenciais lentos
- **Severidade:** Médio
- **Arquivos:** `crates/troia-core/src/auditors/{headers,bundles,api_auth,database,fingerprint,attack_lab}.rs`
- **Problema:** `resp.text().await` carrega respostas gigantes (bundles/source maps de dezenas de MB) inteiras na RAM, e dezenas de probes (até 70 em `bundles.rs`, 40 em `api_auth.rs`, 15 em `database.rs`) rodam sequencialmente.
- **Como corrigir:** Criar `read_body_limited(resp, max_bytes)` em `auditors/mod.rs` usando `resp.chunk().await` (ex.: 256 KB para HTML/API, 2 MB por JS) e usar concorrência limitada (`buffer_unordered(6)` / `tokio::join!`).

### AUD-28 · I/O síncrono bloqueante em `async fn` (`std::fs` e SQLite nas worker threads do Tokio)
- **Severidade:** Médio
- **Arquivos:**
  - `crates/troia-core/src/auditors/database.rs:410-426`, `fingerprint.rs:397-420`
  - `src-tauri/src/main.rs:218-241, 546`
- **Problema:** Leituras/escritas síncronas (`std::fs::read_to_string`, `std::fs::write`, escritas pesadas SQLite) bloqueiam threads do runtime Tokio.
- **Como corrigir:** Usar `tokio::fs::write` em `download_report_as` e mover I/O síncrono de filesystem/SQLite pesado para `tokio::task::spawn_blocking`.

### AUD-29 · Falta de deduplicação em memória e cancelamento não propagado em `orchestrator.rs` / `src-tauri`
- **Severidade:** Médio
- **Arquivos:** `crates/troia-core/src/orchestrator.rs:30-160, 182-245`, `src-tauri/src/main.rs:178-215, 328-336`
- **Problema:**
  - `all_findings` e `chained_urls` não são deduplicados antes de persistir/sondar, inflando contadores e notificações.
  - `cancel_flag` não é passado para `run_external_scanners` (pode travar cancelamento por minutos).
  - Em `src-tauri`, `cancellations` indexado só por `asset.id` colide se dois scans rodarem juntos no mesmo asset e não usa `Drop` guard.
- **Como corrigir:** Deduplicar `all_findings` por `fingerprint` e `chained_urls` por URL; propagar `cancel_flag` para `run_cmd_timeout` com `tokio::select!`; bloquear scans duplicados no mesmo `asset_id` e usar RAII `Drop` guard no mapa de cancelamento.

### AUD-30 · Estrutura SARIF 2.1.0 inválida em `reports.rs`
- **Severidade:** Médio
- **Arquivo:** `crates/troia-core/src/reports.rs:524-563` (`generate_sarif_report`)
- **Problema:** `ruleId` usa `f.fingerprint` (hash por instância), `runs[0].tool.driver.rules` não é preenchido e `file_location` com `:linha` é embutido diretamente em `artifactLocation.uri`.
- **Como corrigir:** Gerar `ruleId` por classe de regra, popular `tool.driver.rules`, mover `f.fingerprint` para `partialFingerprints` e separar `:linha` em `region.startLine`.

### AUD-31 · Não conformidade JSON-RPC 2.0 e bloqueio head-of-line no `troia-mcp`
- **Severidade:** Médio
- **Arquivos:** `crates/troia-mcp/src/main.rs:16-31`, `crates/troia-mcp/src/protocol.rs:175-196, 330-377`
- **Problema:** JSON inválido é ignorado silenciosamente em vez de retornar `-32700`; `jsonrpc: "2.0"` e `params.name` não são validados (`-32600`/`-32602`); `troia_update_finding` aceita qualquer `status` e retorna `updated: true` mesmo se `0` linhas forem alteradas; `troia_run_scan` bloqueia `ping` e outras requisições na loop do `stdin`.
- **Como corrigir:** Retornar códigos JSON-RPC padrão (`-32700`, `-32600`, `-32602`), validar `status`/`profile` e checar `rows_affected > 0`, e despachar requisições concorrentes com `tokio::spawn` + `Mutex` no `stdout`.

### AUD-32 · Bugs de lógica nos auditores (`bundles.rs`, `headers.rs`, `database.rs`, `fingerprint.rs`, `supply_chain.rs`, `attack_lab.rs`, `api_auth.rs`)
- **Severidade:** Médio
- **Arquivos & Detalhes:**
  - `bundles.rs:391`: `format!("{}.map", js_url)` quebra quando há query string (`app.js?v=1.map`). Parsear com `Url` e anexar `.map` ao `path()`.
  - `api_auth.rs:869` & `attack_lab.rs:259`: GraphQL introspection dá falso positivo em erro HTTP 200 mencionando `__schema` e `types`. Validar JSON `data.__schema.types` não vazio.
  - `attack_lab.rs:73, 158, 631`: `cp.starts_with("http")` trata caminhos relativos como `/http-metrics` como URL absoluta. Usar `starts_with("http://") || starts_with("https://")`.
  - `attack_lab.rs:424-503, 572-628`: `dev_leftovers` e `open_redirect` reportam `status_code: 200` "limpo" mesmo quando todas as requisições falharam por rede; `open_redirect` não detecta `//example.com` nem query strings já existentes.
  - `attack_lab.rs:738, 765-777`: `analyze_defacement_surface` dá falso positivo em `style-src 'unsafe-inline'` e exige SRI para `<script>` same-origin.
  - `database.rs:303-334, 353-379`: `audit_open_db_ports` conecta em localhost antes de filtrar e esquece `::1`; `audit_local_sql_migrations` avalia `SECURITY DEFINER` no arquivo inteiro em vez de por statement SQL.
  - `headers.rs:114-116, 148-174`: exige `X-Frame-Options` mesmo com `CSP frame-ancestors`; casa `session`/`auth` no header inteiro (ex.: `Path=/auth`), não checa `Secure` em HTTPS e para no primeiro cookie (`break`).
  - `fingerprint.rs:47, 120-278`: busca `"github.com"`, `"php"`, `"ubuntu"` em todos os headers concatenados (inclusive CSP/ETags) e aloca `js_text.to_lowercase()` inteiro.
  - `supply_chain.rs:46-138`: marca `docker://...@sha256:<64>` como unpinned, não remove comentários `#` inline no YAML e só checa `preinstall`/`postinstall` (faltando `install`, `prepare`, `prepublishOnly`).
  - `api_auth.rs:137, 217, 415`: enviar `"Bearer "` no token gera `"Bearer Bearer ..."`; `read_dir` sem sort torna `.take(400)` não determinístico; IDOR só substitui `[id]` (ignora `:id` do Express).

### AUD-33 · Fallback silencioso de escrita em `download_report_as` e bug de `asset_id` inválido em `build_report_payload`
- **Severidade:** Médio
- **Arquivo:** `src-tauri/src/main.rs:380-445, 510-547`
- **Problema:**
  - Se `zenity` não estiver instalado ou falhar com código != 1, `download_report_as` grava o arquivo no disco sem confirmação (e pode gravar no CWD se `download_dir`/`home_dir` forem `None`).
  - Em `build_report_payload`, um `asset_id` inexistente gera relatório inconsistente com nome `"Geral"` e stacks de todos os assets, além de duplicar o conteúdo inteiro via `format!("{}::{}", ext, content)`.
- **Como corrigir:** Migrar para `tauri-plugin-dialog` (ou retornar erro se `zenity` falhar), retornar `Err` se `asset_id` não existir e usar uma `struct ReportPayload` tipada.

### AUD-34 · Bundle JS monolítico (>515 KB), Contexts sem `useMemo` e tabelas sem paginação
- **Severidade:** Médio
- **Arquivos:** `src/App.tsx:9-15`, `vite.config.ts`, `src/components/apple/{ActivityContext,AppleToast}.tsx`, `src/lib/i18n.tsx`, `src/pages/{DashboardView,FindingsView}.tsx`
- **Problema:**
  - Todas as 7 páginas são importadas de forma eager (chunk único de ~526 KB).
  - `ActivityContext`, `AppleToastProvider` e `I18nProvider` recriam `value={{ ... }}` a cada render (cada evento de progresso do scan re-renderiza a árvore inteira).
  - `DashboardView` recomputa métricas/badges e `FindingsView` roda `JSON.stringify(JSON.parse(...))` a cada render sem `useMemo`; tabelas de Findings e Rotas não têm paginação.
- **Como corrigir:** Usar `React.lazy` + `<Suspense>` e `manualChunks` no `vite.config.ts`; memoizar `value` dos contexts e isolar estado de progresso/logs do `ActivityContext`; memoizar cálculos pesados e adicionar paginação.

### AUD-35 · Bugs de estado e privacidade no Frontend (`selectedIds`, `AttackLabView`, `admin_token`, `mediaMode`)
- **Severidade:** Médio
- **Arquivos:**
  - `src/pages/FindingsView.tsx:70, 125-131, 360`, `src/pages/ReportsView.tsx:37, 125-131`
  - `src/pages/AttackLabView.tsx:91-138`
  - `src/pages/AssetsView.tsx:152, 624-653`
  - `src/pages/SettingsView.tsx:251-256`, `src/App.tsx:266`
- **Problema:**
  - Mudar filtros em `FindingsView` não limpa `selectedIds`, permitindo apagar/alterar linhas ocultas.
  - Trocar de asset em `AttackLabView` mantém resultados do asset anterior (e permite trocar durante execução).
  - Editar um asset em `AssetsView` sobrescreve `admin_token` com `null`.
  - Inputs de tokens/cookies/webhooks usam `type="text"` sem `media-sensitive`, e URLs em Tasks/Settings/Findings drawer não ficam borradas no Modo Privacidade.
  - `.catch(() => {})` em `App.tsx`, `ReportsView.tsx` e `SettingsView.tsx` escondem falhas reais do Tauri.
  - Timers `setTimeout` em `AppleToast.tsx` e `ActivityContext.tsx` não são limpos no unmount.
- **Como corrigir:** Filtrar `selectedIds` ao mudar filtros; limpar resultados e travar seletor durante check no `AttackLabView`; preservar `admin_token` ao editar; usar `type="password"` + `media-sensitive`; exibir toast em erros reais do Tauri e limpar `setTimeout` com `useRef`.

---

## Fase 4 — Baixo (Higiene, Relatórios, UX e i18n)

### AUD-36 · `escape_html` não escapa `'` e Markdown quebra com `|` / ```` ``` ````
- **Arquivo:** `crates/troia-core/src/reports.rs:185-272, 565-570`
- **Correção:** Adicionar `.replace('\'', "&#39;")` em `escape_html`, sanitizar `|`/`\n` em células Markdown, usar fences dinâmicas em blocos de remediação e indicar quando listas de rotas forem truncadas em 60 itens.

### AUD-37 · Bugs menores em `tools.rs`, `notify.rs` e `db.rs`
- **Arquivos:**
  - `crates/troia-core/src/tools.rs:78-95, 186-191, 344`: `install_tool_linux("testssl")` falha na verificação final (normalizar para `"testssl.sh"`); `check_binary` sem timeout e `h.join().unwrap()`; URLs hardcoded para `amd64`.
  - `crates/troia-core/src/notify.rs:67-131`: truncar embeds do Discord (título <= 256 chars, fields <= 1024 chars) para evitar HTTP 400.
  - `crates/troia-core/src/db.rs:188-195, 706-725`: `list_reports` carrega blobs gigantes de `content` sem necessidade; `list_findings` não escapa `%` e `_` no `LIKE`.

### AUD-38 · Caminhos/versões hardcoded e validações menores em `src-tauri` e `auditors`
- **Arquivos:**
  - `src-tauri/src/main.rs:77-82, 125-140, 582-615, 653-659`: validar `status` em `update_finding_status`; remover caminho pessoal `/home/rhuann/...` em `get_mcp_info`; evitar colisão de timestamp de 1s em `export_report_file`; só definir `GDK_BACKEND=x11` se não estiver definido; explicitar `"label": "main"` em `tauri.conf.json`.
  - `crates/troia-core/src/auditors/bundles.rs:336-341`, `attack_lab.rs:112-128, 533-568`, `api_auth.rs:593-615, 682`: verificar proximidade em `localStorage.setItem`; ignorar rotas públicas em `auth_bypass`; validar `len % 4 == 1` em `decode_base64url` e tipo numérico em `exp`.

### AUD-39 · Polimento de UX, Acessibilidade, i18n e Limpeza no Frontend
- **Arquivos:**
  - `src/lib/i18n.tsx` & `src/pages/*`: completar tradução `pt-BR`/`en` nos textos internos de tabelas, modais, `VECTORS`, `explainImpact` e formatação `toLocaleString(lang)`.
  - `src/pages/DashboardView.tsx:429-443`: card "Rotas Mapeadas" navega para `"reports"` em vez de `"tasks"`.
  - `src/components/apple/CommandPalette.tsx`: renderizar `t("palette.empty")`, fechar no `Escape` global e suportar `ArrowUp`/`ArrowDown`.
  - `src/pages/{DashboardView,ReportsView}.tsx`: adicionar `Escape` e `role="dialog"` nos modais inline; usar `JSON.stringify` em `SettingsView.tsx:95-102`.
  - `src/pages/{AssetsView,FindingsView,ReportsView}.tsx`: adicionar modal de confirmação antes de apagar/limpar dados; diferenciar estado vazio vs filtro sem resultados e incluir `"info"` no filtro de severidade em `FindingsView`.
  - `src/index.css:189-202`, `src/components/layout/Sidebar.tsx:131`, `package.json:13,15,20`: incluir `.apple-glass-modal` em `prefers-reduced-transparency`, sincronizar versão exibida (`v0.1.1`) e remover dependências não usadas (`@tanstack/react-table`, `clsx`, `tailwind-merge` — ou adotar `@tanstack/react-table` na paginação).

---

## Checklist de Verificação Pós-Correção

Após cada lote de correções, validar obrigatoriamente:
```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
npm run build
```
