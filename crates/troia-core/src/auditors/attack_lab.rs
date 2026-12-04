use super::{build_http_client, is_url_in_whitelist};
use crate::models::{Asset, PentestCheckResult, RouteRecord};
use reqwest::Method;
use serde_json::json;
use std::time::Instant;

fn pick_base_url(asset: &Asset) -> Option<String> {
    asset
        .prod_url
        .as_deref()
        .or(asset.local_url.as_deref())
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
}

fn collect_headers(resp: &reqwest::Response) -> Vec<String> {
    let interesting = [
        "server",
        "access-control-allow-origin",
        "access-control-allow-credentials",
        "access-control-allow-methods",
        "allow",
        "content-type",
        "x-frame-options",
        "content-security-policy",
        "strict-transport-security",
        "x-ratelimit-limit",
        "x-ratelimit-remaining",
        "retry-after",
    ];
    resp.headers()
        .iter()
        .filter(|(k, _)| interesting.contains(&k.as_str().to_lowercase().as_str()))
        .filter_map(|(k, v)| v.to_str().ok().map(|vs| format!("{}: {}", k, vs)))
        .collect()
}

/// Runs a non-destructive, whitelist-restricted active verification check ("Pentest Lab")
/// against the selected asset to observe how the target reacts to common security vectors.
pub async fn run_pentest_vector(
    asset: &Asset,
    vector: &str,
    routes: &[RouteRecord],
    custom_path: Option<&str>,
) -> Result<Vec<PentestCheckResult>, String> {
    let base = pick_base_url(asset)
        .ok_or_else(|| "Este asset não possui URL local ou de produção cadastrada.".to_string())?;
    if !is_url_in_whitelist(&base, asset) {
        return Err(format!("URL '{}' está fora da whitelist do asset.", base));
    }

    let client = build_http_client();
    let mut results = Vec::new();

    match vector {
        "auth_bypass" => {
            let mut targets: Vec<String> = routes
                .iter()
                .filter(|r| {
                    r.asset_id == asset.id
                        && (r.response_shape.starts_with("[api]")
                            || r.response_shape.starts_with("[auth]")
                            || r.response_shape.starts_with("[admin]")
                            || r.response_shape.starts_with("[data]"))
                })
                .map(|r| r.url.clone())
                .take(8)
                .collect();

            if let Some(cp) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
                let url = if cp.starts_with("http") {
                    cp.to_string()
                } else {
                    format!("{}/{}", base, cp.trim_start_matches('/'))
                };
                if is_url_in_whitelist(&url, asset) {
                    targets.insert(0, url);
                }
            }

            if targets.is_empty() {
                for p in ["/api/users", "/api/admin", "/api/orders", "/api/profile", "/admin"] {
                    targets.push(format!("{}{}", base, p));
                }
            }

            for url in targets.into_iter().take(8) {
                if !is_url_in_whitelist(&url, asset) {
                    continue;
                }
                let start = Instant::now();
                if let Ok(resp) = client.get(&url).send().await {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status().as_u16() as i64;
                    let hdrs = collect_headers(&resp);
                    let ct = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_lowercase();
                    let body = resp.text().await.unwrap_or_default();
                    let trimmed = body.trim_start();
                    let leaks_json = status == 200
                        && (ct.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('['));

                    results.push(PentestCheckResult {
                        vector: "auth_bypass".into(),
                        title: if leaks_json {
                            "Rota respondeu JSON 200 sem autenticação".into()
                        } else {
                            format!("Rota reagiu com HTTP {}", status)
                        },
                        target_url: url,
                        status_code: status,
                        latency_ms,
                        vulnerable: leaks_json,
                        severity: if leaks_json { "high".into() } else { "info".into() },
                        reaction_summary: if leaks_json {
                            format!("HTTP 200 JSON sem cookie/Bearer ({} bytes).", body.len())
                        } else if status == 401 || status == 403 {
                            "Acesso bloqueado corretamente sem sessão (401/403).".into()
                        } else {
                            format!("Status {} ({} bytes).", status, body.len())
                        },
                        impact_explanation: "Rotas de API/Admin que retornam JSON sem token permitem que qualquer visitante leia dados internos ou enumere registros.".into(),
                        recommendation: "Exija middleware de autenticação/sessão no backend para retornar 401/403 quando não houver usuário logado.".into(),
                        headers_preview: hdrs,
                    });
                }
            }
        }
        "storage_cors" => {
            // Non-destructive verification: checks OPTIONS methods, public bucket listing, and CORS reflection
            // NEVER uploads, overwrites or alters files on the target.
            let probe_paths = [
                "",
                "/api/upload",
                "/upload",
                "/storage/v1/bucket",
                "/assets",
                "/media",
            ];
            let mut candidates: Vec<String> = probe_paths
                .iter()
                .map(|p| format!("{}{}", base, p))
                .collect();
            if let Some(cp) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
                let url = if cp.starts_with("http") {
                    cp.to_string()
                } else {
                    format!("{}/{}", base, cp.trim_start_matches('/'))
                };
                if is_url_in_whitelist(&url, asset) {
                    candidates.insert(0, url);
                }
            }

            for url in candidates.into_iter().take(6) {
                if !is_url_in_whitelist(&url, asset) {
                    continue;
                }
                let start = Instant::now();
                let resp = client
                    .request(Method::OPTIONS, &url)
                    .header("Origin", "https://external-audit.example")
                    .header("Access-Control-Request-Method", "PUT")
                    .send()
                    .await;

                if let Ok(r) = resp {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = r.status().as_u16() as i64;
                    let hdrs = collect_headers(&r);
                    let acao = r
                        .headers()
                        .get("access-control-allow-origin")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let acac = r
                        .headers()
                        .get("access-control-allow-credentials")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let allow = r
                        .headers()
                        .get("allow")
                        .and_then(|v| v.to_str().ok())
                        .or_else(|| {
                            r.headers()
                                .get("access-control-allow-methods")
                                .and_then(|v| v.to_str().ok())
                        })
                        .unwrap_or("");

                    let cors_reflected = acao == "https://external-audit.example"
                        || (acao == "*" && acac.eq_ignore_ascii_case("true"));
                    let risky_methods = allow.to_uppercase().contains("PUT")
                        || allow.to_uppercase().contains("DELETE")
                        || allow.to_uppercase().contains("TRACE");
                    let vuln = cors_reflected || (risky_methods && acao == "*");

                    results.push(PentestCheckResult {
                        vector: "storage_cors".into(),
                        title: if vuln {
                            "CORS / Métodos Permissivos Detectados (OPTIONS)".into()
                        } else {
                            "Verificação não-destrutiva de Upload/CORS/Métodos".into()
                        },
                        target_url: url,
                        status_code: status,
                        latency_ms,
                        vulnerable: vuln,
                        severity: if cors_reflected {
                            "high".into()
                        } else if vuln {
                            "medium".into()
                        } else {
                            "info".into()
                        },
                        reaction_summary: format!(
                            "OPTIONS -> HTTP {} | Allow: '{}' | ACAO: '{}' | ACAC: '{}'",
                            status,
                            if allow.is_empty() { "-" } else { allow },
                            if acao.is_empty() { "-" } else { acao },
                            if acac.is_empty() { "-" } else { acac }
                        ),
                        impact_explanation: "Se um endpoint de mídia/upload ou storage aceitar PUT/DELETE ou refletir Origin com credenciais, terceiros podem tentar alterar imagens/arquivos ou ler respostas autenticadas.".into(),
                        recommendation: "Restrinja Access-Control-Allow-Origin à sua lista exata de domínios, desabilite PUT/DELETE/TRACE públicos e exija auth + validação de MIME/assinatura no upload.".into(),
                        headers_preview: hdrs,
                    });
                }
            }
        }
        "db_graphql" => {
            // Non-destructive GraphQL introspection & Supabase/Firebase public endpoint check
            for gql_path in ["/graphql", "/api/graphql"] {
                let url = format!("{}{}", base, gql_path);
                let start = Instant::now();
                if let Ok(resp) = client
                    .post(&url)
                    .json(&json!({ "query": "{ __schema { types { name } } }" }))
                    .send()
                    .await
                {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status().as_u16() as i64;
                    let hdrs = collect_headers(&resp);
                    let body = resp.text().await.unwrap_or_default();
                    let open_gql = status == 200 && body.contains("__schema") && body.contains("types");
                    results.push(PentestCheckResult {
                        vector: "db_graphql".into(),
                        title: if open_gql {
                            format!("GraphQL Introspection Aberta ({})", gql_path)
                        } else {
                            format!("GraphQL {} protegido/indisponível", gql_path)
                        },
                        target_url: url,
                        status_code: status,
                        latency_ms,
                        vulnerable: open_gql,
                        severity: if open_gql { "medium".into() } else { "info".into() },
                        reaction_summary: if open_gql {
                            "Query __schema retornou o mapa completo de tipos e queries sem login.".into()
                        } else {
                            format!("Respondeu HTTP {} sem expor __schema.", status)
                        },
                        impact_explanation: "Com Introspection ativa, qualquer pessoa mapeia todas as tabelas, campos sensíveis e mutations do backend.".into(),
                        recommendation: "Desative GraphQL Introspection em produção e exija autenticação nas queries/mutations.".into(),
                        headers_preview: hdrs,
                    });
                }
            }

            // Also check Supabase REST / OpenAPI exposure if local/prod exposes it
            for rest_path in ["/rest/v1/", "/api/health", "/swagger.json", "/openapi.json"] {
                let url = format!("{}{}", base, rest_path);
                let start = Instant::now();
                if let Ok(resp) = client.get(&url).send().await {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status().as_u16() as i64;
                    let hdrs = collect_headers(&resp);
                    let body = resp.text().await.unwrap_or_default();
                    let exposes_schema = status == 200
                        && (body.contains("\"openapi\"") || body.contains("\"swagger\"") || body.contains("\"paths\""));
                    if exposes_schema || status == 200 {
                        results.push(PentestCheckResult {
                            vector: "db_graphql".into(),
                            title: if exposes_schema {
                                format!("Schema OpenAPI/REST Exposto ({})", rest_path)
                            } else {
                                format!("Endpoint {} respondeu HTTP {}", rest_path, status)
                            },
                            target_url: url,
                            status_code: status,
                            latency_ms,
                            vulnerable: exposes_schema,
                            severity: if exposes_schema { "medium".into() } else { "info".into() },
                            reaction_summary: if exposes_schema {
                                "Especificação de rotas/schemas pública (HTTP 200).".into()
                            } else {
                                format!("HTTP {} ({} bytes).", status, body.len())
                            },
                            impact_explanation: "Schemas públicos facilitam a descoberta de rotas administrativas, parâmetros ocultos e modelos de banco.".into(),
                            recommendation: "Proteja documentação OpenAPI/Swagger e endpoints REST internos atrás de autenticação ou VPN.".into(),
                            headers_preview: hdrs,
                        });
                    }
                }
            }
        }
        "headers_ratelimit" => {
            // Checks security headers and sends 5 lightweight HEAD requests to observe rate-limit reaction
            let mut statuses = Vec::new();
            let mut last_headers = Vec::new();
            let mut total_ms = 0u64;
            for _ in 0..5 {
                let start = Instant::now();
                if let Ok(resp) = client.head(&base).send().await {
                    total_ms += start.elapsed().as_millis() as u64;
                    statuses.push(resp.status().as_u16().to_string());
                    last_headers = collect_headers(&resp);
                }
            }
            let has_rl_header = last_headers
                .iter()
                .any(|h| h.to_lowercase().contains("ratelimit") || h.to_lowercase().contains("retry-after"));
            let hit_429 = statuses.iter().any(|s| s == "429");
            let has_csp = last_headers.iter().any(|h| h.to_lowercase().starts_with("content-security-policy:"));
            let has_hsts = last_headers.iter().any(|h| h.to_lowercase().starts_with("strict-transport-security:"));

            results.push(PentestCheckResult {
                vector: "headers_ratelimit".into(),
                title: "Reação de Headers & Rate-Limit (5 reqs leves)".into(),
                target_url: base,
                status_code: statuses.last().and_then(|s| s.parse().ok()).unwrap_or(0),
                latency_ms: total_ms / 5,
                vulnerable: !has_csp || !has_hsts,
                severity: if !has_csp && !has_hsts { "medium".into() } else { "info".into() },
                reaction_summary: format!(
                    "Burst 5x HEAD: [{}] | Rate-Limit header: {} | CSP: {} | HSTS: {}",
                    statuses.join(", "),
                    if has_rl_header || hit_429 { "Presente" } else { "Não observado" },
                    if has_csp { "Sim" } else { "Ausente" },
                    if has_hsts { "Sim" } else { "Ausente" }
                ),
                impact_explanation: "Ausência de CSP/HSTS facilita Clickjacking/XSS e sem Rate-Limit endpoints de login/IA ficam sujeitos a brute-force e abuso de custo.".into(),
                recommendation: "Configure Content-Security-Policy, Strict-Transport-Security e rate-limiting (ex.: Cloudflare/Nginx/Upstash) nas rotas sensíveis.".into(),
                headers_preview: last_headers,
            });
        }
        _ => return Err(format!("Vetor desconhecido: {}", vector)),
    }

    Ok(results)
}
