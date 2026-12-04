use super::{
    build_http_client, build_http_client_for_asset, is_url_in_whitelist, read_body_limited,
};
use crate::models::{Asset, PentestCheckResult, RouteRecord};
use reqwest::Method;
use serde_json::{json, Value};
use std::time::Instant;

fn resolve_target_url(
    asset: &Asset,
    base: &str,
    custom_path: Option<&str>,
) -> Result<String, String> {
    if let Some(cp) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
        let url = if cp.starts_with("http://") || cp.starts_with("https://") {
            cp.to_string()
        } else {
            format!("{}/{}", base, cp.trim_start_matches('/'))
        };
        if !is_url_in_whitelist(&url, asset) {
            return Err(format!("URL '{}' está fora da whitelist do asset.", url));
        }
        Ok(url)
    } else {
        Ok(base.to_string())
    }
}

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
        "set-cookie",
        "location",
    ];
    resp.headers()
        .iter()
        .filter(|(k, _)| interesting.contains(&k.as_str().to_lowercase().as_str()))
        .filter_map(|(k, v)| {
            v.to_str().ok().map(|vs| {
                if k.as_str().eq_ignore_ascii_case("set-cookie") {
                    let masked = if let Some((nv, attrs)) = vs.split_once(';') {
                        let name = nv.split('=').next().unwrap_or("cookie").trim();
                        format!("{}=***; {}", name, attrs.trim())
                    } else {
                        let name = vs.split('=').next().unwrap_or("cookie").trim();
                        format!("{}=***", name)
                    };
                    format!("{}: {}", k, masked)
                } else {
                    format!("{}: {}", k, vs)
                }
            })
        })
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

    if asset.scan_profile != "active_local" {
        return Err(
            "Pentest Lab requer que o asset esteja configurado com perfil 'active_local'.".into(),
        );
    }

    let client = build_http_client_for_asset(asset);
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

            if let Ok(url) = resolve_target_url(asset, &base, custom_path) {
                if custom_path.is_some_and(|s| !s.trim().is_empty()) {
                    targets.insert(0, url);
                }
            }

            if targets.is_empty() {
                for p in [
                    "/api/users",
                    "/api/admin",
                    "/api/orders",
                    "/api/profile",
                    "/admin",
                ] {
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
                        && (ct.contains("json")
                            || trimmed.starts_with('{')
                            || trimmed.starts_with('['));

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
                        latencies_ms: vec![latency_ms],
                    });
                }
            }
        }
        "storage_cors" => {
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
                        recommendation: "Restrinja Access-Control-Allow-Origin à sua lista exata de domínios, desabilite PUT/DELETE/TRACE públicos e exija auth + validação de MIME no upload.".into(),
                        headers_preview: hdrs,
                        latencies_ms: vec![latency_ms],
                    });
                }
            }
        }
        "db_graphql" => {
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
                    let body = read_body_limited(resp, 256 * 1024).await;
                    let open_gql = status == 200
                        && serde_json::from_str::<Value>(&body)
                            .ok()
                            .and_then(|v| {
                                v.pointer("/data/__schema/types")
                                    .and_then(|t| t.as_array())
                                    .map(|a| !a.is_empty())
                            })
                            .unwrap_or(false);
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
                        latencies_ms: vec![latency_ms],
                    });
                }
            }

            for rest_path in ["/rest/v1/", "/swagger.json", "/openapi.json"] {
                let url = format!("{}{}", base, rest_path);
                let start = Instant::now();
                if let Ok(resp) = client.get(&url).send().await {
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status().as_u16() as i64;
                    let hdrs = collect_headers(&resp);
                    let body = resp.text().await.unwrap_or_default();
                    let exposes_schema = status == 200
                        && (body.contains("\"openapi\"")
                            || body.contains("\"swagger\"")
                            || body.contains("\"paths\""));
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
                            latencies_ms: vec![latency_ms],
                        });
                    }
                }
            }
        }
        "headers_ratelimit" => {
            let target = resolve_target_url(asset, &base, custom_path)?;
            let mut handles = Vec::with_capacity(8);
            for _ in 0..8 {
                let c = client.clone();
                let u = target.clone();
                handles.push(tokio::spawn(async move {
                    let start = Instant::now();
                    let res = c.head(&u).send().await;
                    (start.elapsed().as_millis() as u64, res)
                }));
            }
            let mut statuses = Vec::new();
            let mut latencies = Vec::new();
            let mut last_headers = Vec::new();
            for h in handles {
                if let Ok((lat, Ok(resp))) = h.await {
                    latencies.push(lat);
                    statuses.push(resp.status().as_u16().to_string());
                    last_headers = collect_headers(&resp);
                }
            }
            if statuses.is_empty() {
                return Err(format!(
                    "Alvo '{}' inacessível (erro de rede ou timeout).",
                    target
                ));
            }
            if let Ok(get_resp) = client.get(&target).send().await {
                last_headers = collect_headers(&get_resp);
            }
            let avg_ms = latencies.iter().sum::<u64>() / latencies.len() as u64;
            let has_rl_header = last_headers.iter().any(|h| {
                h.to_lowercase().contains("ratelimit") || h.to_lowercase().contains("retry-after")
            });
            let hit_429 = statuses.iter().any(|s| s == "429");
            let has_csp = last_headers
                .iter()
                .any(|h| h.to_lowercase().starts_with("content-security-policy:"));
            let is_https = target.starts_with("https://");
            let has_hsts = !is_https
                || last_headers
                    .iter()
                    .any(|h| h.to_lowercase().starts_with("strict-transport-security:"));

            results.push(PentestCheckResult {
                vector: "headers_ratelimit".into(),
                title: "Burst Controlado (8x HEAD) + Headers de Defesa".into(),
                target_url: target,
                status_code: statuses.last().and_then(|s| s.parse().ok()).unwrap_or(0),
                latency_ms: avg_ms,
                vulnerable: !has_csp || !has_hsts || (!has_rl_header && !hit_429),
                severity: if !has_csp && !has_hsts { "medium".into() } else { "low".into() },
                reaction_summary: format!(
                    "8x HEAD: [{}] | Rate-Limit: {} | CSP: {} | HSTS: {}",
                    statuses.join(", "),
                    if has_rl_header || hit_429 { "Presente" } else { "Não observado" },
                    if has_csp { "Sim" } else { "Ausente" },
                    if !is_https { "N/A (HTTP)" } else if has_hsts { "Sim" } else { "Ausente" }
                ),
                impact_explanation: "Ausência de CSP/HSTS facilita Clickjacking/XSS e sem Rate-Limit endpoints de login/IA ficam sujeitos a brute-force e abuso de custo.".into(),
                recommendation: "Configure Content-Security-Policy, Strict-Transport-Security e rate-limiting (Cloudflare/Nginx/Upstash) nas rotas sensíveis.".into(),
                headers_preview: last_headers,
                latencies_ms: latencies,
            });
        }
        "clickjacking" => {
            let start = Instant::now();
            if let Ok(resp) = client.get(&base).send().await {
                let latency_ms = start.elapsed().as_millis() as u64;
                let status = resp.status().as_u16() as i64;
                let hdrs = collect_headers(&resp);
                let xfo = resp
                    .headers()
                    .get("x-frame-options")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_uppercase();
                let csp = resp
                    .headers()
                    .get("content-security-policy")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_lowercase();
                let blocks_iframe = xfo.contains("DENY")
                    || xfo.contains("SAMEORIGIN")
                    || csp.contains("frame-ancestors");

                results.push(PentestCheckResult {
                    vector: "clickjacking".into(),
                    title: if blocks_iframe {
                        "Protegido contra Clickjacking (Iframe bloqueado)".into()
                    } else {
                        "Aceita Iframe Externo (Vulnerável a Clickjacking)".into()
                    },
                    target_url: base,
                    status_code: status,
                    latency_ms,
                    vulnerable: !blocks_iframe,
                    severity: if blocks_iframe { "info".into() } else { "medium".into() },
                    reaction_summary: if blocks_iframe {
                        format!(
                            "Bloqueio ativo (X-Frame-Options: '{}' | CSP frame-ancestors: {}).",
                            if xfo.is_empty() { "-" } else { &xfo },
                            if csp.contains("frame-ancestors") { "Sim" } else { "Não" }
                        )
                    } else {
                        "Nem X-Frame-Options nem CSP frame-ancestors foram encontrados. O site aceita ser carregado em iframe.".into()
                    },
                    impact_explanation: "Um site malicioso pode carregar sua aplicação num iframe transparente e induzir usuários logados a clicar em botões sem perceber.".into(),
                    recommendation: "Adicione 'X-Frame-Options: DENY' e 'Content-Security-Policy: frame-ancestors 'none'' na resposta.".into(),
                    headers_preview: hdrs,
                    latencies_ms: vec![latency_ms],
                });
            }
        }
        "dev_leftovers" => {
            let checks = [
                ("/.git/HEAD", "ref: refs/", "Repositório .git/HEAD exposto"),
                ("/.env", "=", "Arquivo .env exposto"),
                ("/swagger", "swagger", "Swagger UI aberto em dev/prod"),
                ("/docs", "openapi", "Documentação /docs aberta"),
                ("/graphiql", "graphiql", "Console GraphiQL aberto"),
                ("/phpinfo.php", "php version", "phpinfo.php exposto"),
            ];
            let mut any_success = false;
            for (path, marker, label) in checks {
                let url = format!("{}{}", base, path);
                let start = Instant::now();
                if let Ok(resp) = client.get(&url).send().await {
                    any_success = true;
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status().as_u16() as i64;
                    let ct = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_lowercase();
                    let hdrs = collect_headers(&resp);
                    let body = read_body_limited(resp, 128 * 1024).await;
                    let bl = body.to_lowercase();
                    let trimmed_bl = bl.trim_start();
                    let is_html = ct.contains("text/html")
                        || trimmed_bl.starts_with("<!doctype")
                        || trimmed_bl.starts_with("<html");

                    let is_real_hit = if path == "/.env" {
                        status == 200
                            && !is_html
                            && body.lines().any(|l| {
                                let t = l.trim();
                                !t.starts_with('#')
                                    && t.contains('=')
                                    && t.split('=').next().unwrap_or("").chars().all(|c| {
                                        c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'
                                    })
                                    && t.split('=').next().unwrap_or("").len() >= 3
                            })
                    } else if path == "/.git/HEAD" {
                        status == 200 && !is_html && bl.contains(marker)
                    } else {
                        status == 200 && bl.contains(marker)
                    };

                    if is_real_hit {
                        results.push(PentestCheckResult {
                            vector: "dev_leftovers".into(),
                            title: label.into(),
                            target_url: url,
                            status_code: status,
                            latency_ms,
                            vulnerable: true,
                            severity: if path == "/.env" || path == "/.git/HEAD" { "critical".into() } else { "medium".into() },
                            reaction_summary: format!("Conteúdo validado em HTTP 200 ({} bytes).", body.len()),
                            impact_explanation: "Artefatos esquecidos de desenvolvimento vazam segredos, histórico de código ou rotas internas.".into(),
                            recommendation: "Bloqueie acesso público a arquivos ocultos e desative consoles de debug/docs fora de localhost.".into(),
                            headers_preview: hdrs,
                            latencies_ms: vec![latency_ms],
                        });
                    }
                }
            }
            if results.is_empty() {
                if !any_success {
                    return Err(format!(
                        "Alvo '{}' inacessível durante verificação de dev_leftovers.",
                        base
                    ));
                }
                results.push(PentestCheckResult {
                    vector: "dev_leftovers".into(),
                    title: "Nenhum artefato clássico de dev exposto".into(),
                    target_url: base,
                    status_code: 200,
                    latency_ms: 0,
                    vulnerable: false,
                    severity: "info".into(),
                    reaction_summary: "Verificados /.git/HEAD, /.env, /swagger, /docs, /graphiql e /phpinfo.php sem vazamento real.".into(),
                    impact_explanation: "Nenhum dos arquivos/consoles clássicos de desenvolvimento respondeu com conteúdo sensível.".into(),
                    recommendation: "Mantenha SourceMaps (.js.map) e endpoints de debug desativados no build de produção.".into(),
                    headers_preview: vec![],
                    latencies_ms: vec![],
                });
            }
        }
        "cookie_xray" => {
            let target = resolve_target_url(asset, &base, custom_path)?;
            let is_https = target.starts_with("https://");
            let start = Instant::now();
            if let Ok(resp) = client.get(&target).send().await {
                let latency_ms = start.elapsed().as_millis() as u64;
                let status = resp.status().as_u16() as i64;
                let hdrs = collect_headers(&resp);
                let cookies: Vec<String> = resp
                    .headers()
                    .get_all("set-cookie")
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();

                if cookies.is_empty() {
                    results.push(PentestCheckResult {
                        vector: "cookie_xray".into(),
                        title: "Nenhum cookie Set-Cookie emitido na rota testada".into(),
                        target_url: target,
                        status_code: status,
                        latency_ms,
                        vulnerable: false,
                        severity: "info".into(),
                        reaction_summary: "A rota testada não emitiu cookies de sessão (teste também sua rota de login em 'Rota Específica').".into(),
                        impact_explanation: "Sem cookies emitidos nesta rota, não há flags faltando neste endpoint.".into(),
                        recommendation: "Garanta que cookies de sessão no login usem HttpOnly, Secure e SameSite=Lax/Strict.".into(),
                        headers_preview: hdrs,
                        latencies_ms: vec![latency_ms],
                    });
                } else {
                    for c in cookies {
                        let cl = c.to_lowercase();
                        let name = c.split('=').next().unwrap_or("cookie").trim();
                        let mut missing = Vec::new();
                        if !cl.contains("httponly") {
                            missing.push("HttpOnly");
                        }
                        if is_https && !cl.contains("secure") {
                            missing.push("Secure");
                        }
                        if !cl.contains("samesite") {
                            missing.push("SameSite");
                        }
                        let vuln = !missing.is_empty();
                        results.push(PentestCheckResult {
                            vector: "cookie_xray".into(),
                            title: if vuln {
                                format!("Cookie '{}' sem flags: {}", name, missing.join(", "))
                            } else {
                                format!("Cookie '{}' bem protegido", name)
                            },
                            target_url: target.clone(),
                            status_code: status,
                            latency_ms,
                            vulnerable: vuln,
                            severity: if missing.contains(&"HttpOnly") { "medium".into() } else { "low".into() },
                            reaction_summary: format!(
                                "Flags ausentes: {}",
                                if missing.is_empty() { "Nenhuma".to_string() } else { missing.join(", ") }
                            ),
                            impact_explanation: "Cookies sem HttpOnly podem ser lidos via document.cookie em caso de XSS; sem Secure trafegam em HTTP puro; sem SameSite facilitam CSRF.".into(),
                            recommendation: "Defina 'HttpOnly; Secure; SameSite=Lax' nos cookies de sessão.".into(),
                            headers_preview: hdrs.clone(),
                            latencies_ms: vec![latency_ms],
                        });
                    }
                }
            }
        }
        "open_redirect" => {
            let target = resolve_target_url(asset, &base, custom_path)?;
            let no_redirect_client = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(std::time::Duration::from_secs(5))
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .unwrap_or_else(|_| build_http_client());

            let params = ["next", "redirect", "returnTo", "url"];
            let mut found = false;
            let mut any_success = false;
            let sep = if target.contains('?') { "&" } else { "?" };
            for p in params {
                let url = format!("{}{}{}={}", target, sep, p, "https://example.com");
                let start = Instant::now();
                if let Ok(resp) = no_redirect_client.get(&url).send().await {
                    any_success = true;
                    let latency_ms = start.elapsed().as_millis() as u64;
                    let status = resp.status().as_u16() as i64;
                    let loc = resp
                        .headers()
                        .get("location")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let loc_lower = loc.trim().to_lowercase();
                    let redirects_external = loc_lower.starts_with("https://example.com")
                        || loc_lower.starts_with("http://example.com")
                        || loc_lower.starts_with("//example.com");
                    let hdrs = collect_headers(&resp);
                    if (300..400).contains(&status) && redirects_external {
                        found = true;
                        results.push(PentestCheckResult {
                            vector: "open_redirect".into(),
                            title: format!("Open Redirect detectado via parâmetro '?{}='", p),
                            target_url: url,
                            status_code: status,
                            latency_ms,
                            vulnerable: true,
                            severity: "medium".into(),
                            reaction_summary: format!("HTTP {} redirecionou para Location: {}", status, loc),
                            impact_explanation: "Links do seu domínio podem ser usados para redirecionar vítimas para páginas falsas de phishing.".into(),
                            recommendation: "Aceite apenas caminhos relativos iniciados com '/' ou valide contra uma allowlist de domínios confiáveis.".into(),
                            headers_preview: hdrs,
                            latencies_ms: vec![latency_ms],
                        });
                    }
                }
            }
            if !found {
                if !any_success {
                    return Err(format!(
                        "Alvo '{}' inacessível durante verificação de open_redirect.",
                        target
                    ));
                }
                results.push(PentestCheckResult {
                    vector: "open_redirect".into(),
                    title: "Sem Open Redirect nos parâmetros padrão".into(),
                    target_url: target,
                    status_code: 200,
                    latency_ms: 0,
                    vulnerable: false,
                    severity: "info".into(),
                    reaction_summary: "Parâmetros ?next=, ?redirect=, ?returnTo= e ?url= não redirecionaram para domínio externo.".into(),
                    impact_explanation: "O alvo não aceitou redirecionamento arbitrário na rota testada.".into(),
                    recommendation: "Mantenha validação estrita de URLs de retorno nas rotas de login e OAuth.".into(),
                    headers_preview: vec![],
                    latencies_ms: vec![],
                });
            }
        }
        "defacement_risk" => {
            let target = if let Some(cp) = custom_path.map(str::trim).filter(|s| !s.is_empty()) {
                let url = if cp.starts_with("http") {
                    cp.to_string()
                } else {
                    format!("{}/{}", base, cp.trim_start_matches('/'))
                };
                if !is_url_in_whitelist(&url, asset) {
                    return Err(format!("URL '{}' está fora da whitelist do asset.", url));
                }
                url
            } else {
                base.clone()
            };

            let start = Instant::now();
            if let Ok(resp) = client.get(&target).send().await {
                let latency_ms = start.elapsed().as_millis() as u64;
                let status = resp.status().as_u16() as i64;
                let hdrs = collect_headers(&resp);
                let csp = resp
                    .headers()
                    .get("content-security-policy")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let xcto = resp
                    .headers()
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let html = resp.text().await.unwrap_or_default();

                let mut allow_methods = String::new();
                if let Ok(opt_resp) = client.request(Method::OPTIONS, &target).send().await {
                    allow_methods = opt_resp
                        .headers()
                        .get("allow")
                        .or_else(|| opt_resp.headers().get("access-control-allow-methods"))
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                }

                let signals =
                    analyze_defacement_surface(&target, &csp, &xcto, &allow_methods, &html);
                let vuln = !signals.is_empty();
                let has_high_signal = signals.iter().any(|s| {
                    s.contains("Métodos de escrita")
                        || s.contains("CSP ausente")
                        || s.contains("unsafe-inline")
                });

                results.push(PentestCheckResult {
                    vector: "defacement_risk".into(),
                    title: if vuln {
                        format!("Superfície de Defacement Detectada ({} sinais)", signals.len())
                    } else {
                        "Baixo risco na superfície de Defacement".into()
                    },
                    target_url: target,
                    status_code: status,
                    latency_ms,
                    vulnerable: vuln,
                    severity: if has_high_signal {
                        "medium".into()
                    } else if vuln {
                        "low".into()
                    } else {
                        "info".into()
                    },
                    reaction_summary: if vuln {
                        signals.join(" | ")
                    } else {
                        "CSP ativa, nosniff presente, sem métodos de escrita/WebDAV expostos nem scripts externos sem SRI.".into()
                    },
                    impact_explanation: "Sem CSP restritiva, SRI em scripts externos ou bloqueio de métodos de escrita, falhas de XSS, comprometimento de CDN ou upload aberto permitem alterar textos, avisos e imagens exibidos no site (Defacement).".into(),
                    recommendation: "Configure Content-Security-Policy restritiva (sem 'unsafe-inline' ou '*'), adicione X-Content-Type-Options: nosniff, use integrity (SRI) em scripts externos e bloqueie PUT/DELETE/WebDAV públicos.".into(),
                    headers_preview: hdrs,
                    latencies_ms: vec![latency_ms],
                });
            }
        }
        _ => return Err(format!("Vetor desconhecido: {}", vector)),
    }

    Ok(results)
}

/// Analyzes HTTP headers and HTML passively to detect preconditions that enable defacement
/// (missing/permissive CSP, missing nosniff, exposed write/WebDAV methods, external scripts without SRI,
/// mixed content, or public file upload / contenteditable elements).
pub fn analyze_defacement_surface(
    target_url: &str,
    csp: &str,
    xcto: &str,
    allow_methods: &str,
    html: &str,
) -> Vec<String> {
    let mut signals = Vec::new();
    let csp_lower = csp.to_lowercase();
    let xcto_lower = xcto.to_lowercase();
    let allow_upper = allow_methods.to_uppercase();
    let html_lower = html.to_lowercase();

    if csp_lower.is_empty() {
        signals.push("CSP ausente (sem bloqueio de scripts/imagens externos)".to_string());
    } else {
        let directives: Vec<&str> = csp_lower.split(';').map(str::trim).collect();
        let script_dir = directives
            .iter()
            .find(|d| d.starts_with("script-src"))
            .or_else(|| directives.iter().find(|d| d.starts_with("default-src")));
        if let Some(dir) = script_dir {
            if dir.contains("'unsafe-inline'") || dir.split_whitespace().any(|tok| tok == "*") {
                signals.push("CSP permissiva para scripts ('unsafe-inline' ou '*')".to_string());
            }
        }
        if csp_lower.contains("img-src *") {
            signals.push("CSP permite imagens de qualquer origem (img-src *)".to_string());
        }
    }

    if !xcto_lower.contains("nosniff") {
        signals.push("Header X-Content-Type-Options: nosniff ausente".to_string());
    }

    let write_methods: Vec<&str> = ["PUT", "DELETE", "PROPPATCH", "MKCOL"]
        .into_iter()
        .filter(|m| allow_upper.contains(m))
        .collect();
    if !write_methods.is_empty() {
        signals.push(format!(
            "Métodos de escrita/WebDAV anunciados em OPTIONS: {}",
            write_methods.join(", ")
        ));
    }

    // Count cross-origin <script src="http..."> tags missing Subresource Integrity (integrity=)
    let target_host = reqwest::Url::parse(target_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_lowercase()));
    let mut scripts_no_sri = 0usize;
    let mut mixed_content = false;
    let is_https = target_url.starts_with("https://");
    for chunk in html_lower.split("<script").skip(1) {
        let Some(tag_end) = chunk.find('>') else {
            continue;
        };
        let attrs = &chunk[..tag_end];
        let src_url = ["src=\"", "src='"].iter().find_map(|prefix| {
            attrs.find(prefix).and_then(|pos| {
                let rest = &attrs[pos + prefix.len()..];
                let q = prefix.chars().last().unwrap_or('"');
                rest.find(q).map(|end| &rest[..end])
            })
        });
        if let Some(src) = src_url {
            if src.starts_with("http://") || src.starts_with("https://") {
                let src_host = reqwest::Url::parse(src)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| h.to_lowercase()));
                let is_cross_origin = src_host.is_some() && src_host != target_host;
                if is_cross_origin && !attrs.contains("integrity=") {
                    scripts_no_sri += 1;
                }
                if is_https && src.starts_with("http://") {
                    mixed_content = true;
                }
            }
        }
    }
    if scripts_no_sri > 0 {
        signals.push(format!(
            "{} script(s) externo(s) sem Subresource Integrity (SRI)",
            scripts_no_sri
        ));
    }
    if mixed_content {
        signals
            .push("Conteúdo misto: script carregado via HTTP inseguro em página HTTPS".to_string());
    }

    if html_lower.contains("type=\"file\"") || html_lower.contains("type='file'") {
        signals.push(
            "Formulário público com upload de arquivo (<input type=\"file\">) detectado"
                .to_string(),
        );
    }
    if html_lower.contains("contenteditable=\"true\"")
        || html_lower.contains("contenteditable='true'")
    {
        signals.push("Elemento editável (contenteditable=\"true\") exposto no HTML".to_string());
    }

    signals
}

#[cfg(test)]
mod tests {
    use super::analyze_defacement_surface;

    #[test]
    fn detects_defacement_preconditions_without_modifying_target() {
        let html = r#"
            <html>
              <head>
                <script src="http://cdn.example.com/app.js"></script>
              </head>
              <body>
                <div contenteditable="true">Edit</div>
                <input type="file" name="avatar" />
              </body>
            </html>
        "#;
        let signals = analyze_defacement_surface(
            "https://app.example.com",
            "",
            "",
            "GET, POST, PUT, DELETE",
            html,
        );
        assert!(signals.iter().any(|s| s.contains("CSP ausente")));
        assert!(signals.iter().any(|s| s.contains("nosniff")));
        assert!(signals.iter().any(|s| s.contains("PUT, DELETE")));
        assert!(signals.iter().any(|s| s.contains("SRI")));
        assert!(signals.iter().any(|s| s.contains("Conteúdo misto")));
        assert!(signals.iter().any(|s| s.contains("upload de arquivo")));
        assert!(signals.iter().any(|s| s.contains("contenteditable")));
    }

    #[test]
    fn clean_hardened_target_reports_no_defacement_signals() {
        let html = r#"<html><head><script src="https://cdn.example.com/app.js" integrity="sha384-abc"></script></head></html>"#;
        let signals = analyze_defacement_surface(
            "https://app.example.com",
            "default-src 'self'; script-src 'self'; img-src 'self'; frame-ancestors 'none'",
            "nosniff",
            "GET, HEAD, OPTIONS",
            html,
        );
        assert!(signals.is_empty());
    }
}
