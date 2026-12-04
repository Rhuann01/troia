use super::{build_http_client, make_fingerprint, DiscoveredEvidence, DiscoveredFinding};
use crate::models::{Asset, RouteRecord};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Default)]
struct ResolvedSession {
    bearer: Option<String>,
    cookie: Option<String>,
}

async fn login_with_password(
    client: &reqwest::Client,
    base: &str,
    login_url: &str,
    email: &str,
    password: &str,
) -> ResolvedSession {
    let full_url = if login_url.starts_with("http://") || login_url.starts_with("https://") {
        login_url.to_string()
    } else {
        format!("{}/{}", base, login_url.trim_start_matches('/'))
    };

    let Ok(resp) = client
        .post(&full_url)
        .json(&json!({ "email": email, "password": password }))
        .send()
        .await
    else {
        return ResolvedSession::default();
    };

    if !resp.status().is_success() {
        return ResolvedSession::default();
    }

    let cookie = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|s| s.split(';').next())
        .collect::<Vec<_>>()
        .join("; ");

    let bearer = if let Ok(v) = resp.json::<Value>().await {
        v.get("access_token")
            .or_else(|| v.get("token"))
            .or_else(|| v.pointer("/session/access_token"))
            .or_else(|| v.pointer("/data/token"))
            .and_then(|t| t.as_str())
            .map(|s| s.to_string())
    } else {
        None
    };

    ResolvedSession {
        bearer,
        cookie: if cookie.is_empty() { None } else { Some(cookie) },
    }
}

async fn resolve_sessions(
    client: &reqwest::Client,
    base: &str,
    asset: &Asset,
) -> (ResolvedSession, ResolvedSession) {
    let cfg = &asset.auth_config;
    let mode = cfg.auth_mode.as_deref().unwrap_or("token");

    if mode == "password" {
        if let Some(login_url) = cfg.login_url.as_deref().filter(|s| !s.trim().is_empty()) {
            let sess_a = match (
                cfg.user_a_email.as_deref().filter(|s| !s.trim().is_empty()),
                cfg.user_a_password.as_deref().filter(|s| !s.trim().is_empty()),
            ) {
                (Some(e), Some(p)) => login_with_password(client, base, login_url.trim(), e.trim(), p).await,
                _ => ResolvedSession::default(),
            };
            let sess_b = match (
                cfg.user_b_email.as_deref().filter(|s| !s.trim().is_empty()),
                cfg.user_b_password.as_deref().filter(|s| !s.trim().is_empty()),
            ) {
                (Some(e), Some(p)) => login_with_password(client, base, login_url.trim(), e.trim(), p).await,
                _ => ResolvedSession::default(),
            };
            return (sess_a, sess_b);
        }
    }

    if mode == "cookie" {
        return (
            ResolvedSession {
                bearer: None,
                cookie: cfg.user_a_cookie.clone().filter(|s| !s.trim().is_empty()),
            },
            ResolvedSession {
                bearer: None,
                cookie: cfg.user_b_cookie.clone().filter(|s| !s.trim().is_empty()),
            },
        );
    }

    (
        ResolvedSession {
            bearer: cfg.user_a_token.clone().filter(|s| !s.trim().is_empty()),
            cookie: None,
        },
        ResolvedSession {
            bearer: cfg.user_b_token.clone().filter(|s| !s.trim().is_empty()),
            cookie: None,
        },
    )
}

fn apply_session(mut req: reqwest::RequestBuilder, sess: &ResolvedSession) -> reqwest::RequestBuilder {
    if let Some(b) = &sess.bearer {
        req = req.header("Authorization", format!("Bearer {}", b.trim()));
    }
    if let Some(c) = &sess.cookie {
        req = req.header("Cookie", c.trim());
    }
    req
}

#[derive(Debug, Clone)]
pub struct DiscoveredRoute {
    pub api_path: String,
    pub file_path: String,
}

fn collect_code_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if p.is_dir() {
            if matches!(name, "node_modules" | ".next" | "target" | ".git" | "dist" | "build") {
                continue;
            }
            collect_code_files(&p, out);
        } else if matches!(
            p.extension().and_then(|e| e.to_str()),
            Some("ts" | "tsx" | "js" | "jsx")
        ) {
            out.push(p);
        }
    }
}

fn extract_nextjs_api_route(file_path: &Path) -> Option<String> {
    let norm = file_path.to_string_lossy().replace('\\', "/");
    let fname = file_path.file_name()?.to_str()?;
    if !fname.starts_with("route.") {
        return None;
    }
    if let Some(idx) = norm.find("/app/api/") {
        let sub = &norm[idx + 4..]; // starts with /api/...
        let trimmed = sub.rsplit_once('/').map(|(dir, _)| dir).unwrap_or(sub);
        return Some(trimmed.to_string());
    }
    None
}

fn has_auth_check(content: &str) -> bool {
    let markers = [
        "getUser",
        "getSession",
        "auth(",
        "currentUser",
        "verifyToken",
        "jwt.verify",
        "requireAuth",
        "getServerSession",
    ];
    markers.iter().any(|m| content.contains(m))
}

pub fn audit_local_api_and_actions(local_path: &str) -> (Vec<DiscoveredFinding>, Vec<DiscoveredRoute>) {
    let mut findings = Vec::new();
    let mut routes = Vec::new();
    let root = Path::new(local_path);
    if !root.exists() {
        return (findings, routes);
    }

    let mut files = Vec::new();
    collect_code_files(root, &mut files);

    for file in files.into_iter().take(400) {
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        let file_str = file.display().to_string();

        // 1. Next.js Server Actions ('use server') without auth check
        if (content.contains("'use server'") || content.contains("\"use server\""))
            && !has_auth_check(&content)
        {
            findings.push(DiscoveredFinding {
                title: "Next.js Server Action Missing Auth Check".into(),
                description: format!(
                    "O arquivo '{}' declara 'use server' sem verificação explícita de sessão (getUser/getSession/auth). Server Actions são endpoints POST públicos.",
                    file_str
                ),
                category: "API & Auth".into(),
                severity: "high".into(),
                tool: "troia-api".into(),
                target: file_str.clone(),
                file_location: Some(file_str.clone()),
                remediation: Some("Valide a sessão do usuário logo no início da Server Action antes de consultar ou alterar o banco.".into()),
                fingerprint: make_fingerprint(&["server-action-no-auth", &file_str]),
                evidences: vec![DiscoveredEvidence {
                    kind: "code_audit".into(),
                    summary: "'use server' sem chamada de autenticação detectada".into(),
                    payload_json: json!({ "file": file_str }).to_string(),
                    masked: false,
                }],
            });
        }

        // 2. Discovered Next.js API Route checks
        if let Some(api_path) = extract_nextjs_api_route(&file) {
            routes.push(DiscoveredRoute {
                api_path: api_path.clone(),
                file_path: file_str.clone(),
            });

            // 2a. Cost-Bomb / AI metered endpoint without auth or rate limit
            let lower_path = api_path.to_lowercase();
            if (lower_path.contains("chat")
                || lower_path.contains("generate")
                || lower_path.contains("/ai")
                || lower_path.contains("completion"))
                && (!has_auth_check(&content)
                    || (!content.to_lowercase().contains("ratelimit")
                        && !content.to_lowercase().contains("rate_limit")
                        && !content.contains("429")))
            {
                findings.push(DiscoveredFinding {
                    title: format!("Potential Cost-Bomb Endpoint: {}", api_path),
                    description: format!(
                        "A rota '{}' ({}) parece acionar IA/geração sem autenticação ou rate-limiting explícito, permitindo abuso de cota/fatura.",
                        api_path, file_str
                    ),
                    category: "API & Cost-Bomb".into(),
                    severity: "high".into(),
                    tool: "troia-api".into(),
                    target: api_path.clone(),
                    file_location: Some(file_str.clone()),
                    remediation: Some("Exija sessão autenticada e aplique rate-limiting (ex.: Upstash Ratelimit / Redis) antes de chamar APIs pagas.".into()),
                    fingerprint: make_fingerprint(&["cost-bomb", &api_path]),
                    evidences: vec![DiscoveredEvidence {
                        kind: "code_audit".into(),
                        summary: format!("Rota {} sem auth/rate-limit", api_path),
                        payload_json: json!({ "route": api_path, "file": file_str }).to_string(),
                        masked: false,
                    }],
                });
            }

            // 2b. Webhook without signature verification
            if lower_path.contains("webhook") {
                let verifies_sig = content.contains("stripe-signature")
                    || content.contains("x-signature")
                    || content.contains("constructEvent")
                    || content.contains("createHmac")
                    || content.contains("timingSafeEqual");
                if !verifies_sig {
                    findings.push(DiscoveredFinding {
                        title: format!("Webhook Missing Signature Verification: {}", api_path),
                        description: format!(
                            "A rota '{}' ({}) não parece validar assinatura criptográfica (HMAC / stripe-signature), permitindo falsificação de eventos.",
                            api_path, file_str
                        ),
                        category: "API & Auth".into(),
                        severity: "critical".into(),
                        tool: "troia-api".into(),
                        target: api_path.clone(),
                        file_location: Some(file_str.clone()),
                        remediation: Some("Valide o header de assinatura com o segredo do webhook (ex.: stripe.webhooks.constructEvent ou HMAC SHA-256).".into()),
                        fingerprint: make_fingerprint(&["webhook-no-sig", &api_path]),
                        evidences: vec![DiscoveredEvidence {
                            kind: "code_audit".into(),
                            summary: format!("Webhook {} sem verificação de assinatura", api_path),
                            payload_json: json!({ "route": api_path, "file": file_str }).to_string(),
                            masked: false,
                        }],
                    });
                }
            }
        }

        // 3. Express / Fastify / Hono route definitions (.get("/...", .post("/...", etc.)
        for call in [".get(", ".post(", ".put(", ".patch(", ".delete("] {
            let mut rest = content.as_str();
            while let Some(idx) = rest.find(call) {
                let after = rest[idx + call.len()..].trim_start();
                if let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
                    if let Some(end) = after[1..].find(q) {
                        let p = &after[1..1 + end];
                        if p.starts_with('/') && p.len() > 1 && p.len() < 100 {
                            routes.push(DiscoveredRoute {
                                api_path: p.to_string(),
                                file_path: file_str.clone(),
                            });
                        }
                    }
                }
                rest = &rest[idx + call.len()..];
            }
        }
    }

    (findings, routes)
}

pub async fn audit_runtime_api_auth(
    base_url: &str,
    asset: &Asset,
    discovered_routes: &[DiscoveredRoute],
) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let client = build_http_client();
    let base = base_url.trim_end_matches('/');

    // 1. Probe discovered routes without auth (correlated with local file_path)
    for r in discovered_routes.iter().take(15) {
        if r.api_path.contains('[') || r.api_path.contains("health") || r.api_path.contains("auth") {
            continue;
        }
        let url = format!("{}{}", base, r.api_path);
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                if let Ok(body) = resp.text().await {
                    let trimmed = body.trim_start();
                    if trimmed.starts_with('{') || trimmed.starts_with('[') {
                        findings.push(DiscoveredFinding {
                            title: format!("Unauthenticated API Route Returns Data: {}", r.api_path),
                            description: format!(
                                "A rota '{}' respondeu HTTP 200 JSON sem token de sessão. Arquivo correlacionado: {}",
                                url, r.file_path
                            ),
                            category: "API & Auth".into(),
                            severity: "high".into(),
                            tool: "troia-api".into(),
                            target: url.clone(),
                            file_location: Some(r.file_path.clone()),
                            remediation: Some("Adicione verificação de autenticação no handler da rota antes de retornar dados.".into()),
                            fingerprint: make_fingerprint(&["unauth-api", &url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "http_response".into(),
                                summary: format!("GET {} retornou HTTP 200 JSON sem auth", r.api_path),
                                payload_json: json!({
                                    "url": url,
                                    "file": r.file_path,
                                    "preview": body.chars().take(200).collect::<String>()
                                }).to_string(),
                                masked: true,
                            }],
                        });
                    }
                }
            }
        }
    }

    let (sess_a, sess_b) = resolve_sessions(&client, base, asset).await;

    // 2. IDOR / BOLA test if User B session + sample_resource_id are configured
    if let Some(sample_id) = asset
        .auth_config
        .sample_resource_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        if sess_b.bearer.is_some() || sess_b.cookie.is_some() {
            let mut candidate_urls = Vec::new();
            for r in discovered_routes.iter().take(10) {
                if r.api_path.contains('[') {
                    let replaced = r
                        .api_path
                        .split('/')
                        .map(|seg| if seg.starts_with('[') { sample_id } else { seg })
                        .collect::<Vec<_>>()
                        .join("/");
                    candidate_urls.push((format!("{}{}", base, replaced), Some(r.file_path.clone())));
                }
            }
            if candidate_urls.is_empty() {
                candidate_urls.push((format!("{}/api/orders/{}", base, sample_id), None));
                candidate_urls.push((format!("{}/api/users/{}", base, sample_id), None));
            }

            for (url, file_loc) in candidate_urls {
                if let Ok(resp) = apply_session(client.get(&url), &sess_b).send().await {
                    if resp.status().is_success() {
                        if let Ok(body) = resp.text().await {
                            if body.trim_start().starts_with('{') {
                                findings.push(DiscoveredFinding {
                                    title: format!("IDOR / BOLA Detected on {}", url),
                                    description: "A conta do Usuário B conseguiu acessar o recurso de teste do Usuário A (HTTP 200).".into(),
                                    category: "API & Auth".into(),
                                    severity: "critical".into(),
                                    tool: "troia-api".into(),
                                    target: url.clone(),
                                    file_location: file_loc,
                                    remediation: Some("Valide no backend que resource.user_id === session.user.id antes de retornar o registro.".into()),
                                    fingerprint: make_fingerprint(&["idor", &url]),
                                    evidences: vec![DiscoveredEvidence {
                                        kind: "idor_probe".into(),
                                        summary: format!("Usuário B leu recurso {} com HTTP 200", sample_id),
                                        payload_json: json!({
                                            "url": url,
                                            "sample_id": sample_id,
                                            "preview": body.chars().take(200).collect::<String>()
                                        }).to_string(),
                                        masked: true,
                                    }],
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    // 3. Privilege Escalation (User A calling /api/admin)
    if sess_a.bearer.is_some() || sess_a.cookie.is_some() {
        let admin_url = format!("{}/api/admin", base);
        if let Ok(resp) = apply_session(client.get(&admin_url), &sess_a).send().await {
            if resp.status().is_success() {
                findings.push(DiscoveredFinding {
                    title: "Broken Function Level Auth: User A Accessed /api/admin".into(),
                    description: "Um usuário comum (Usuário A) recebeu HTTP 200 em /api/admin.".into(),
                    category: "API & Auth".into(),
                    severity: "critical".into(),
                    tool: "troia-api".into(),
                    target: admin_url.clone(),
                    file_location: None,
                    remediation: Some("Exija verificação explícita de role === 'admin' no middleware/handler.".into()),
                    fingerprint: make_fingerprint(&["bfla-admin", &admin_url]),
                    evidences: vec![DiscoveredEvidence {
                        kind: "bfla_probe".into(),
                        summary: "Usuário A acessou /api/admin".into(),
                        payload_json: json!({ "url": admin_url }).to_string(),
                        masked: false,
                    }],
                });
            }
        }
    }

    findings
}

fn summarize_response_shape(content_type: &str, body: &str) -> String {
    let trimmed = body.trim();
    if content_type.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            if let Some(obj) = v.as_object() {
                let keys: Vec<&str> = obj.keys().take(6).map(|k| k.as_str()).collect();
                return format!("JSON object {{ {} }}", keys.join(", "));
            }
            if let Some(arr) = v.as_array() {
                if let Some(first) = arr.first().and_then(|x| x.as_object()) {
                    let keys: Vec<&str> = first.keys().take(6).map(|k| k.as_str()).collect();
                    return format!("JSON array[{}] {{ {} }}", arr.len(), keys.join(", "));
                }
                return format!("JSON array[{}]", arr.len());
            }
        }
    }
    if content_type.contains("html") || trimmed.starts_with("<!") || trimmed.starts_with("<html") {
        return "HTML document".into();
    }
    if trimmed.is_empty() {
        return "empty".into();
    }
    format!("text ({} bytes)", body.len())
}

pub async fn probe_discovered_routes_and_graphql(
    base_url: &str,
    asset: &Asset,
    raw_urls: &[(String, String)],
) -> (Vec<DiscoveredFinding>, Vec<RouteRecord>) {
    let mut findings = Vec::new();
    let mut records = Vec::new();
    let mut seen = HashSet::new();
    let client = build_http_client();
    let base = base_url.trim_end_matches('/');

    for (raw, source) in raw_urls.iter().take(40) {
        let full_url = if raw.starts_with("http://") || raw.starts_with("https://") {
            raw.clone()
        } else {
            format!("{}/{}", base, raw.trim_start_matches('/'))
        };
        if !seen.insert(full_url.clone()) {
            continue;
        }
        // Skip static assets
        let lower = full_url.to_lowercase();
        if lower.ends_with(".png")
            || lower.ends_with(".jpg")
            || lower.ends_with(".svg")
            || lower.ends_with(".css")
            || lower.ends_with(".woff2")
            || lower.ends_with(".ico")
        {
            continue;
        }

        if let Ok(resp) = client.get(&full_url).send().await {
            let status = resp.status().as_u16() as i64;
            let ct = resp
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .to_string();
            let body = resp.text().await.unwrap_or_default();
            let shape = summarize_response_shape(&ct, &body);

            records.push(RouteRecord {
                id: String::new(),
                scan_id: String::new(),
                asset_id: asset.id.clone(),
                url: full_url.clone(),
                source: source.clone(),
                status_code: status,
                content_type: ct.clone(),
                response_shape: shape.clone(),
                created_at: String::new(),
            });

            // Flag sensitive-looking API/admin routes returning 200 JSON without auth
            if status == 200
                && shape.starts_with("JSON")
                && (lower.contains("/api/") || lower.contains("/admin") || lower.contains("/users") || lower.contains("/orders"))
                && !lower.contains("/health")
                && !lower.contains("/status")
                && !lower.contains("/public")
            {
                findings.push(DiscoveredFinding {
                    title: format!("Unauthenticated Endpoint Exposed ({})", source),
                    description: format!(
                        "A rota '{}' descoberta via {} retornou HTTP 200 sem login. Formato: {}",
                        full_url, source, shape
                    ),
                    category: "API & Auth".into(),
                    severity: "high".into(),
                    tool: format!("troia-chain-{}", source),
                    target: full_url.clone(),
                    file_location: None,
                    remediation: Some("Proteja esta rota com middleware de autenticação/autorização no backend.".into()),
                    fingerprint: make_fingerprint(&["chained-unauth", &full_url]),
                    evidences: vec![DiscoveredEvidence {
                        kind: "chained_route".into(),
                        summary: format!("HTTP 200 • {}", shape),
                        payload_json: json!({
                            "url": full_url,
                            "source": source,
                            "status": status,
                            "content_type": ct,
                            "response_shape": shape
                        })
                        .to_string(),
                        masked: true,
                    }],
                });
            }
        }
    }

    // GraphQL Introspection check
    for gql_path in ["/graphql", "/api/graphql"] {
        let gql_url = format!("{}{}", base, gql_path);
        if let Ok(resp) = client
            .post(&gql_url)
            .json(&json!({ "query": "{ __schema { types { name } } }" }))
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(body) = resp.text().await {
                    if body.contains("__schema") && body.contains("types") {
                        findings.push(DiscoveredFinding {
                            title: format!("GraphQL Introspection Enabled ({})", gql_path),
                            description: format!(
                                "O endpoint '{}' permite queries de Introspection sem autenticação, expondo todo o schema de tipos e mutations.",
                                gql_url
                            ),
                            category: "API & Auth".into(),
                            severity: "medium".into(),
                            tool: "troia-api".into(),
                            target: gql_url.clone(),
                            file_location: None,
                            remediation: Some("Desabilite GraphQL Introspection em produção.".into()),
                            fingerprint: make_fingerprint(&["graphql-introspection", &gql_url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "graphql".into(),
                                summary: "Introspection retornou __schema.types".into(),
                                payload_json: json!({ "url": gql_url }).to_string(),
                                masked: false,
                            }],
                        });
                    }
                }
            }
        }
    }

    (findings, records)
}
