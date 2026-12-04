use super::{
    build_http_client_for_asset, is_url_in_whitelist, make_fingerprint, read_body_limited,
    DiscoveredEvidence, DiscoveredFinding,
};
use crate::models::{Asset, RouteRecord};
use reqwest::Method;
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
    asset: &Asset,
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
    if !is_url_in_whitelist(&full_url, asset) {
        return ResolvedSession::default();
    }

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
        cookie: if cookie.is_empty() {
            None
        } else {
            Some(cookie)
        },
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
            let (sess_a, sess_b) = tokio::join!(
                async {
                    match (
                        cfg.user_a_email.as_deref().filter(|s| !s.trim().is_empty()),
                        cfg.user_a_password
                            .as_deref()
                            .filter(|s| !s.trim().is_empty()),
                    ) {
                        (Some(e), Some(p)) => {
                            login_with_password(client, asset, base, login_url.trim(), e.trim(), p)
                                .await
                        }
                        _ => ResolvedSession::default(),
                    }
                },
                async {
                    match (
                        cfg.user_b_email.as_deref().filter(|s| !s.trim().is_empty()),
                        cfg.user_b_password
                            .as_deref()
                            .filter(|s| !s.trim().is_empty()),
                    ) {
                        (Some(e), Some(p)) => {
                            login_with_password(client, asset, base, login_url.trim(), e.trim(), p)
                                .await
                        }
                        _ => ResolvedSession::default(),
                    }
                }
            );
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

fn apply_session(
    mut req: reqwest::RequestBuilder,
    sess: &ResolvedSession,
) -> reqwest::RequestBuilder {
    if let Some(b) = &sess.bearer {
        let trimmed = b.trim();
        let token = trimmed
            .strip_prefix("Bearer ")
            .or_else(|| trimmed.strip_prefix("bearer "))
            .unwrap_or(trimmed)
            .trim();
        if !token.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", token));
        }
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
            if matches!(
                name,
                "node_modules" | ".next" | "target" | ".git" | "dist" | "build"
            ) {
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

pub fn audit_local_api_and_actions(
    local_path: &str,
) -> (Vec<DiscoveredFinding>, Vec<DiscoveredRoute>) {
    let mut findings = Vec::new();
    let mut routes = Vec::new();
    let root = Path::new(local_path);
    if !root.exists() {
        return (findings, routes);
    }

    let mut files = Vec::new();
    collect_code_files(root, &mut files);
    files.sort();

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
    if !is_url_in_whitelist(base_url, asset) {
        return findings;
    }
    let client = build_http_client_for_asset(asset);
    let base = base_url.trim_end_matches('/');

    // 1. Probe discovered routes without auth (correlated with local file_path)
    for r in discovered_routes.iter().take(15) {
        if r.api_path.contains('[') || r.api_path.contains("health") || r.api_path.contains("auth")
        {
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

    if let Some(tok) = sess_a.bearer.as_deref() {
        findings.extend(audit_jwt_token(tok, &format!("{} (User A JWT)", base)));
    }
    if let Some(tok) = sess_b.bearer.as_deref() {
        findings.extend(audit_jwt_token(tok, &format!("{} (User B JWT)", base)));
    }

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
                if r.api_path.contains('[') || r.api_path.contains("/:") {
                    let replaced = r
                        .api_path
                        .split('/')
                        .map(|seg| {
                            if seg.starts_with('[') || seg.starts_with(':') {
                                sample_id
                            } else {
                                seg
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("/");
                    candidate_urls
                        .push((format!("{}{}", base, replaced), Some(r.file_path.clone())));
                }
            }
            if candidate_urls.is_empty() {
                candidate_urls.push((format!("{}/api/orders/{}", base, sample_id), None));
                candidate_urls.push((format!("{}/api/users/{}", base, sample_id), None));
            }

            for (url, file_loc) in candidate_urls {
                if !is_url_in_whitelist(&url, asset) {
                    continue;
                }
                if let Ok(resp) = apply_session(client.get(&url), &sess_b).send().await {
                    if resp.status().is_success() {
                        let body = read_body_limited(resp, 128 * 1024).await;
                        let is_json_obj = body.trim_start().starts_with('{');
                        let is_error_json =
                            serde_json::from_str::<Value>(&body).ok().is_some_and(|v| {
                                v.get("error").is_some()
                                    || v.get("ok").and_then(|o| o.as_bool()) == Some(false)
                            });
                        if is_json_obj && !is_error_json {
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

    // 3. Privilege Escalation (User A calling /api/admin)
    if sess_a.bearer.is_some() || sess_a.cookie.is_some() {
        let admin_url = format!("{}/api/admin", base);
        if is_url_in_whitelist(&admin_url, asset) {
            if let Ok(resp) = apply_session(client.get(&admin_url), &sess_a).send().await {
                if resp.status().is_success() {
                    let ct = resp
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_lowercase();
                    let body = read_body_limited(resp, 64 * 1024).await;
                    let trimmed = body.trim_start().to_lowercase();
                    let is_html = ct.contains("text/html")
                        || trimmed.starts_with("<!doctype")
                        || trimmed.starts_with("<html");
                    if !is_html {
                        findings.push(DiscoveredFinding {
                    title: "Broken Function Level Auth: User A Accessed /api/admin".into(),
                    description: "Um usuário comum (Usuário A) recebeu HTTP 200 em /api/admin."
                        .into(),
                    category: "API & Auth".into(),
                    severity: "critical".into(),
                    tool: "troia-api".into(),
                    target: admin_url.clone(),
                    file_location: None,
                    remediation: Some(
                        "Exija verificação explícita de role === 'admin' no middleware/handler."
                            .into(),
                    ),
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

/// Classifies a discovered route into `"auth"`, `"admin"`, `"api"`, `"data"`, `"static"`, or `"page"`.
pub fn classify_route(url: &str, content_type: &str) -> &'static str {
    let lower_url = url.to_lowercase();
    let path_only = lower_url.split(['?', '#']).next().unwrap_or(&lower_url);
    let lower_ct = content_type.to_lowercase();

    const STATIC_EXTS: &[&str] = &[
        ".js", ".css", ".png", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".jpg",
        ".jpeg", ".gif", ".webp", ".avif", ".map",
    ];
    if STATIC_EXTS.iter().any(|ext| path_only.ends_with(ext))
        || lower_ct.starts_with("font/")
        || lower_ct.starts_with("image/")
        || lower_ct.contains("javascript")
        || lower_ct.contains("text/css")
    {
        return "static";
    }

    if ["login", "auth", "session", "token", "oauth"]
        .iter()
        .any(|kw| path_only.contains(kw))
    {
        return "auth";
    }

    if ["admin", "dashboard", "internal"]
        .iter()
        .any(|kw| path_only.contains(kw))
    {
        return "admin";
    }

    if ["/api/", "/v1/", "/v2/", "/rest/", "/graphql"]
        .iter()
        .any(|kw| path_only.contains(kw))
        || lower_ct.contains("json")
    {
        return "api";
    }

    if ["/orders", "/users", "/profile", "/checkout"]
        .iter()
        .any(|kw| path_only.contains(kw))
    {
        return "data";
    }

    "page"
}

fn route_probe_priority(class: &str) -> u8 {
    match class {
        "auth" | "admin" | "api" | "data" => 0,
        "page" => 1,
        _ => 2,
    }
}

fn is_public_api_path(url: &str) -> bool {
    let lower = url.to_lowercase();
    let path_only = lower.split(['?', '#']).next().unwrap_or(&lower);
    [
        "/health", "/status", "/public", "/login", "/auth/", "/oauth",
    ]
    .iter()
    .any(|p| path_only.contains(p))
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let cleaned_len = input
        .bytes()
        .filter(|b| !matches!(b, b'=' | b' ' | b'\n' | b'\r' | b'\t'))
        .count();
    if cleaned_len % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(cleaned_len * 3 / 4);
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            b'=' | b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | (val as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

fn collect_sensitive_jwt_keys(val: &Value, out: &mut Vec<String>) {
    if let Some(obj) = val.as_object() {
        for (k, v) in obj {
            let kl = k.to_lowercase();
            if kl.contains("password") || kl.contains("secret") || kl.contains("private_key") {
                out.push(k.clone());
            }
            collect_sensitive_jwt_keys(v, out);
        }
    } else if let Some(arr) = val.as_array() {
        for item in arr {
            collect_sensitive_jwt_keys(item, out);
        }
    }
}

/// Decodes a JWT header/payload and audits for `alg == "none"`, missing `exp`, or sensitive claims.
pub fn audit_jwt_token(token: &str, target: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[1].is_empty() {
        return findings;
    }

    let Some(header_bytes) = decode_base64url(parts[0]) else {
        return findings;
    };
    let Some(payload_bytes) = decode_base64url(parts[1]) else {
        return findings;
    };
    let Ok(header) = serde_json::from_slice::<Value>(&header_bytes) else {
        return findings;
    };
    let Ok(payload) = serde_json::from_slice::<Value>(&payload_bytes) else {
        return findings;
    };
    if !header.is_object() || !payload.is_object() {
        return findings;
    }

    if let Some(alg) = header.get("alg").and_then(|v| v.as_str()) {
        if alg.eq_ignore_ascii_case("none") {
            findings.push(DiscoveredFinding {
                title: "JWT Uses Insecure 'none' Algorithm".into(),
                description: format!(
                    "O token JWT em '{}' declara alg='none' no header, permitindo forjar tokens sem assinatura válida.",
                    target
                ),
                category: "API & Auth".into(),
                severity: "critical".into(),
                tool: "troia-api".into(),
                target: target.to_string(),
                file_location: None,
                remediation: Some("Rejeite alg='none' no verificador JWT e exija algoritmos assimétricos (RS256/EdDSA) ou HS256 forte.".into()),
                fingerprint: make_fingerprint(&["jwt-alg-none", target]),
                evidences: vec![DiscoveredEvidence {
                    kind: "jwt_audit".into(),
                    summary: "JWT header contém alg='none'".into(),
                    payload_json: json!({ "alg": alg, "target": target }).to_string(),
                    masked: true,
                }],
            });
        }
    }

    if payload.get("exp").and_then(|v| v.as_i64()).is_none() {
        findings.push(DiscoveredFinding {
            title: "JWT Missing Expiration (exp) Claim".into(),
            description: format!(
                "O token JWT em '{}' não possui a claim 'exp', tornando sessões/tokens válidos indefinidamente se vazarem.",
                target
            ),
            category: "API & Auth".into(),
            severity: "medium".into(),
            tool: "troia-api".into(),
            target: target.to_string(),
            file_location: None,
            remediation: Some("Defina expiração curta ('exp') em todos os JWTs emitidos.".into()),
            fingerprint: make_fingerprint(&["jwt-no-exp", target]),
            evidences: vec![DiscoveredEvidence {
                kind: "jwt_audit".into(),
                summary: "Claim 'exp' ausente no payload JWT".into(),
                payload_json: json!({ "target": target, "missing_claim": "exp" }).to_string(),
                masked: true,
            }],
        });
    }

    let mut sensitive_keys = Vec::new();
    collect_sensitive_jwt_keys(&payload, &mut sensitive_keys);
    if !sensitive_keys.is_empty() {
        findings.push(DiscoveredFinding {
            title: "JWT Payload Exposes Sensitive Claim(s)".into(),
            description: format!(
                "O payload JWT em '{}' contém claims sensíveis ({}). JWTs são apenas codificados em Base64URL e legíveis pelo cliente.",
                target,
                sensitive_keys.join(", ")
            ),
            category: "API & Auth".into(),
            severity: "high".into(),
            tool: "troia-api".into(),
            target: target.to_string(),
            file_location: None,
            remediation: Some("Remova segredos, senhas e chaves privadas do payload JWT; armazene apenas identificadores não sensíveis.".into()),
            fingerprint: make_fingerprint(&["jwt-sensitive-claims", target]),
            evidences: vec![DiscoveredEvidence {
                kind: "jwt_audit".into(),
                summary: format!("Claims sensíveis detectadas: {}", sensitive_keys.join(", ")),
                payload_json: json!({ "target": target, "claims": sensitive_keys }).to_string(),
                masked: true,
            }],
        });
    }

    findings
}

pub async fn probe_discovered_routes_and_graphql(
    base_url: &str,
    asset: &Asset,
    raw_urls: &[(String, String)],
) -> (Vec<DiscoveredFinding>, Vec<RouteRecord>) {
    let mut findings = Vec::new();
    let mut records = Vec::new();
    let mut external_records = Vec::new();
    let mut seen = HashSet::new();
    let client = build_http_client_for_asset(asset);
    let base = base_url.trim_end_matches('/');
    let base_host = reqwest::Url::parse(base_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_lowercase()));

    let mut candidates: Vec<(u8, String, String)> = Vec::new();
    for (raw, source) in raw_urls {
        let full_url = if raw.starts_with("http://") || raw.starts_with("https://") {
            raw.clone()
        } else {
            format!("{}/{}", base, raw.trim_start_matches('/'))
        };
        if !seen.insert(full_url.clone()) {
            continue;
        }
        let Ok(parsed_full) = reqwest::Url::parse(&full_url) else {
            continue;
        };
        if let Some(ref bhost) = base_host {
            if let Some(uhost) = parsed_full.host_str().map(|h| h.to_lowercase()) {
                if uhost != *bhost {
                    external_records.push(RouteRecord {
                        id: String::new(),
                        scan_id: String::new(),
                        asset_id: asset.id.clone(),
                        url: full_url,
                        source: source.clone(),
                        status_code: 0,
                        content_type: "external".into(),
                        response_shape: "[external] link externo".into(),
                        created_at: String::new(),
                    });
                    continue;
                }
            }
        }
        if !is_url_in_whitelist(&full_url, asset) {
            continue;
        }
        let prio = route_probe_priority(classify_route(&full_url, ""));
        candidates.push((prio, full_url, source.clone()));
    }
    candidates.sort_by_key(|(prio, _, _)| *prio);

    for (_, full_url, source) in candidates.into_iter().take(40) {
        let lower = full_url.to_lowercase();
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
            let body = read_body_limited(resp, 128 * 1024).await;
            let raw_shape = summarize_response_shape(&ct, &body);
            let route_class = classify_route(&full_url, &ct);
            let shape = format!("[{}] {}", route_class, raw_shape);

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
                && raw_shape.starts_with("JSON")
                && (lower.contains("/api/")
                    || lower.contains("/admin")
                    || lower.contains("/users")
                    || lower.contains("/orders"))
                && !is_public_api_path(&full_url)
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
                    remediation: Some(
                        "Proteja esta rota com middleware de autenticação/autorização no backend."
                            .into(),
                    ),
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
        if !is_url_in_whitelist(&gql_url, asset) {
            continue;
        }
        if let Ok(resp) = client
            .post(&gql_url)
            .json(&json!({ "query": "{ __schema { types { name } } }" }))
            .send()
            .await
        {
            if resp.status().is_success() {
                let body = read_body_limited(resp, 256 * 1024).await;
                let has_schema_types = serde_json::from_str::<Value>(&body)
                    .ok()
                    .and_then(|v| {
                        v.pointer("/data/__schema/types")
                            .and_then(|t| t.as_array())
                            .map(|a| !a.is_empty())
                    })
                    .unwrap_or(false);
                if has_schema_types {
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

    records.extend(external_records.into_iter().take(25));
    (findings, records)
}

#[derive(Debug, Clone)]
struct HarApiRequest {
    method: String,
    url: String,
    body: Option<String>,
    content_type: Option<String>,
}

fn extract_har_requests(har_json: &str, asset: &Asset) -> Vec<HarApiRequest> {
    let Ok(root) = serde_json::from_str::<Value>(har_json) else {
        return Vec::new();
    };
    let Some(entries) = root.pointer("/log/entries").and_then(|v| v.as_array()) else {
        return Vec::new();
    };

    let mut seen = HashSet::new();
    let mut requests = Vec::new();

    for entry in entries {
        let Some(method_raw) = entry.pointer("/request/method").and_then(|v| v.as_str()) else {
            continue;
        };
        let method = method_raw.trim().to_uppercase();
        if asset.scan_profile != "active_local" {
            if !matches!(method.as_str(), "GET" | "HEAD") {
                continue;
            }
        } else if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
            continue;
        }
        let Some(url) = entry.pointer("/request/url").and_then(|v| v.as_str()) else {
            continue;
        };
        if !is_url_in_whitelist(url, asset) {
            continue;
        }

        let resp_mime = entry
            .pointer("/response/content/mimeType")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let rclass = classify_route(url, resp_mime);
        if rclass == "static" {
            continue;
        }
        if rclass == "page" && method == "GET" && !resp_mime.to_lowercase().contains("json") {
            continue;
        }

        if !seen.insert((method.clone(), url.to_string())) {
            continue;
        }

        let body = entry
            .pointer("/request/postData/text")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let content_type = entry
            .pointer("/request/postData/mimeType")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        requests.push(HarApiRequest {
            method,
            url: url.to_string(),
            body,
            content_type,
        });

        if requests.len() >= 25 {
            break;
        }
    }

    requests
}

/// Parses a DevTools `.har` JSON (`log.entries[]`), extracts up to 25 unique whitelisted API requests,
/// and replays them without auth and with User B's session (if configured) to detect unauth access and IDOR.
pub async fn replay_har_entries(
    har_json: &str,
    asset: &Asset,
) -> (Vec<DiscoveredFinding>, Vec<RouteRecord>) {
    let mut findings = Vec::new();
    let mut records = Vec::new();
    let requests = extract_har_requests(har_json, asset);
    if requests.is_empty() {
        return (findings, records);
    }

    let client = build_http_client_for_asset(asset);
    let base_for_auth = asset
        .local_url
        .as_deref()
        .or(asset.prod_url.as_deref())
        .map(|u| u.trim_end_matches('/').to_string())
        .unwrap_or_else(|| {
            reqwest::Url::parse(&requests[0].url)
                .ok()
                .and_then(|u| Some(format!("{}://{}", u.scheme(), u.host_str()?)))
                .unwrap_or_default()
        });
    let (_, sess_b) = if base_for_auth.is_empty() {
        (ResolvedSession::default(), ResolvedSession::default())
    } else {
        resolve_sessions(&client, &base_for_auth, asset).await
    };
    let has_user_b = sess_b.bearer.is_some() || sess_b.cookie.is_some();

    for req_item in requests {
        let Ok(method) = Method::from_bytes(req_item.method.as_bytes()) else {
            continue;
        };

        let build_req = || {
            let mut rb = client.request(method.clone(), &req_item.url);
            if let Some(ct) = &req_item.content_type {
                rb = rb.header("Content-Type", ct.as_str());
            }
            if let Some(b) = &req_item.body {
                rb = rb.body(b.clone());
            }
            rb
        };

        // 1. Replay without auth headers
        if let Ok(resp) = build_req().send().await {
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
            let body = read_body_limited(resp, 128 * 1024).await;
            let raw_shape = summarize_response_shape(&ct, &body);
            let rclass = classify_route(&req_item.url, &ct);
            let shape = format!("[{}] {}", rclass, raw_shape);

            records.push(RouteRecord {
                id: String::new(),
                scan_id: String::new(),
                asset_id: asset.id.clone(),
                url: req_item.url.clone(),
                source: "har-replay".into(),
                status_code: status,
                content_type: ct.clone(),
                response_shape: shape.clone(),
                created_at: String::new(),
            });

            if status == 200 && raw_shape.starts_with("JSON") && !is_public_api_path(&req_item.url)
            {
                findings.push(DiscoveredFinding {
                    title: format!(
                        "Unauthenticated API Replay Returned 200 JSON ({} {})",
                        req_item.method, req_item.url
                    ),
                    description: format!(
                        "A requisição '{} {}' extraída do arquivo .har respondeu HTTP 200 JSON sem cabeçalhos de autenticação.",
                        req_item.method, req_item.url
                    ),
                    category: "API & Auth".into(),
                    severity: "high".into(),
                    tool: "troia-api".into(),
                    target: req_item.url.clone(),
                    file_location: None,
                    remediation: Some("Exija autenticação válida no backend antes de retornar dados JSON nesta rota.".into()),
                    fingerprint: make_fingerprint(&["har-unauth", &req_item.method, &req_item.url]),
                    evidences: vec![DiscoveredEvidence {
                        kind: "har_replay".into(),
                        summary: format!("{} sem auth -> HTTP 200 • {}", req_item.method, shape),
                        payload_json: json!({
                            "method": req_item.method,
                            "url": req_item.url,
                            "status": status,
                            "response_shape": shape
                        })
                        .to_string(),
                        masked: true,
                    }],
                });
            }
        }

        // 2. Replay with User B session (IDOR check — skip if unauth already returned 200 JSON)
        let mut unauth_returned_json_200 = false;
        if let Some(last_rec) = records.last() {
            if last_rec.url == req_item.url
                && last_rec.status_code == 200
                && last_rec.response_shape.contains("JSON")
            {
                unauth_returned_json_200 = true;
            }
        }
        if has_user_b && !unauth_returned_json_200 && !is_public_api_path(&req_item.url) {
            if let Ok(resp_b) = apply_session(build_req(), &sess_b).send().await {
                let status_b = resp_b.status().as_u16() as i64;
                if status_b == 200 {
                    let ct_b = resp_b
                        .headers()
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .split(';')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    let body_b = read_body_limited(resp_b, 128 * 1024).await;
                    let is_error_json =
                        serde_json::from_str::<Value>(&body_b)
                            .ok()
                            .is_some_and(|v| {
                                v.get("error").is_some()
                                    || v.get("ok").and_then(|o| o.as_bool()) == Some(false)
                            });
                    let raw_shape_b = summarize_response_shape(&ct_b, &body_b);
                    if raw_shape_b.starts_with("JSON") && !is_error_json {
                        findings.push(DiscoveredFinding {
                            title: format!(
                                "Potential IDOR via HAR Replay ({} {})",
                                req_item.method, req_item.url
                            ),
                            description: format!(
                                "A requisição '{} {}' capturada no .har respondeu HTTP 200 JSON ao ser reexecutada com a sessão do Usuário B.",
                                req_item.method, req_item.url
                            ),
                            category: "API & Auth".into(),
                            severity: "critical".into(),
                            tool: "troia-api".into(),
                            target: req_item.url.clone(),
                            file_location: None,
                            remediation: Some("Valide ownership/autorização do recurso no backend para impedir acesso cruzado entre usuários (IDOR/BOLA).".into()),
                            fingerprint: make_fingerprint(&["har-idor", &req_item.method, &req_item.url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "har_idor_replay".into(),
                                summary: format!("Usuário B recebeu HTTP 200 • {}", raw_shape_b),
                                payload_json: json!({
                                    "method": req_item.method,
                                    "url": req_item.url,
                                    "status": status_b,
                                    "response_shape": raw_shape_b
                                })
                                .to_string(),
                                masked: true,
                            }],
                        });
                    }
                }
            }
        }
    }

    (findings, records)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AssetAuthConfig;

    #[test]
    fn test_classify_route() {
        assert_eq!(
            classify_route("https://app.test/login", "text/html"),
            "auth"
        );
        assert_eq!(
            classify_route("https://app.test/api/auth/session", "application/json"),
            "auth"
        );
        assert_eq!(
            classify_route("https://app.test/admin/users", "text/html"),
            "admin"
        );
        assert_eq!(
            classify_route("https://app.test/api/v1/items", "application/json"),
            "api"
        );
        assert_eq!(classify_route("https://app.test/orders/42", ""), "data");
        assert_eq!(
            classify_route(
                "https://app.test/static/admin.js?v=1",
                "application/javascript"
            ),
            "static"
        );
        assert_eq!(
            classify_route("https://app.test/fonts/inter.woff2", "font/woff2"),
            "static"
        );
        assert_eq!(
            classify_route("https://app.test/about", "text/html"),
            "page"
        );
    }

    #[test]
    fn test_audit_jwt_token_flags_issues() {
        // header: {"alg":"none","typ":"JWT"} -> eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0
        // payload: {"sub":"123","password":"leak"} -> eyJzdWIiOiIxMjMiLCJwYXNzd29yZCI6ImxlYWsifQ
        let tok = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxMjMiLCJwYXNzd29yZCI6ImxlYWsifQ.";
        let findings = audit_jwt_token(tok, "https://app.test");
        assert_eq!(findings.len(), 3);
        assert!(findings
            .iter()
            .any(|f| f.severity == "critical" && f.title.contains("none")));
        assert!(findings
            .iter()
            .any(|f| f.severity == "medium" && f.title.contains("exp")));
        assert!(findings
            .iter()
            .any(|f| f.severity == "high" && f.title.contains("Sensitive")));
    }

    #[test]
    fn test_extract_har_requests_respects_whitelist_and_cap() {
        let mut entries = Vec::new();
        for i in 0..30 {
            entries.push(json!({
                "request": { "method": "GET", "url": format!("https://allowed.test/api/item/{}", i) },
                "response": { "content": { "mimeType": "application/json" } }
            }));
        }
        entries.push(json!({
            "request": { "method": "GET", "url": "https://evil.test/api/steal" },
            "response": { "content": { "mimeType": "application/json" } }
        }));
        entries.push(json!({
            "request": { "method": "GET", "url": "https://allowed.test/app.js" },
            "response": { "content": { "mimeType": "application/javascript" } }
        }));

        let har = json!({ "log": { "entries": entries } }).to_string();
        let asset = Asset {
            id: "a1".into(),
            name: "test".into(),
            local_path: None,
            local_url: None,
            prod_url: None,
            whitelist: vec!["allowed.test".into()],
            scan_profile: "passive_prod".into(),
            auth_config: AssetAuthConfig::default(),
            tech_stack: vec![],
            created_at: String::new(),
        };
        let reqs = extract_har_requests(&har, &asset);
        assert_eq!(reqs.len(), 25);
        assert!(reqs
            .iter()
            .all(|r| r.url.contains("allowed.test/api/item/")));
    }
}
