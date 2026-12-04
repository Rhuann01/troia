use super::{build_http_client, make_fingerprint, mask_secret, DiscoveredEvidence, DiscoveredFinding};
use reqwest::Url;
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;

pub struct BundleScanResult {
    pub findings: Vec<DiscoveredFinding>,
    pub collected_js_text: String,
    pub extracted_api_paths: Vec<String>,
}

fn extract_api_paths_from_js(js: &str) -> Vec<String> {
    let mut paths = HashSet::new();
    let mut rest = js;
    while let Some(idx) = rest.find("/api/") {
        let candidate: String = rest[idx..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '/' | '-' | '_' | '.'))
            .collect();
        if candidate.len() > 5 && candidate.len() < 80 {
            paths.insert(candidate);
        }
        rest = &rest[idx + 5..];
    }
    paths.into_iter().take(25).collect()
}

fn find_secret_matches(text: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut hits = Vec::new();
    let patterns: &[(&str, &str, &[&str])] = &[
        ("Supabase Service Role Key", "critical", &["service_role", "SUPABASE_SERVICE_ROLE"]),
        ("PostgreSQL Connection String", "critical", &["postgres://", "postgresql://"]),
        ("MongoDB Connection String", "critical", &["mongodb+srv://", "mongodb://"]),
        ("Stripe Live Secret Key", "critical", &["sk_live_"]),
        ("OpenAI API Key", "critical", &["sk-proj-", "sk-live-"]),
        ("AWS Access Key ID", "high", &["AKIA"]),
    ];

    for (label, sev, needles) in patterns {
        for needle in *needles {
            if let Some(idx) = text.find(needle) {
                let start = idx.saturating_sub(12);
                let end = (idx + needle.len() + 24).min(text.len());
                let snippet = text.get(start..end).unwrap_or(needle);
                hits.push((*label, *sev, mask_secret(snippet)));
                break;
            }
        }
    }
    hits
}

pub async fn audit_web_bundles(base_url: &str) -> BundleScanResult {
    let mut findings = Vec::new();
    let mut collected_js_text = String::new();
    let mut extracted_api_paths = Vec::new();
    let client = build_http_client();
    let Ok(base_parsed) = Url::parse(base_url) else {
        return BundleScanResult { findings, collected_js_text, extracted_api_paths };
    };

    let Ok(resp) = client.get(base_url).send().await else {
        return BundleScanResult { findings, collected_js_text, extracted_api_paths };
    };
    let Ok(html) = resp.text().await else {
        return BundleScanResult { findings, collected_js_text, extracted_api_paths };
    };

    // Check __NEXT_DATA__ inline SSR JSON for sensitive field leaks
    if let Some(start) = html.find("__NEXT_DATA__") {
        let slice = &html[start..html.len().min(start + 24000)];
        let lower = slice.to_lowercase();
        let leaked_fields: Vec<&str> = ["password_hash", "service_role", "private_key", "secret_key", "credit_card", "cpf"]
            .into_iter()
            .filter(|k| lower.contains(k))
            .collect();
        if !leaked_fields.is_empty() {
            findings.push(DiscoveredFinding {
                title: format!("Sensitive Fields Leaked in __NEXT_DATA__ ({})", leaked_fields.join(", ")),
                description: format!(
                    "O HTML inicial em '{}' expõe campos sensíveis ({}) dentro do JSON embutido __NEXT_DATA__.",
                    base_url,
                    leaked_fields.join(", ")
                ),
                category: "Secrets & Frontend".into(),
                severity: "high".into(),
                tool: "troia-bundles".into(),
                target: base_url.into(),
                file_location: None,
                remediation: Some("Filtre/serialize apenas campos públicos antes de enviar props do servidor (getServerSideProps / Server Components) para o cliente.".into()),
                fingerprint: make_fingerprint(&["next-data-leak", base_url]),
                evidences: vec![DiscoveredEvidence {
                    kind: "html_ssr".into(),
                    summary: format!("Campos encontrados em __NEXT_DATA__: {}", leaked_fields.join(", ")),
                    payload_json: json!({ "url": base_url, "fields": leaked_fields }).to_string(),
                    masked: true,
                }],
            });
        }
    }

    // Extract script src="..."
    let mut script_urls = HashSet::new();
    let mut rest = html.as_str();
    while let Some(pos) = rest.find("<script") {
        rest = &rest[pos + 7..];
        if let Some(end_tag) = rest.find('>') {
            let attrs = &rest[..end_tag];
            if let Some(src_pos) = attrs.find("src=") {
                let after = &attrs[src_pos + 4..];
                let quote = after.chars().next().unwrap_or('"');
                if quote == '"' || quote == '\'' {
                    if let Some(close) = after[1..].find(quote) {
                        let raw_src = &after[1..1 + close];
                        if let Ok(resolved) = base_parsed.join(raw_src) {
                            script_urls.insert(resolved.to_string());
                        }
                    }
                }
            }
        }
    }

    for js_url in script_urls.into_iter().take(12) {
        if let Ok(js_resp) = client.get(&js_url).send().await {
            if js_resp.status().is_success() {
                if let Ok(js_body) = js_resp.text().await {
                    collected_js_text.push_str(&js_body);
                    collected_js_text.push('\n');

                    // Detect insecure token storage in localStorage
                    if (js_body.contains("localStorage.setItem") || js_body.contains("sessionStorage.setItem"))
                        && (js_body.contains("access_token") || js_body.contains("auth_token") || js_body.contains("jwt"))
                    {
                        findings.push(DiscoveredFinding {
                            title: "Auth Token Stored in localStorage / sessionStorage".into(),
                            description: format!(
                                "O bundle '{}' armazena tokens de autenticação em Web Storage, deixando a sessão vulnerável a roubo caso exista XSS.",
                                js_url
                            ),
                            category: "Secrets & Frontend".into(),
                            severity: "medium".into(),
                            tool: "troia-bundles".into(),
                            target: js_url.clone(),
                            file_location: None,
                            remediation: Some("Prefira cookies HttpOnly + Secure + SameSite para armazenar tokens de sessão.".into()),
                            fingerprint: make_fingerprint(&["localstorage-token", base_url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "js_bundle".into(),
                                summary: format!("localStorage/sessionStorage com token em {}", js_url),
                                payload_json: json!({ "bundle_url": js_url }).to_string(),
                                masked: false,
                            }],
                        });
                    }

                    for (label, sev, masked_snippet) in find_secret_matches(&js_body) {
                        findings.push(DiscoveredFinding {
                            title: format!("{} Leaked in Public JS Bundle", label),
                            description: format!(
                                "O bundle público '{}' contém indício de '{}', acessível a qualquer visitante pelo DevTools.",
                                js_url, label
                            ),
                            category: "Secrets & Frontend".into(),
                            severity: sev.into(),
                            tool: "troia-bundles".into(),
                            target: js_url.clone(),
                            file_location: None,
                            remediation: Some("Remova segredos do código client-side (nunca use NEXT_PUBLIC_ para chaves privadas) e rotacione a chave imediatamente.".into()),
                            fingerprint: make_fingerprint(&["js-secret", label, &js_url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "js_bundle".into(),
                                summary: format!("Match mascarado: {}", masked_snippet),
                                payload_json: json!({ "bundle_url": js_url, "snippet": masked_snippet }).to_string(),
                                masked: true,
                            }],
                        });
                    }
                }
            }
        }

        // Check for exposed Source Map (.js.map)
        let map_url = format!("{}.map", js_url);
        if let Ok(map_resp) = client.get(&map_url).send().await {
            if map_resp.status().is_success() {
                if let Ok(map_body) = map_resp.text().await {
                    if map_body.contains("\"mappings\"") && map_body.contains("\"sources\"") {
                        findings.push(DiscoveredFinding {
                            title: "Public Source Map (.js.map) Exposed".into(),
                            description: format!(
                                "O arquivo '{}' está público, permitindo reconstruir o código-fonte original TypeScript/React.",
                                map_url
                            ),
                            category: "Secrets & Frontend".into(),
                            severity: "medium".into(),
                            tool: "troia-bundles".into(),
                            target: map_url.clone(),
                            file_location: None,
                            remediation: Some("Desabilite productionBrowserSourceMaps / sourcemap público no build de produção.".into()),
                            fingerprint: make_fingerprint(&["sourcemap", &map_url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "sourcemap".into(),
                                summary: format!("Source map acessível em {}", map_url),
                                payload_json: json!({ "map_url": map_url }).to_string(),
                                masked: false,
                            }],
                        });
                    }
                }
            }
        }
    }

    extracted_api_paths = extract_api_paths_from_js(&collected_js_text);

    BundleScanResult {
        findings,
        collected_js_text,
        extracted_api_paths,
    }
}

pub fn audit_local_frontend_files(local_path: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let root = Path::new(local_path);
    if !root.exists() {
        return findings;
    }

    // Check .env files for NEXT_PUBLIC_ dangerous prefixes
    for env_name in [".env", ".env.local", ".env.production"] {
        let p = root.join(env_name);
        if let Ok(content) = std::fs::read_to_string(&p) {
            for (idx, line) in content.lines().enumerate() {
                let upper = line.to_uppercase();
                if upper.starts_with("NEXT_PUBLIC_")
                    && (upper.contains("SERVICE_ROLE")
                        || upper.contains("SECRET")
                        || upper.contains("DATABASE_URL")
                        || upper.contains("PRIVATE_KEY"))
                {
                    let key_name = line.split('=').next().unwrap_or(line).trim();
                    findings.push(DiscoveredFinding {
                        title: format!("Dangerous Client Env Prefix: {}", key_name),
                        description: format!(
                            "A variável '{}' usa prefixo NEXT_PUBLIC_, fazendo o bundler expor esse segredo no navegador.",
                            key_name
                        ),
                        category: "Secrets & Frontend".into(),
                        severity: "critical".into(),
                        tool: "troia-bundles".into(),
                        target: env_name.into(),
                        file_location: Some(format!("{}:{}", p.display(), idx + 1)),
                        remediation: Some("Remova o prefixo NEXT_PUBLIC_ e acesse essa variável apenas em Server Actions / API Routes.".into()),
                        fingerprint: make_fingerprint(&["next-public-secret", &p.to_string_lossy(), key_name]),
                        evidences: vec![DiscoveredEvidence {
                            kind: "env_file".into(),
                            summary: format!("Variável {} em {}", key_name, env_name),
                            payload_json: json!({ "file": p.display().to_string(), "line": idx + 1, "variable": key_name }).to_string(),
                            masked: true,
                        }],
                    });
                }
            }
        }
    }

    findings
}
