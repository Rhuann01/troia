use super::{build_http_client, make_fingerprint, mask_secret, DiscoveredEvidence, DiscoveredFinding};
use reqwest::Url;
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;

pub struct BundleScanResult {
    pub findings: Vec<DiscoveredFinding>,
    pub collected_js_text: String,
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
    let client = build_http_client();
    let Ok(base_parsed) = Url::parse(base_url) else {
        return BundleScanResult { findings, collected_js_text };
    };

    let Ok(resp) = client.get(base_url).send().await else {
        return BundleScanResult { findings, collected_js_text };
    };
    let Ok(html) = resp.text().await else {
        return BundleScanResult { findings, collected_js_text };
    };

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

    BundleScanResult {
        findings,
        collected_js_text,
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
