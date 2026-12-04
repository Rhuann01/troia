use super::{
    build_http_client_for_asset, floor_char_boundary, is_url_in_whitelist, make_fingerprint,
    mask_secret, read_body_limited, DiscoveredEvidence, DiscoveredFinding,
};
use crate::models::Asset;
use reqwest::Url;
use serde_json::json;
use std::collections::HashSet;
use std::path::Path;

pub struct BundleScanResult {
    pub findings: Vec<DiscoveredFinding>,
    pub collected_js_text: String,
    pub extracted_api_paths: Vec<String>,
}

fn extract_quoted_at(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    let q = trimmed.chars().next()?;
    if q != '"' && q != '\'' && q != '`' {
        return None;
    }
    let rest = &trimmed[1..];
    let end = rest.find(q)?;
    let val = &rest[..end];
    if val.is_empty() || val.len() > 140 || val.contains('\n') {
        None
    } else {
        Some(val.to_string())
    }
}

fn extract_api_paths_from_js(js: &str) -> Vec<String> {
    let mut paths = HashSet::new();

    // 1. Common API path prefixes anywhere in JS strings
    for prefix in ["/api/", "/v1/", "/v2/", "/auth/", "/rest/v1/", "/graphql"] {
        let mut rest = js;
        while let Some(idx) = rest.find(prefix) {
            let candidate: String = rest[idx..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '/' | '-' | '_' | '.'))
                .collect();
            if candidate.len() > prefix.len() && candidate.len() < 100 {
                paths.insert(candidate);
            }
            rest = &rest[idx + prefix.len()..];
        }
    }

    // 2. fetch("..."), axios.post("..."), .post("..."), .get("..."), .put("..."), .delete("...")
    for call in [
        "fetch(",
        "axios.get(",
        "axios.post(",
        "axios.put(",
        "axios.patch(",
        "axios.delete(",
        ".post(",
        ".get(",
        ".put(",
        ".patch(",
        ".delete(",
    ] {
        let mut rest = js;
        while let Some(idx) = rest.find(call) {
            let after = &rest[idx + call.len()..];
            if let Some(arg) = extract_quoted_at(after) {
                let clean = arg.split("${").next().unwrap_or(&arg).trim_end_matches('/');
                if (clean.starts_with('/')
                    || clean.starts_with("http://")
                    || clean.starts_with("https://"))
                    && !clean.ends_with(".js")
                    && !clean.ends_with(".css")
                    && !clean.ends_with(".png")
                    && !clean.ends_with(".svg")
                    && clean.len() > 1
                {
                    paths.insert(clean.to_string());
                }
            }
            rest = &rest[idx + call.len()..];
        }
    }

    paths.into_iter().take(60).collect()
}

fn extract_js_chunk_refs(js: &str, base_parsed: &Url) -> Vec<String> {
    let mut chunks = Vec::new();
    for marker in [
        "assets/",
        "_next/static/chunks/",
        "/assets/",
        "/_next/static/chunks/",
    ] {
        let mut rest = js;
        while let Some(idx) = rest.find(marker) {
            let candidate: String = rest[idx..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || matches!(*c, '/' | '-' | '_' | '.'))
                .collect();
            if candidate.ends_with(".js") && candidate.len() < 120 {
                let rel = if candidate.starts_with('/') {
                    candidate
                } else {
                    format!("/{}", candidate)
                };
                if let Ok(resolved) = base_parsed.join(&rel) {
                    chunks.push(resolved.to_string());
                }
            }
            rest = &rest[idx + marker.len()..];
        }
    }
    chunks
}

fn find_secret_matches(text: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut hits = Vec::new();
    let patterns: &[(&str, &str, &[&str])] = &[
        (
            "Supabase Service Role Key",
            "critical",
            &["service_role", "SUPABASE_SERVICE_ROLE"],
        ),
        (
            "PostgreSQL Connection String",
            "critical",
            &["postgres://", "postgresql://"],
        ),
        (
            "MongoDB Connection String",
            "critical",
            &["mongodb+srv://", "mongodb://"],
        ),
        ("Stripe Live Secret Key", "critical", &["sk_live_"]),
        ("OpenAI API Key", "critical", &["sk-proj-", "sk-live-"]),
        ("AWS Access Key ID", "high", &["AKIA"]),
    ];

    for (label, sev, needles) in patterns {
        for needle in *needles {
            if let Some(idx) = text.find(needle) {
                let start = floor_char_boundary(text, idx.saturating_sub(12));
                let end = floor_char_boundary(text, idx + needle.len() + 24);
                let snippet = &text[start..end];
                hits.push((*label, *sev, mask_secret(snippet)));
                break;
            }
        }
    }
    hits
}

pub async fn audit_web_bundles(base_url: &str, asset: &Asset) -> BundleScanResult {
    let mut findings = Vec::new();
    let mut collected_js_text = String::new();
    let mut extracted_api_paths = Vec::new();
    if !is_url_in_whitelist(base_url, asset) {
        return BundleScanResult {
            findings,
            collected_js_text,
            extracted_api_paths,
        };
    }
    let client = build_http_client_for_asset(asset);
    let Ok(base_parsed) = Url::parse(base_url) else {
        return BundleScanResult {
            findings,
            collected_js_text,
            extracted_api_paths,
        };
    };

    let Ok(resp) = client.get(base_url).send().await else {
        return BundleScanResult {
            findings,
            collected_js_text,
            extracted_api_paths,
        };
    };
    let html = read_body_limited(resp, 1024 * 1024).await;

    // Check __NEXT_DATA__ inline SSR JSON for sensitive field leaks
    if let Some(start) = html.find("__NEXT_DATA__") {
        let end_idx = start + floor_char_boundary(&html[start..], 24000);
        let slice = &html[start..end_idx];
        let lower = slice.to_lowercase();
        let leaked_fields: Vec<&str> = [
            "password_hash",
            "service_role",
            "private_key",
            "secret_key",
            "credit_card",
            "cpf",
        ]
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

    // Check React Server Components Flight payload (self.__next_f.push) for sensitive field leaks
    let rsc_keys = [
        "password_hash",
        "service_role",
        "private_key",
        "secret_key",
        "cpf",
    ];
    let mut rsc_leaked = Vec::new();
    let mut rsc_search = html.as_str();
    while let Some(pos) = rsc_search.find("self.__next_f.push") {
        let after = &rsc_search[pos..];
        let end = after
            .find("</script>")
            .unwrap_or_else(|| floor_char_boundary(after, 24000));
        let lower = after[..end].to_lowercase();
        for key in rsc_keys {
            if lower.contains(key) && !rsc_leaked.contains(&key) {
                rsc_leaked.push(key);
            }
        }
        let step = end.max("self.__next_f.push".len()).min(after.len());
        let safe_step = floor_char_boundary(after, step);
        rsc_search = &after[safe_step.max(1)..];
    }
    if !rsc_leaked.is_empty() {
        findings.push(DiscoveredFinding {
            title: format!("Sensitive Fields Leaked in RSC Flight Payload ({})", rsc_leaked.join(", ")),
            description: format!(
                "O HTML inicial em '{}' expõe campos sensíveis ({}) dentro do payload React Server Components (self.__next_f.push).",
                base_url,
                rsc_leaked.join(", ")
            ),
            category: "Secrets & Frontend".into(),
            severity: "high".into(),
            tool: "troia-bundles".into(),
            target: base_url.into(),
            file_location: None,
            remediation: Some("Filtre/serialize apenas campos públicos antes de passar props de Server Components para Client Components.".into()),
            fingerprint: make_fingerprint(&["rsc-flight-leak", base_url]),
            evidences: vec![DiscoveredEvidence {
                kind: "html_rsc".into(),
                summary: format!("Campos encontrados em self.__next_f.push: {}", rsc_leaked.join(", ")),
                payload_json: json!({ "url": base_url, "fields": rsc_leaked }).to_string(),
                masked: true,
            }],
        });
    }

    // Extract script src="..." and link href="...js" (modulepreload)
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
                            let resolved_str = resolved.to_string();
                            if is_url_in_whitelist(&resolved_str, asset) {
                                script_urls.insert(resolved_str);
                            }
                        }
                    }
                }
            }
        }
    }
    let mut link_rest = html.as_str();
    while let Some(pos) = link_rest.find("<link") {
        link_rest = &link_rest[pos + 5..];
        if let Some(end_tag) = link_rest.find('>') {
            let attrs = &link_rest[..end_tag];
            if let Some(href_pos) = attrs.find("href=") {
                let after = &attrs[href_pos + 5..];
                let quote = after.chars().next().unwrap_or('"');
                if quote == '"' || quote == '\'' {
                    if let Some(close) = after[1..].find(quote) {
                        let raw_href = &after[1..1 + close];
                        if raw_href.ends_with(".js") {
                            if let Ok(resolved) = base_parsed.join(raw_href) {
                                let resolved_str = resolved.to_string();
                                if is_url_in_whitelist(&resolved_str, asset) {
                                    script_urls.insert(resolved_str);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let mut queue: Vec<String> = script_urls.iter().cloned().collect();
    let mut visited = HashSet::new();
    let mut idx = 0;

    while idx < queue.len() && visited.len() < 35 {
        let js_url = queue[idx].clone();
        idx += 1;
        if !visited.insert(js_url.clone()) {
            continue;
        }
        if let Ok(js_resp) = client.get(&js_url).send().await {
            if js_resp.status().is_success() {
                let js_body = read_body_limited(js_resp, 2 * 1024 * 1024).await;
                if collected_js_text.len() < 10 * 1024 * 1024 {
                    collected_js_text.push_str(&js_body);
                    collected_js_text.push('\n');
                }

                for chunk in extract_js_chunk_refs(&js_body, &base_parsed) {
                    if is_url_in_whitelist(&chunk, asset)
                        && !visited.contains(&chunk)
                        && queue.len() < 40
                    {
                        queue.push(chunk);
                    }
                }

                // Detect insecure token storage in localStorage (proximity check)
                let has_storage_token = ["localStorage.setItem(", "sessionStorage.setItem("]
                    .iter()
                    .any(|needle| {
                        js_body.match_indices(needle).any(|(idx, _)| {
                            let end_w = idx + floor_char_boundary(&js_body[idx..], 140);
                            let window = &js_body[idx..end_w];
                            window.contains("access_token")
                                || window.contains("auth_token")
                                || window.contains("jwt")
                        })
                    });
                if has_storage_token {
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

        // Check for exposed Source Map (.js.map), stripping query parameters
        let map_url = if let Ok(mut parsed_js) = Url::parse(&js_url) {
            let map_path = format!("{}.map", parsed_js.path());
            parsed_js.set_path(&map_path);
            parsed_js.set_query(None);
            parsed_js.to_string()
        } else {
            format!("{}.map", js_url)
        };
        if is_url_in_whitelist(&map_url, asset) {
            if let Ok(map_resp) = client.get(&map_url).send().await {
                if map_resp.status().is_success() {
                    let map_body = read_body_limited(map_resp, 256 * 1024).await;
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

    // Check .env files for dangerous public client env prefixes
    let public_prefixes = ["NEXT_PUBLIC_", "VITE_", "EXPO_PUBLIC_", "NUXT_PUBLIC_"];
    for env_name in [".env", ".env.local", ".env.production"] {
        let p = root.join(env_name);
        if let Ok(content) = std::fs::read_to_string(&p) {
            for (idx, line) in content.lines().enumerate() {
                let upper = line.trim_start().to_uppercase();
                if let Some(prefix) = public_prefixes.iter().find(|pref| upper.starts_with(*pref)) {
                    if upper.contains("SERVICE_ROLE")
                        || upper.contains("SECRET")
                        || upper.contains("DATABASE_URL")
                        || upper.contains("PRIVATE_KEY")
                    {
                        let key_name = line.split('=').next().unwrap_or(line).trim();
                        findings.push(DiscoveredFinding {
                            title: format!("Dangerous Client Env Prefix: {}", key_name),
                            description: format!(
                                "A variável '{}' usa prefixo '{}', fazendo o bundler expor esse segredo no navegador.",
                                key_name, prefix
                            ),
                            category: "Secrets & Frontend".into(),
                            severity: "critical".into(),
                            tool: "troia-bundles".into(),
                            target: env_name.into(),
                            file_location: Some(format!("{}:{}", p.display(), idx + 1)),
                            remediation: Some(format!(
                                "Remova o prefixo '{}' e acesse essa variável apenas no backend (Server Actions / API Routes).",
                                prefix
                            )),
                            fingerprint: make_fingerprint(&["public-env-secret", &p.to_string_lossy(), key_name]),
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
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_api_paths_from_js_finds_api_and_graphql_routes() {
        let js = r#"
            fetch("/api/users/profile");
            axios.post('/api/v1/orders?limit=10');
            const g = "/graphql/v1";
            const ignored = "/assets/logo.png";
        "#;
        let paths = extract_api_paths_from_js(js);
        assert!(paths.contains(&"/api/users/profile".to_string()));
        assert!(paths.contains(&"/api/v1/orders".to_string()));
        assert!(paths.contains(&"/graphql/v1".to_string()));
        assert!(!paths.iter().any(|p| p.contains("logo.png")));
    }

    #[test]
    fn test_find_secret_matches_detects_and_masks_credentials() {
        let fake_key = ["sk_live_", "dummy_example_value_123456"].concat();
        let js = format!(r#"const k = "{}";"#, fake_key);
        let hits = find_secret_matches(&js);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "Stripe Live Secret Key");
        assert_eq!(hits[0].1, "critical");
        assert!(!hits[0].2.contains("dummy_example_value_123456"));
        assert!(hits[0].2.contains("..."));
    }
}
