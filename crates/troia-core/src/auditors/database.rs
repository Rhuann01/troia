use super::{
    build_http_client, make_fingerprint, read_body_limited, DiscoveredEvidence, DiscoveredFinding,
};
use reqwest::Url;
use serde_json::{json, Value};
use std::path::Path;
use std::time::Duration;
use tokio::net::TcpStream;

fn extract_supabase_creds(text: &str) -> Option<(String, String)> {
    // Look for https://<ref>.supabase.co and JWT eyJ...
    let mut sb_url = None;
    let mut search = text;
    while let Some(idx) = search.find(".supabase.co") {
        let prefix = &search[..idx];
        if let Some(http_idx) = prefix.rfind("https://") {
            let candidate = format!("{}.supabase.co", &prefix[http_idx..]);
            if candidate.len() < 80 && !candidate.contains(' ') && !candidate.contains('"') {
                sb_url = Some(candidate);
                break;
            }
        }
        search = &search[idx + 12..];
    }

    let url = sb_url?;
    // Find JWT starting with eyJ
    let mut jwt = None;
    let mut j_search = text;
    while let Some(idx) = j_search.find("eyJ") {
        let rest = &j_search[idx..];
        let token: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
            .collect();
        if token.matches('.').count() == 2 && token.len() > 80 {
            jwt = Some(token);
            break;
        }
        j_search = &j_search[idx + 3..];
    }

    jwt.map(|k| (url, k))
}

fn extract_firebase_rtdb_url(text: &str) -> Option<String> {
    for suffix in [".firebaseio.com", ".firebasedatabase.app"] {
        let mut search = text;
        while let Some(idx) = search.find(suffix) {
            let prefix = &search[..idx];
            if let Some(http_idx) = prefix.rfind("https://") {
                let candidate = format!("{}{}", &prefix[http_idx..], suffix);
                if candidate.len() < 120 && !candidate.contains(' ') && !candidate.contains('"') {
                    return Some(candidate);
                }
            }
            search = &search[idx + suffix.len()..];
        }
    }
    None
}

pub async fn audit_supabase_exposure(supabase_url: &str, anon_key: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let client = build_http_client();
    let base = supabase_url.trim_end_matches('/');

    // 1. Probe Storage buckets (/storage/v1/bucket) for public listability
    let bucket_url = format!("{}/storage/v1/bucket", base);
    if let Ok(b_resp) = client
        .get(&bucket_url)
        .header("apikey", anon_key)
        .header("Authorization", format!("Bearer {}", anon_key))
        .send()
        .await
    {
        if b_resp.status().is_success() {
            if let Ok(buckets) = b_resp.json::<Vec<Value>>().await {
                if !buckets.is_empty() {
                    let bucket_names: Vec<String> = buckets
                        .iter()
                        .filter_map(|b| {
                            b.get("name")
                                .or_else(|| b.get("id"))
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string())
                        })
                        .collect();
                    let has_public_bucket = buckets
                        .iter()
                        .any(|b| b.get("public").and_then(|v| v.as_bool()) == Some(true));
                    findings.push(DiscoveredFinding {
                        title: format!("Supabase Storage Buckets Publicly Listable ({})", buckets.len()),
                        description: format!(
                            "O endpoint '/storage/v1/bucket' respondeu com {} bucket(s) usando apenas a anon_key: {}.",
                            buckets.len(),
                            if bucket_names.is_empty() { "desconhecido".to_string() } else { bucket_names.join(", ") }
                        ),
                        category: "Database & RLS".into(),
                        severity: if has_public_bucket { "high" } else { "medium" }.into(),
                        tool: "troia-db".into(),
                        target: bucket_url.clone(),
                        file_location: None,
                        remediation: Some("Restrinja políticas de storage.buckets e storage.objects para usuários autenticados (auth.uid()) quando os buckets não forem intencionalmente públicos.".into()),
                        fingerprint: make_fingerprint(&["supabase-storage-buckets", base]),
                        evidences: vec![DiscoveredEvidence {
                            kind: "database_exposure".into(),
                            summary: format!("{} bucket(s) listáveis via anon_key", buckets.len()),
                            payload_json: json!({ "url": bucket_url, "buckets": bucket_names, "has_public_bucket": has_public_bucket }).to_string(),
                            masked: false,
                        }],
                    });
                }
            }
        }
    }

    // 2. Fetch PostgREST OpenAPI schema to list exposed tables & RPC functions
    let schema_url = format!("{}/rest/v1/", base);
    let Ok(resp) = client
        .get(&schema_url)
        .header("apikey", anon_key)
        .header("Authorization", format!("Bearer {}", anon_key))
        .send()
        .await
    else {
        return findings;
    };

    if !resp.status().is_success() {
        return findings;
    }

    let Ok(spec) = resp.json::<Value>().await else {
        return findings;
    };

    let Some(paths) = spec.get("paths").and_then(|p| p.as_object()) else {
        return findings;
    };

    let rpc_funcs: Vec<String> = paths
        .keys()
        .filter_map(|k| k.strip_prefix("/rpc/").map(|s| s.to_string()))
        .collect();
    if !rpc_funcs.is_empty() {
        let preview: Vec<&str> = rpc_funcs.iter().take(20).map(|s| s.as_str()).collect();
        findings.push(DiscoveredFinding {
            title: format!("Supabase RPC Functions Exposed in OpenAPI ({})", rpc_funcs.len()),
            description: format!(
                "O schema PostgREST em '{}' expõe {} função(ões) RPC para a role anon: {}.",
                schema_url,
                rpc_funcs.len(),
                preview.join(", ")
            ),
            category: "Database & RLS".into(),
            severity: "medium".into(),
            tool: "troia-db".into(),
            target: format!("{}/rest/v1/rpc/", base),
            file_location: None,
            remediation: Some("Revogue permissão de execução para anon ('REVOKE EXECUTE ON FUNCTION ... FROM anon') nas funções RPC que não devem ser públicas e valide auth.uid() dentro delas.".into()),
            fingerprint: make_fingerprint(&["supabase-rpc", base]),
            evidences: vec![DiscoveredEvidence {
                kind: "database_exposure".into(),
                summary: format!("{} função(ões) RPC expostas", rpc_funcs.len()),
                payload_json: json!({ "schema_url": schema_url, "rpc_functions": rpc_funcs }).to_string(),
                masked: false,
            }],
        });
    }

    for path_key in paths
        .keys()
        .filter(|k| *k != "/" && !k.starts_with("/rpc/"))
        .take(15)
    {
        let table = path_key.trim_start_matches('/');
        let probe_url = format!("{}/rest/v1/{}?select=*&limit=3", base, table);

        if let Ok(t_resp) = client
            .get(&probe_url)
            .header("apikey", anon_key)
            .header("Authorization", format!("Bearer {}", anon_key))
            .header("Prefer", "count=exact")
            .send()
            .await
        {
            if t_resp.status().is_success() {
                let content_range = t_resp
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("unknown")
                    .to_string();

                if let Ok(rows) = t_resp.json::<Vec<Value>>().await {
                    if !rows.is_empty() {
                        let cols: Vec<String> = rows
                            .first()
                            .and_then(|r| r.as_object())
                            .map(|o| o.keys().cloned().collect())
                            .unwrap_or_default();

                        let row_count = content_range.split('/').nth(1).unwrap_or("?").to_string();

                        findings.push(DiscoveredFinding {
                            title: format!(
                                "Supabase Table '{}' Exposed Without Auth ({} rows)",
                                table, row_count
                            ),
                            description: format!(
                                "A tabela '{}' respondeu publicamente usando apenas a anon_key. {} registro(s) acessíveis com colunas: {}.",
                                table,
                                row_count,
                                cols.join(", ")
                            ),
                            category: "Database & RLS".into(),
                            severity: "critical".into(),
                            tool: "troia-db".into(),
                            target: format!("{}/rest/v1/{}", base, table),
                            file_location: None,
                            remediation: Some(format!(
                                "ALTER TABLE public.{} ENABLE ROW LEVEL SECURITY;\nCREATE POLICY \"{}_owner_only\" ON public.{}\n  FOR ALL USING (auth.uid() = user_id);",
                                table, table, table
                            )),
                            fingerprint: make_fingerprint(&["supabase-rls", base, table]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "database_exposure".into(),
                                summary: format!(
                                    "Tabela '{}': {} linhas visíveis | Colunas: {}",
                                    table,
                                    row_count,
                                    cols.join(", ")
                                ),
                                payload_json: json!({
                                    "table": table,
                                    "total_rows": row_count,
                                    "columns": cols,
                                    "sample_count": rows.len()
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

    findings
}

pub async fn audit_firebase_rtdb(rtdb_url: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let client = build_http_client();
    let probe = format!("{}/.json?shallow=true", rtdb_url.trim_end_matches('/'));

    if let Ok(resp) = client.get(&probe).send().await {
        if resp.status().is_success() {
            let body = read_body_limited(resp, 128 * 1024).await;
            if body.trim() != "null" && body.trim_start().starts_with('{') {
                findings.push(DiscoveredFinding {
                    title: "Firebase Realtime Database Publicly Readable".into(),
                    description: format!(
                        "O endpoint '{}' retornou dados sem autenticação (regra '.read': true).",
                        probe
                    ),
                    category: "Database & RLS".into(),
                    severity: "critical".into(),
                    tool: "troia-db".into(),
                    target: rtdb_url.into(),
                    file_location: None,
                    remediation: Some("{\n  \"rules\": {\n    \".read\": \"auth != null\",\n    \".write\": \"auth != null\"\n  }\n}".into()),
                    fingerprint: make_fingerprint(&["firebase-rtdb", rtdb_url]),
                    evidences: vec![DiscoveredEvidence {
                        kind: "database_exposure".into(),
                        summary: "RTDB respondeu HTTP 200 em /.json?shallow=true".into(),
                        payload_json: json!({ "url": probe, "preview": body.chars().take(200).collect::<String>() }).to_string(),
                        masked: true,
                    }],
                });
            }
        }
    }

    findings
}

pub async fn audit_open_db_ports(target_url: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let Ok(parsed) = Url::parse(target_url) else {
        return findings;
    };
    let Some(host) = parsed.host_str() else {
        return findings;
    };

    // Only probe non-localhost public/VPS hosts
    if matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]") {
        return findings;
    }

    let db_ports = [
        (5432, "PostgreSQL"),
        (3306, "MySQL / MariaDB"),
        (27017, "MongoDB"),
        (6379, "Redis"),
    ];

    let mut handles = Vec::with_capacity(db_ports.len());
    for (port, name) in db_ports {
        let addr = format!("{}:{}", host, port);
        let host_owned = host.to_string();
        handles.push(tokio::spawn(async move {
            let open = tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(&addr))
                .await
                .is_ok_and(|r| r.is_ok());
            (port, name, addr, host_owned, open)
        }));
    }

    for h in handles {
        if let Ok((port, name, addr, host_owned, true)) = h.await {
            findings.push(DiscoveredFinding {
                title: format!("Exposed {} Port ({}) on Public Host", name, port),
                description: format!(
                    "A porta {} ({}) aceitou conexão TCP direta em '{}'. Bancos não devem ficar expostos à internet.",
                    port, name, host_owned
                ),
                category: "Database & Network".into(),
                severity: "critical".into(),
                tool: "troia-db".into(),
                target: addr.clone(),
                file_location: None,
                remediation: Some(format!(
                    "Faça bind do {} apenas em 127.0.0.1 e bloqueie a porta {} no firewall (ufw deny {}/tcp).",
                    name, port, port
                )),
                fingerprint: make_fingerprint(&["open-db-port", &host_owned, &port.to_string()]),
                evidences: vec![DiscoveredEvidence {
                    kind: "tcp_probe".into(),
                    summary: format!("TCP connect bem-sucedido em {}", addr),
                    payload_json: json!({ "host": host_owned, "port": port, "service": name }).to_string(),
                    masked: false,
                }],
            });
        }
    }

    findings
}

pub fn audit_local_sql_migrations(local_path: &str) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let root = Path::new(local_path);
    let migrations_dir = root.join("supabase").join("migrations");
    if !migrations_dir.exists() {
        return findings;
    }

    if let Ok(entries) = std::fs::read_dir(&migrations_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) == Some("sql") {
                if let Ok(sql) = std::fs::read_to_string(&p) {
                    let upper = sql.to_uppercase();
                    if upper.contains("SECURITY DEFINER") && !upper.contains("SET SEARCH_PATH") {
                        findings.push(DiscoveredFinding {
                            title: "Postgres SECURITY DEFINER Function Missing search_path".into(),
                            description: format!(
                                "A migration '{}' define função SECURITY DEFINER sem 'SET search_path', abrindo brecha para escalada de privilégio.",
                                p.display()
                            ),
                            category: "Database & RLS".into(),
                            severity: "high".into(),
                            tool: "troia-db".into(),
                            target: p.display().to_string(),
                            file_location: Some(p.display().to_string()),
                            remediation: Some("Adicione 'SET search_path = public, pg_temp' na definição da função.".into()),
                            fingerprint: make_fingerprint(&["sec-definer", &p.to_string_lossy()]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "sql_migration".into(),
                                summary: "SECURITY DEFINER sem SET search_path".into(),
                                payload_json: json!({ "file": p.display().to_string() }).to_string(),
                                masked: false,
                            }],
                        });
                    }
                    if upper.contains("CREATE POLICY")
                        && (upper.contains("USING (TRUE)")
                            || upper.contains("USING(TRUE)")
                            || upper.contains("WITH CHECK (TRUE)")
                            || upper.contains("WITH CHECK(TRUE)"))
                    {
                        findings.push(DiscoveredFinding {
                            title: "Permissive RLS Policy (USING (true) / WITH CHECK (true))".into(),
                            description: format!(
                                "A migration '{}' define uma política RLS permissiva com USING (true) ou WITH CHECK (true), permitindo acesso irrestrito aos registros.",
                                p.display()
                            ),
                            category: "Database & RLS".into(),
                            severity: "medium".into(),
                            tool: "troia-db".into(),
                            target: p.display().to_string(),
                            file_location: Some(p.display().to_string()),
                            remediation: Some("Substitua USING (true) / WITH CHECK (true) por expressões restritivas baseadas em auth.uid() ou roles específicas.".into()),
                            fingerprint: make_fingerprint(&["permissive-rls", &p.to_string_lossy()]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "sql_migration".into(),
                                summary: "CREATE POLICY com USING (true) ou WITH CHECK (true)".into(),
                                payload_json: json!({ "file": p.display().to_string() }).to_string(),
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

pub async fn audit_databases_from_context(
    target_url: Option<&str>,
    js_text: &str,
    local_path: Option<&str>,
) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let mut combined_text = js_text.to_string();

    let lp_owned = local_path.map(str::to_string);
    let (sql_findings, env_text) = tokio::task::spawn_blocking(move || {
        let mut f = Vec::new();
        let mut env = String::new();
        if let Some(lp) = lp_owned.as_deref() {
            for env_name in [".env", ".env.local", ".env.production"] {
                if let Ok(c) = std::fs::read_to_string(Path::new(lp).join(env_name)) {
                    env.push_str(&c);
                    env.push('\n');
                }
            }
            f = audit_local_sql_migrations(lp);
        }
        (f, env)
    })
    .await
    .unwrap_or_default();
    findings.extend(sql_findings);
    combined_text.push_str(&env_text);

    if let Some((sb_url, anon_key)) = extract_supabase_creds(&combined_text) {
        findings.extend(audit_supabase_exposure(&sb_url, &anon_key).await);
    }

    if let Some(rtdb_url) = extract_firebase_rtdb_url(&combined_text) {
        findings.extend(audit_firebase_rtdb(&rtdb_url).await);
    }

    if let Some(url) = target_url {
        findings.extend(audit_open_db_ports(url).await);
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_supabase_creds_parses_url_and_jwt() {
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImFiY2RlZmdoaWprIiwicm9sZSI6ImFub24ifQ.signature_part_123456";
        let bundle = format!(
            r#"window.__ENV = {{ SUPABASE_URL: "https://abcdefghijk.supabase.co", KEY: "{}" }};"#,
            jwt
        );
        let parsed = extract_supabase_creds(&bundle);
        assert_eq!(
            parsed,
            Some((
                "https://abcdefghijk.supabase.co".to_string(),
                jwt.to_string()
            ))
        );
        assert_eq!(extract_supabase_creds("no credentials here"), None);
    }

    #[test]
    fn test_extract_firebase_rtdb_url_parses_valid_endpoint() {
        let bundle = r#"const db = "https://my-app-default-rtdb.firebaseio.com/users.json";"#;
        assert_eq!(
            extract_firebase_rtdb_url(bundle),
            Some("https://my-app-default-rtdb.firebaseio.com".to_string())
        );
        assert_eq!(extract_firebase_rtdb_url("https://example.com"), None);
    }
}
