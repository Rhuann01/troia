use super::{
    build_http_client, make_fingerprint, mask_secret, read_body_limited, DiscoveredEvidence,
    DiscoveredFinding,
};
use reqwest::Url;
use serde_json::json;

fn normalize_origin(base_url: &str) -> String {
    if let Ok(parsed) = Url::parse(base_url) {
        if let Some(host) = parsed.host_str() {
            return match parsed.port() {
                Some(port) => format!("{}://{}:{}", parsed.scheme(), host, port),
                None => format!("{}://{}", parsed.scheme(), host),
            };
        }
    }
    base_url.trim_end_matches('/').to_string()
}

fn is_valid_env_response(content_type: &str, body: &str) -> bool {
    let ct_lower = content_type.to_lowercase();
    if ct_lower.contains("text/html") || ct_lower.contains("application/xhtml") {
        return false;
    }

    let body_lower = body.to_lowercase();
    let trimmed_lower = body_lower.trim_start();
    if trimmed_lower.starts_with("<!doctype")
        || trimmed_lower.starts_with("<html")
        || body_lower.contains("<script")
        || body_lower.contains("</")
    {
        return false;
    }

    body.lines().any(|raw_line| {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let Some((key, val)) = line.split_once('=') else {
            return false;
        };
        let key = key.trim();
        let val = val.trim();
        !key.is_empty()
            && !val.is_empty()
            && key.bytes().any(|b| b.is_ascii_uppercase())
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    })
}

pub async fn audit_headers_and_exposed_files(
    base_url: &str,
    profile: &str,
) -> Vec<DiscoveredFinding> {
    let mut findings = Vec::new();
    let client = build_http_client();
    let base = base_url.trim_end_matches('/');

    // 1. Security Headers & CORS check on root
    if let Ok(resp) = client
        .get(base)
        .header("Origin", "https://evil-origin.example")
        .send()
        .await
    {
        let headers = resp.headers().clone();

        // CORS reflection or wildcard with credentials
        let acao = headers
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let acac = headers
            .get("access-control-allow-credentials")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");

        if acao == "https://evil-origin.example"
            || (acao == "*" && acac.eq_ignore_ascii_case("true"))
        {
            findings.push(DiscoveredFinding {
                title: "CORS Misconfiguration (Origin Reflection / Credentials)".into(),
                description: format!(
                    "O servidor respondeu com Access-Control-Allow-Origin: '{}' e Allow-Credentials: '{}', permitindo que sites externos façam requisições autenticadas.",
                    acao, acac
                ),
                category: "Configuration".into(),
                severity: "high".into(),
                tool: "troia-headers".into(),
                target: base.into(),
                file_location: None,
                remediation: Some("Restrinja Access-Control-Allow-Origin apenas aos domínios confiáveis do seu app.".into()),
                fingerprint: make_fingerprint(&["cors-misconfig", base]),
                evidences: vec![DiscoveredEvidence {
                    kind: "http_headers".into(),
                    summary: format!("ACAO: {} | ACAC: {}", acao, acac),
                    payload_json: json!({
                        "url": base,
                        "sent_origin": "https://evil-origin.example",
                        "access_control_allow_origin": acao,
                        "access_control_allow_credentials": acac
                    }).to_string(),
                    masked: false,
                }],
            });
        }

        // Missing key security headers
        let mut missing = Vec::new();
        let csp_val = headers
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let has_frame_ancestors = csp_val.to_lowercase().contains("frame-ancestors");
        if csp_val.is_empty() {
            missing.push("Content-Security-Policy");
        }
        if !headers.contains_key("x-frame-options") && !has_frame_ancestors {
            missing.push("X-Frame-Options");
        }
        if !headers.contains_key("x-content-type-options") {
            missing.push("X-Content-Type-Options");
        }
        if base.starts_with("https://") && !headers.contains_key("strict-transport-security") {
            missing.push("Strict-Transport-Security");
        }

        if !missing.is_empty() {
            findings.push(DiscoveredFinding {
                title: format!("Missing Security Headers ({})", missing.join(", ")),
                description: format!(
                    "Os headers de proteção {} estão ausentes na resposta principal, aumentando exposição a clickjacking e XSS.",
                    missing.join(", ")
                ),
                category: "Headers & TLS".into(),
                severity: "low".into(),
                tool: "troia-headers".into(),
                target: base.into(),
                file_location: None,
                remediation: Some("Adicione X-Content-Type-Options: nosniff, X-Frame-Options: DENY e Content-Security-Policy no middleware/proxy.".into()),
                fingerprint: make_fingerprint(&["missing-headers", base]),
                evidences: vec![DiscoveredEvidence {
                    kind: "http_headers".into(),
                    summary: format!("Ausentes: {}", missing.join(", ")),
                    payload_json: json!({ "url": base, "missing_headers": missing }).to_string(),
                    masked: false,
                }],
            });
        }

        // Insecure Set-Cookie flags
        for cookie in headers.get_all("set-cookie") {
            if let Ok(c_str) = cookie.to_str() {
                let cookie_name = c_str.split('=').next().unwrap_or("").trim().to_lowercase();
                let is_sensitive_cookie = ["session", "token", "auth", "sid", "jwt"]
                    .iter()
                    .any(|kw| cookie_name.contains(kw));
                let lower = c_str.to_lowercase();
                let missing_secure = base.starts_with("https://") && !lower.contains("secure");
                if is_sensitive_cookie
                    && (!lower.contains("httponly")
                        || !lower.contains("samesite")
                        || missing_secure)
                {
                    let masked_cookie = if let Some((nv, attrs)) = c_str.split_once(';') {
                        let name = nv.split('=').next().unwrap_or("cookie").trim();
                        format!("{}=***; {}", name, attrs.trim())
                    } else {
                        let name = c_str.split('=').next().unwrap_or("cookie").trim();
                        format!("{}=***", name)
                    };
                    findings.push(DiscoveredFinding {
                        title: "Session Cookie Missing HttpOnly / Secure / SameSite Flags".into(),
                        description: "Cookie de autenticação/sessão emitido sem flags HttpOnly, Secure ou SameSite, facilitando roubo via XSS ou CSRF.".into(),
                        category: "Session & Auth".into(),
                        severity: "medium".into(),
                        tool: "troia-headers".into(),
                        target: base.into(),
                        file_location: None,
                        remediation: Some("Configure os cookies de sessão com HttpOnly; Secure; SameSite=Lax (ou Strict).".into()),
                        fingerprint: make_fingerprint(&["insecure-cookie", base, &cookie_name]),
                        evidences: vec![DiscoveredEvidence {
                            kind: "http_headers".into(),
                            summary: "Set-Cookie sem HttpOnly/Secure/SameSite".into(),
                            payload_json: json!({ "set_cookie": masked_cookie }).to_string(),
                            masked: true,
                        }],
                    });
                }
            }
        }
    }

    // 2. Exposed sensitive files & debug endpoints
    let paths: &[(&str, &str, &str, &str)] = if profile == "active_local" {
        &[
            (
                "/.env",
                "Exposed .env File",
                "critical",
                "APP_KEY|DATABASE_URL|SUPABASE|SECRET|PASSWORD|=",
            ),
            (
                "/.git/config",
                "Exposed .git/config Repository",
                "high",
                "[core]",
            ),
            (
                "/swagger.json",
                "Exposed Swagger/OpenAPI Spec",
                "low",
                "openapi",
            ),
            ("/openapi.json", "Exposed OpenAPI Spec", "low", "openapi"),
            ("/.DS_Store", "Exposed .DS_Store File", "low", "Bud1"),
        ]
    } else {
        &[
            (
                "/.env",
                "Exposed .env File",
                "critical",
                "APP_KEY|DATABASE_URL|SUPABASE|SECRET|PASSWORD|=",
            ),
            (
                "/.git/config",
                "Exposed .git/config Repository",
                "high",
                "[core]",
            ),
        ]
    };

    let origin_base = normalize_origin(base_url);

    for (path, title, sev, marker) in paths {
        let url = format!("{}{}", origin_base, path);
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                let content_type = resp
                    .headers()
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let body = read_body_limited(resp, 256 * 1024).await;
                if !body.is_empty() {
                    let is_exposed = if *path == "/.env" {
                        is_valid_env_response(&content_type, &body)
                    } else {
                        let matched = marker.split('|').any(|m| !m.is_empty() && body.contains(m));
                        let trimmed_lower = body.trim_start().to_lowercase();
                        matched
                            && !trimmed_lower.starts_with("<!doctype")
                            && !trimmed_lower.starts_with("<html")
                    };
                    if is_exposed {
                        let preview = if *path == "/.env" {
                            body.lines()
                                .take(6)
                                .map(|line| {
                                    if let Some((k, v)) = line.split_once('=') {
                                        format!("{}={}", k.trim(), mask_secret(v.trim()))
                                    } else {
                                        line.to_string()
                                    }
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        } else {
                            body.chars().take(240).collect::<String>()
                        };
                        findings.push(DiscoveredFinding {
                            title: (*title).into(),
                            description: format!(
                                "O arquivo/endpoint sensível '{}' respondeu HTTP 200 publicamente.",
                                url
                            ),
                            category: "Exposure".into(),
                            severity: (*sev).into(),
                            tool: "troia-headers".into(),
                            target: url.clone(),
                            file_location: None,
                            remediation: Some(format!(
                                "Bloqueie o acesso público a '{}' no servidor web (Nginx/Vercel) e rotacione quaisquer segredos expostos.",
                                path
                            )),
                            fingerprint: make_fingerprint(&["exposed-file", &url]),
                            evidences: vec![DiscoveredEvidence {
                                kind: "http_response".into(),
                                summary: format!("HTTP 200 em {}", path),
                                payload_json: json!({
                                    "url": url,
                                    "preview": preview
                                }).to_string(),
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
    fn test_normalize_origin_preserves_port_and_strips_path() {
        assert_eq!(
            normalize_origin("https://example.com/api/v1?foo=bar"),
            "https://example.com"
        );
        assert_eq!(
            normalize_origin("http://localhost:3000/dashboard"),
            "http://localhost:3000"
        );
        assert_eq!(normalize_origin("example.com/"), "example.com");
    }

    #[test]
    fn test_is_valid_env_response_rejects_html_and_accepts_dotenv() {
        assert!(is_valid_env_response(
            "text/plain",
            "# comment\nDATABASE_URL=postgres://user:pass@localhost/db\n"
        ));
        assert!(!is_valid_env_response(
            "text/html; charset=utf-8",
            "DATABASE_URL=postgres://fake"
        ));
        assert!(!is_valid_env_response(
            "text/plain",
            "<!DOCTYPE html><html><body>KEY=VALUE</body></html>"
        ));
        assert!(!is_valid_env_response(
            "text/plain",
            "lowercase_key=value\nempty_val=\n"
        ));
    }
}
