use crate::auditors::floor_char_boundary;
use crate::models::ScanRunSummary;
use chrono::Utc;
use reqwest::Url;
use serde_json::{json, Value};
use std::net::IpAddr;
use std::time::Duration;

fn is_forbidden_webhook_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

pub fn validate_webhook_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw.trim()).map_err(|_| "URL de webhook inválida.".to_string())?;
    if parsed.scheme() != "https" {
        return Err("Webhook deve usar protocolo HTTPS.".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "URL de webhook sem host válido.".to_string())?;
    let hl = host.to_lowercase();
    if hl == "localhost" || hl.ends_with(".local") || hl.ends_with(".internal") {
        return Err("Host interno/localhost não permitido para webhook.".into());
    }
    if let Ok(ip) = host.trim_matches(['[', ']']).parse::<IpAddr>() {
        if is_forbidden_webhook_ip(ip) {
            return Err("Endereço IP privado/loopback não permitido para webhook.".into());
        }
    }
    Ok(parsed)
}

fn is_discord_webhook(parsed: &Url) -> bool {
    parsed.host_str().is_some_and(|h| {
        let hl = h.to_lowercase();
        hl == "discord.com"
            || hl.ends_with(".discord.com")
            || hl == "discordapp.com"
            || hl.ends_with(".discordapp.com")
    })
}

fn truncate_chars(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let end = floor_char_boundary(s, max_bytes.saturating_sub(3));
    format!("{}...", &s[..end])
}

fn fast_webhook_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .connect_timeout(Duration::from_secs(4))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Troia-AppSec/0.1")
        .build()
        .expect("Failed to build webhook HTTP client")
}

pub async fn dispatch_webhook_payload(webhook_url: &str, payload: Value) -> Result<(), String> {
    let url = webhook_url.trim();
    if url.is_empty() {
        return Ok(());
    }
    let parsed = validate_webhook_url(url)?;
    let client = fast_webhook_client();
    let resp = client
        .post(parsed)
        .json(&payload)
        .send()
        .await
        .map_err(|e| e.to_string())?;

    if !resp.status().is_success() {
        return Err(format!("Webhook retornou status {}", resp.status()));
    }
    Ok(())
}

pub async fn dispatch_webhook(webhook_url: &str, message: &str) -> Result<(), String> {
    let url = webhook_url.trim();
    if url.is_empty() {
        return Ok(());
    }
    let parsed = validate_webhook_url(url)?;
    let payload = if is_discord_webhook(&parsed) {
        json!({
            "username": "Troia AppSec",
            "embeds": [{
                "title": "Troia · Teste de Conexão",
                "description": message,
                "color": 3447003,
                "footer": { "text": "Troia AppSec Studio • Linux Native" },
                "timestamp": Utc::now().to_rfc3339()
            }]
        })
    } else {
        json!({ "text": message })
    };
    dispatch_webhook_payload(url, payload).await
}

pub async fn dispatch_scan_webhook(
    webhook_url: &str,
    summary: &ScanRunSummary,
    profile: &str,
) -> Result<(), String> {
    let url = webhook_url.trim();
    if url.is_empty() {
        return Ok(());
    }

    let parsed = validate_webhook_url(url)?;
    let payload = if is_discord_webhook(&parsed) {
        let (title, color, status_text, action_label) = if summary.critical_count > 0 {
            (
                format!("Alerta Crítico — {}", summary.asset_name),
                15548997u32,
                "Foram encontradas falhas críticas que exigem correção imediata.",
                "Crítico",
            )
        } else if summary.high_count > 0 || summary.findings_count > 0 {
            (
                format!("Scan Concluído — {}", summary.asset_name),
                16098851u32,
                "Foram detectados pontos de atenção para revisão.",
                "Revisão",
            )
        } else {
            (
                format!("Scan Limpo — {}", summary.asset_name),
                1096065u32,
                "Nenhuma vulnerabilidade encontrada neste scan.",
                "Seguro",
            )
        };

        let mut fields = vec![
            json!({ "name": "Asset", "value": format!("`{}`", summary.asset_name), "inline": true }),
            json!({ "name": "Perfil", "value": format!("`{}`", profile), "inline": true }),
            json!({ "name": "Status", "value": format!("`{}`", action_label), "inline": true }),
            json!({ "name": "Total / Rotas", "value": format!("`{} / {}`", summary.findings_count, summary.routes_count), "inline": true }),
            json!({ "name": "Critical", "value": format!("`{}`", summary.critical_count), "inline": true }),
            json!({ "name": "High", "value": format!("`{}`", summary.high_count), "inline": true }),
        ];

        if !summary.tech_stack.is_empty() {
            let stack_val = truncate_chars(
                &summary
                    .tech_stack
                    .iter()
                    .map(|s| format!("`{}`", s))
                    .collect::<Vec<_>>()
                    .join(" "),
                1024,
            );
            fields.push(json!({
                "name": "Stack Detectada",
                "value": stack_val,
                "inline": false
            }));
        }

        if !summary.top_findings.is_empty() {
            let list = truncate_chars(
                &summary
                    .top_findings
                    .iter()
                    .map(|t| format!("• {}", t))
                    .collect::<Vec<_>>()
                    .join("\n"),
                1024,
            );
            fields.push(json!({
                "name": "Principais Achados",
                "value": list,
                "inline": false
            }));
        }

        json!({
            "username": "Troia AppSec",
            "embeds": [{
                "title": truncate_chars(&title, 256),
                "description": status_text,
                "color": color,
                "fields": fields,
                "footer": { "text": "Troia AppSec Studio" },
                "timestamp": Utc::now().to_rfc3339()
            }]
        })
    } else {
        json!({ "text": format_scan_webhook_message(summary) })
    };

    dispatch_webhook_payload(url, payload).await
}

pub fn format_scan_webhook_message(summary: &ScanRunSummary) -> String {
    if summary.critical_count > 0 {
        format!(
            "Troia CRITICAL Alert — {} | {} achado(s) ({} críticos, {} altos)",
            summary.asset_name, summary.findings_count, summary.critical_count, summary.high_count
        )
    } else {
        format!(
            "Troia Scan Concluído — {} | {} achado(s) ({} altos)",
            summary.asset_name, summary.findings_count, summary.high_count
        )
    }
}
