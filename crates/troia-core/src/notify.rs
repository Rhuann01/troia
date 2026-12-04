use crate::models::ScanRunSummary;
use chrono::Utc;
use serde_json::{json, Value};
use std::time::Duration;

fn fast_webhook_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .connect_timeout(Duration::from_secs(4))
        .user_agent("Troia-AppSec/0.1")
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

pub async fn dispatch_webhook_payload(webhook_url: &str, payload: Value) -> Result<(), String> {
    let url = webhook_url.trim();
    if url.is_empty() {
        return Ok(());
    }
    let client = fast_webhook_client();
    let resp = client
        .post(url)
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
    let payload = if url.contains("discord.com/api/webhooks") || url.contains("discordapp.com") {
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

    let payload = if url.contains("discord.com/api/webhooks") || url.contains("discordapp.com") {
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
            fields.push(json!({
                "name": "Stack Detectada",
                "value": summary.tech_stack.iter().map(|s| format!("`{}`", s)).collect::<Vec<_>>().join(" "),
                "inline": false
            }));
        }

        if !summary.top_findings.is_empty() {
            let list = summary
                .top_findings
                .iter()
                .map(|t| format!("• {}", t))
                .collect::<Vec<_>>()
                .join("\n");
            fields.push(json!({
                "name": "Principais Achados",
                "value": list,
                "inline": false
            }));
        }

        json!({
            "username": "Troia AppSec",
            "embeds": [{
                "title": title,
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
