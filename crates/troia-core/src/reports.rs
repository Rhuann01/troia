use crate::models::{DashboardStats, Finding};
use chrono::Utc;
use serde_json::json;

pub fn generate_markdown_report(stats: &DashboardStats, findings: &[Finding]) -> String {
    let now = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let mut out = format!(
        "# Troia — Relatório de Segurança\n\n\
         **Gerado em:** {}  \n\
         **Total de Achados:** {} (`Critical`: {}, `High`: {}, `Medium`: {}, `Low`: {})\n\n---\n\n",
        now, stats.total_findings, stats.critical, stats.high, stats.medium, stats.low
    );

    if findings.is_empty() {
        out.push_str("_Nenhuma vulnerabilidade registrada._\n");
        return out;
    }

    for (i, f) in findings.iter().enumerate() {
        out.push_str(&format!(
            "## {}. [{}] {}\n\
             - **Asset:** {} (`{}`)\n\
             - **Status:** `{}` | **Ferramenta:** `{}`\n",
            i + 1,
            f.severity.to_uppercase(),
            f.title,
            f.asset_name,
            f.target,
            f.status,
            f.tool
        ));
        if let Some(loc) = &f.file_location {
            out.push_str(&format!("- **Arquivo:** `{}`\n", loc));
        }
        out.push_str(&format!("\n{}\n", f.description));
        if let Some(rem) = &f.remediation {
            out.push_str(&format!("\n**Como corrigir:**\n```text\n{}\n```\n", rem));
        }
        out.push_str("\n---\n\n");
    }
    out
}

pub fn generate_html_report(stats: &DashboardStats, findings: &[Finding]) -> String {
    let now = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let mut rows = String::new();
    for f in findings {
        let color = match f.severity.as_str() {
            "critical" => "#e11d48",
            "high" => "#f43f5e",
            "medium" => "#d97706",
            "low" => "#2563eb",
            _ => "#6b7280",
        };
        let rem_html = f
            .remediation
            .as_deref()
            .map(|r| format!("<pre>{}</pre>", escape_html(r)))
            .unwrap_or_default();
        rows.push_str(&format!(
            "<div class='card'>\
               <div class='row-head'>\
                 <span class='badge' style='background:{}'>{}</span>\
                 <strong>{}</strong>\
                 <span class='meta'>{} • {}</span>\
               </div>\
               <p class='target'>{}</p>\
               <p>{}</p>\
               {}\
             </div>",
            color,
            escape_html(&f.severity.to_uppercase()),
            escape_html(&f.title),
            escape_html(&f.asset_name),
            escape_html(&f.status),
            escape_html(&f.target),
            escape_html(&f.description),
            rem_html
        ));
    }

    format!(
        "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'>\
         <title>Troia Security Report</title>\
         <style>\
           body{{font-family:-apple-system,BlinkMacSystemFont,system-ui,sans-serif;background:#f5f5f7;color:#1d1d1f;margin:0;padding:36px;line-height:1.5}}\
           .wrap{{max-width:920px;margin:0 auto}}\
           h1{{letter-spacing:-0.02em;margin:0 0 4px}}\
           .sub{{color:#6e6e73;font-size:13px;margin-bottom:24px}}\
           .stats{{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:24px}}\
           .stat,.card{{background:#fff;border:1px solid rgba(0,0,0,.08);border-radius:16px;padding:16px}}\
           .stat .v{{font-size:24px;font-weight:700;margin-top:4px}}\
           .card{{margin-bottom:14px}}\
           .row-head{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}\
           .badge{{color:#fff;font-size:11px;font-weight:700;padding:3px 9px;border-radius:999px}}\
           .meta{{margin-left:auto;font-size:12px;color:#6e6e73}}\
           .target{{font-family:monospace;font-size:12px;color:#3b82f6;margin:8px 0 4px}}\
           pre{{background:#111827;color:#a7f3d0;padding:12px;border-radius:10px;overflow-x:auto;font-size:12px}}\
           @media print{{body{{background:#fff;padding:0}} .card{{break-inside:avoid}}}}\
         </style></head><body><div class='wrap'>\
         <h1>Troia — Relatório de Segurança</h1>\
         <div class='sub'>Gerado em {} • Para salvar em PDF, use Ctrl+P → Salvar como PDF</div>\
         <div class='stats'>\
           <div class='stat'><div>Total</div><div class='v'>{}</div></div>\
           <div class='stat'><div>Critical</div><div class='v' style='color:#e11d48'>{}</div></div>\
           <div class='stat'><div>High</div><div class='v' style='color:#f43f5e'>{}</div></div>\
           <div class='stat'><div>Medium</div><div class='v' style='color:#d97706'>{}</div></div>\
           <div class='stat'><div>Low</div><div class='v' style='color:#2563eb'>{}</div></div>\
         </div>{}\
         </div></body></html>",
        now, stats.total_findings, stats.critical, stats.high, stats.medium, stats.low, rows
    )
}

pub fn generate_sarif_report(findings: &[Finding]) -> String {
    let results: Vec<_> = findings
        .iter()
        .map(|f| {
            let level = match f.severity.as_str() {
                "critical" | "high" => "error",
                "medium" => "warning",
                _ => "note",
            };
            json!({
                "ruleId": f.fingerprint,
                "level": level,
                "message": { "text": format!("{}: {}", f.title, f.description) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": f.file_location.as_deref().unwrap_or(&f.target)
                        }
                    }
                }]
            })
        })
        .collect();

    let sarif = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Troia AppSec Studio",
                    "version": "0.1.0"
                }
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
