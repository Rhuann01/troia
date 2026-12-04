use crate::models::{DashboardStats, Finding, RouteRecord};
use chrono::Utc;
use serde_json::json;

pub fn generate_markdown_report(stats: &DashboardStats, findings: &[Finding]) -> String {
    generate_markdown_report_with_routes(stats, findings, &[])
}

pub fn generate_markdown_report_with_routes(
    stats: &DashboardStats,
    findings: &[Finding],
    routes: &[RouteRecord],
) -> String {
    generate_markdown_report_full(stats, findings, routes, &[])
}

pub fn explain_finding_impact(f: &Finding) -> (&'static str, &'static str) {
    let t = f.title.to_lowercase();
    let c = f.category.to_lowercase();
    if t.contains("supabase")
        || t.contains("rls")
        || t.contains("firebase")
        || c.contains("database")
    {
        (
            "Qualquer usuário externo com a chave pública do frontend pode consultar, listar ou até alterar registros diretamente na API do banco sem passar pelas regras da aplicação.",
            "Valide no Pentest Lab -> 'Banco, RLS & GraphQL' ou clique em Retest após habilitar Row Level Security (RLS) / Security Rules.",
        )
    } else if t.contains("idor") || t.contains("bola") {
        (
            "Um usuário autenticado consegue acessar, ler ou modificar dados pertencentes a outros usuários apenas trocando o ID na requisição.",
            "Valide no Pentest Lab -> 'Auth Bypass & Rotas' ou importe um .HAR com User B configurado para confirmar HTTP 403/404.",
        )
    } else if t.contains("unauthenticated") || t.contains("server action") || t.contains("graphql")
    {
        (
            "Qualquer visitante sem login pode chamar esta rota diretamente e obter dados internos ou executar ações sem autorização.",
            "Valide no Pentest Lab -> 'Auth Bypass & Rotas' para confirmar que a rota passa a exigir sessão (HTTP 401/403).",
        )
    } else if t.contains("jwt") {
        (
            "Tokens JWT sem expiração, com algoritmo fraco ou com dados sensíveis no payload podem ser lidos pelo cliente ou reutilizados indefinidamente em caso de vazamento.",
            "Inspecione o token no Pentest Lab -> 'JWT & Sessão' após ajustar as claims e assinatura no backend.",
        )
    } else if t.contains("secret")
        || t.contains("key")
        || t.contains("env")
        || t.contains("sourcemap")
        || c.contains("secret")
    {
        (
            "Credenciais, chaves privadas ou código-fonte completo podem ser extraídos do navegador/repositório e usados para acessar serviços de terceiros ou APIs internas.",
            "Revogue/rotacione as chaves imediatamente, remova o arquivo/sourcemap público e clique em Retest para confirmar.",
        )
    } else if t.contains("cors") {
        (
            "Sites maliciosos de terceiros podem fazer requisições autenticadas em nome da vítima e ler as respostas da sua API.",
            "Valide no Pentest Lab -> 'Storage, Métodos & CORS' para confirmar que origens não autorizadas não recebem Access-Control-Allow-Origin.",
        )
    } else if t.contains("x-frame-options")
        || t.contains("csp")
        || t.contains("hsts")
        || c.contains("header")
    {
        (
            "Sem headers de proteção, navegadores ficam mais expostos a Clickjacking (iframe oculto), XSS refletido ou downgrade de HTTPS.",
            "Valide no Pentest Lab -> 'Headers & Rate Limit' para confirmar presença de CSP, HSTS e X-Frame-Options.",
        )
    } else if t.contains("port") || t.contains("nmap") || t.contains("naabu") {
        (
            "Portas e serviços expostos aumentam a superfície de ataque de rede. Em domínios com Cloudflare/CDN, portas 80/443/8080/8443 podem refletir o proxy.",
            "Confirme no firewall do servidor de origem se apenas as portas necessárias estão abertas ao proxy/CDN.",
        )
    } else {
        (
            "Esta exposição pode ser usada como ponto de apoio para mapear a aplicação, elevar privilégios ou encadear outros ataques.",
            "Aplique a correção recomendada acima e utilize o botão Retest ou o Pentest Lab para confirmar que a defesa responde corretamente.",
        )
    }
}

fn group_stack_items(stacks: &[String]) -> (Vec<String>, Vec<String>, Vec<String>, Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    let mut os = Vec::new();
    let mut infra = Vec::new();
    let mut backend = Vec::new();
    let mut frontend = Vec::new();

    for raw in stacks {
        let s = raw.trim();
        if s.is_empty() || !seen.insert(s.to_string()) {
            continue;
        }
        if let Some(v) = s.strip_prefix("OS:") {
            os.push(v.trim().to_string());
        } else if let Some(v) = s
            .strip_prefix("Infra:")
            .or_else(|| s.strip_prefix("Proxy/CDN:"))
            .or_else(|| s.strip_prefix("Server:"))
        {
            infra.push(v.trim().to_string());
        } else if let Some(v) = s
            .strip_prefix("Backend:")
            .or_else(|| s.strip_prefix("API:"))
            .or_else(|| s.strip_prefix("Banco/BaaS:"))
        {
            backend.push(v.trim().to_string());
        } else if let Some(v) = s
            .strip_prefix("Frontend:")
            .or_else(|| s.strip_prefix("Build:"))
            .or_else(|| s.strip_prefix("UI:"))
            .or_else(|| s.strip_prefix("Serviços:"))
        {
            frontend.push(v.trim().to_string());
        } else {
            frontend.push(s.to_string());
        }
    }
    (os, infra, backend, frontend)
}

pub fn generate_markdown_report_full(
    stats: &DashboardStats,
    findings: &[Finding],
    routes: &[RouteRecord],
    stacks: &[String],
) -> String {
    let now = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let (os_items, infra_items, backend_items, frontend_items) = group_stack_items(stacks);
    let fmt_group = |v: &[String]| {
        if v.is_empty() {
            "Não identificado".to_string()
        } else {
            v.join(" • ")
        }
    };
    let stack_line = format!(
        "**Perfil Tecnológico & Ambiente:**  \n\
         - **Sistema Operacional (OS):** {}  \n\
         - **Infra / Servidor / Proxy:** {}  \n\
         - **Backend / API / Banco:** {}  \n\
         - **Frontend / UI / Serviços:** {}  \n\n",
        fmt_group(&os_items),
        fmt_group(&infra_items),
        fmt_group(&backend_items),
        fmt_group(&frontend_items)
    );
    let mut out = format!(
        "# Troia · Relatório Padronizado de Segurança\n\n\
         **Gerado em:** {}  \n\
         {}\
         **Resumo Executivo:**\n\n\
         | Total | Critical | High | Medium | Low | Rotas Mapeadas |\n\
         | :---: | :---: | :---: | :---: | :---: | :---: |\n\
         | {} | {} | {} | {} | {} | {} |\n\n---\n\n",
        now,
        stack_line,
        stats.total_findings,
        stats.critical,
        stats.high,
        stats.medium,
        stats.low,
        routes.len()
    );

    if !routes.is_empty() {
        let is_functional = |r: &&RouteRecord| {
            r.response_shape.starts_with("[api]")
                || r.response_shape.starts_with("[auth]")
                || r.response_shape.starts_with("[admin]")
                || r.response_shape.starts_with("[data]")
        };
        let functional: Vec<&RouteRecord> = routes.iter().filter(is_functional).collect();
        let secondary: Vec<&RouteRecord> = routes.iter().filter(|r| !is_functional(r)).collect();

        out.push_str(&format!(
            "## Rotas & Endpoints Descobertos ({} funcionais • {} estáticos/páginas/externos)\n\n",
            functional.len(),
            secondary.len()
        ));
        if !functional.is_empty() {
            out.push_str("### Endpoints Funcionais (API / Auth / Admin / Dados)\n\n");
            out.push_str("| URL / Rota | Origem | Status | Content-Type | Formato do Retorno |\n");
            out.push_str("| :--- | :--- | :---: | :--- | :--- |\n");
            for r in functional.iter().take(60) {
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                    r.url,
                    r.source,
                    if r.status_code == 0 {
                        "-".to_string()
                    } else {
                        r.status_code.to_string()
                    },
                    if r.content_type.is_empty() {
                        "-"
                    } else {
                        &r.content_type
                    },
                    if r.response_shape.is_empty() {
                        "-"
                    } else {
                        &r.response_shape
                    }
                ));
            }
            out.push('\n');
        }
        if !secondary.is_empty() {
            out.push_str("### Páginas, Recursos Estáticos & Links Externos\n\n");
            out.push_str("| URL / Rota | Origem | Status | Content-Type | Formato do Retorno |\n");
            out.push_str("| :--- | :--- | :---: | :--- | :--- |\n");
            for r in secondary.iter().take(60) {
                out.push_str(&format!(
                    "| `{}` | `{}` | `{}` | `{}` | `{}` |\n",
                    r.url,
                    r.source,
                    if r.status_code == 0 {
                        "-".to_string()
                    } else {
                        r.status_code.to_string()
                    },
                    if r.content_type.is_empty() {
                        "-"
                    } else {
                        &r.content_type
                    },
                    if r.response_shape.is_empty() {
                        "-"
                    } else {
                        &r.response_shape
                    }
                ));
            }
            out.push('\n');
        }
        out.push_str("---\n\n");
    }

    out.push_str("## Vulnerabilidades & Achados\n\n");
    if findings.is_empty() {
        out.push_str("_Nenhuma vulnerabilidade registrada._\n");
        return out;
    }

    for (i, f) in findings.iter().enumerate() {
        out.push_str(&format!(
            "### {}. [{}] {}\n\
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
        let (impact_txt, verify_txt) = explain_finding_impact(f);
        out.push_str(&format!(
            "\n**O que essa exposição permite:** {}\n\n**Como validar a correção:** {}\n",
            impact_txt, verify_txt
        ));
        if let Some(rem) = &f.remediation {
            out.push_str(&format!("\n**Como corrigir:**\n```text\n{}\n```\n", rem));
        }
        out.push_str("\n---\n\n");
    }
    out
}

pub fn generate_html_report(stats: &DashboardStats, findings: &[Finding]) -> String {
    generate_html_report_with_routes(stats, findings, &[])
}

pub fn generate_html_report_with_routes(
    stats: &DashboardStats,
    findings: &[Finding],
    routes: &[RouteRecord],
) -> String {
    generate_html_report_full(stats, findings, routes, &[])
}

pub fn generate_html_report_full(
    stats: &DashboardStats,
    findings: &[Finding],
    routes: &[RouteRecord],
    stacks: &[String],
) -> String {
    let now = Utc::now().format("%Y-%m-%d %H:%M UTC");
    let (os_items, infra_items, backend_items, frontend_items) = group_stack_items(stacks);
    let render_pills = |items: &[String]| -> String {
        if items.is_empty() {
            "<span style='font-size:12px;color:#86868b'>Não identificado</span>".to_string()
        } else {
            items
                .iter()
                .map(|s| format!("<span class='pill'>{}</span>", escape_html(s)))
                .collect::<Vec<_>>()
                .join(" ")
        }
    };
    let stack_section = format!(
        "<h2>Perfil do Alvo — Stack, Backend &amp; Sistema Operacional</h2>\
         <div class='stack-grid'>\
           <div class='card'><div class='sk'>Sistema Operacional (OS)</div><div class='sv'>{}</div></div>\
           <div class='card'><div class='sk'>Infra / Servidor / Proxy</div><div class='sv'>{}</div></div>\
           <div class='card'><div class='sk'>Backend / API / Banco</div><div class='sv'>{}</div></div>\
           <div class='card'><div class='sk'>Frontend / UI / Serviços</div><div class='sv'>{}</div></div>\
         </div>",
        render_pills(&os_items),
        render_pills(&infra_items),
        render_pills(&backend_items),
        render_pills(&frontend_items),
    );

    let mut routes_html = String::new();
    if !routes.is_empty() {
        let is_functional = |r: &&RouteRecord| {
            r.response_shape.starts_with("[api]")
                || r.response_shape.starts_with("[auth]")
                || r.response_shape.starts_with("[admin]")
                || r.response_shape.starts_with("[data]")
        };
        let functional: Vec<&RouteRecord> = routes.iter().filter(is_functional).collect();
        let secondary: Vec<&RouteRecord> = routes.iter().filter(|r| !is_functional(r)).collect();

        let render_rows = |list: &[&RouteRecord]| {
            let mut trs = String::new();
            for r in list.iter().take(60) {
                trs.push_str(&format!(
                    "<tr>\
                       <td class='mono'>{}</td>\
                       <td><span class='pill'>{}</span></td>\
                       <td class='mono'>{}</td>\
                       <td class='mono'>{}</td>\
                       <td class='mono'>{}</td>\
                     </tr>",
                    escape_html(&r.url),
                    escape_html(&r.source),
                    if r.status_code == 0 {
                        "-".to_string()
                    } else {
                        r.status_code.to_string()
                    },
                    escape_html(if r.content_type.is_empty() {
                        "-"
                    } else {
                        &r.content_type
                    }),
                    escape_html(if r.response_shape.is_empty() {
                        "-"
                    } else {
                        &r.response_shape
                    })
                ));
            }
            trs
        };

        let func_section = if functional.is_empty() {
            "<div class='card'>Nenhum endpoint funcional (API/Auth/Admin/Dados) descoberto neste scan.</div>".to_string()
        } else {
            format!(
                "<div class='card table-wrap'><table><thead><tr><th>Endpoint Funcional</th><th>Origem</th><th>Status</th><th>Content-Type</th><th>Classificação &amp; Retorno</th></tr></thead><tbody>{}</tbody></table></div>",
                render_rows(&functional)
            )
        };

        let sec_section = if secondary.is_empty() {
            String::new()
        } else {
            format!(
                "<details class='card' style='padding:14px 16px'><summary style='cursor:pointer;font-weight:600;font-size:13px'>Páginas, Recursos Estáticos &amp; Links Externos ({})</summary><div class='table-wrap' style='margin-top:12px'><table><thead><tr><th>URL</th><th>Origem</th><th>Status</th><th>Content-Type</th><th>Classificação</th></tr></thead><tbody>{}</tbody></table></div></details>",
                secondary.len(),
                render_rows(&secondary)
            )
        };

        routes_html = format!(
            "<h2>Rotas &amp; Endpoints Descobertos ({} funcionais • {} estáticos/outros)</h2>{}{}",
            functional.len(),
            secondary.len(),
            func_section,
            sec_section
        );
    }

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
        let loc_html = f
            .file_location
            .as_deref()
            .map(|l| format!("<div class='loc'>Arquivo: {}</div>", escape_html(l)))
            .unwrap_or_default();
        let (impact_txt, verify_txt) = explain_finding_impact(f);
        rows.push_str(&format!(
            "<div class='card'>\
               <div class='row-head'>\
                 <span class='badge' style='background:{}'>{}</span>\
                 <strong>{}</strong>\
                 <span class='meta'>{} • {} • {}</span>\
               </div>\
               <p class='target'>{}</p>\
               {}\
               <p>{}</p>\
               <div class='impact-box'>\
                 <div><strong>O que essa exposição permite:</strong> {}</div>\
                 <div style='margin-top:4px'><strong>Como validar:</strong> {}</div>\
               </div>\
               {}\
             </div>",
            color,
            escape_html(&f.severity.to_uppercase()),
            escape_html(&f.title),
            escape_html(&f.asset_name),
            escape_html(&f.tool),
            escape_html(&f.status),
            escape_html(&f.target),
            loc_html,
            escape_html(&f.description),
            escape_html(impact_txt),
            escape_html(verify_txt),
            rem_html
        ));
    }

    let logo_svg = "<svg width='56' height='56' viewBox='0 0 56 56' fill='none' xmlns='http://www.w3.org/2000/svg'>\
      <defs><linearGradient id='tg' x1='0' y1='0' x2='56' y2='56' gradientUnits='userSpaceOnUse'>\
        <stop stop-color='#3B82F6'/><stop offset='1' stop-color='#4F46E5'/>\
      </linearGradient></defs>\
      <rect width='56' height='56' rx='15' fill='url(#tg)'/>\
      <path d='M36 29c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C23.5 36.5 20 34 20 29v-7a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C30.51 19.81 33 21 35 21a1 1 0 0 1 1 1z' stroke='#fff' stroke-width='2.3' stroke-linecap='round' stroke-linejoin='round'/>\
    </svg>";

    format!(
        "<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'>\
         <title>Troia · Relatório de Segurança</title>\
         <style>\
           body{{font-family:-apple-system,BlinkMacSystemFont,'SF Pro Text',system-ui,sans-serif;background:#f5f5f7;color:#1d1d1f;margin:0;padding:40px 28px;line-height:1.5}}\
           .wrap{{max-width:980px;margin:0 auto}}\
           .header{{text-align:center;margin-bottom:28px;padding-bottom:22px;border-bottom:1px solid rgba(0,0,0,.08)}}\
           .header h1{{letter-spacing:-0.025em;margin:12px 0 4px;font-size:26px}}\
           .sub{{color:#6e6e73;font-size:13px}}\
           h2{{font-size:17px;letter-spacing:-0.015em;margin:26px 0 12px}}\
           .stats{{display:grid;grid-template-columns:repeat(6,1fr);gap:10px;margin-bottom:24px}}\
           .stack-grid{{display:grid;grid-template-columns:repeat(2,1fr);gap:12px;margin-bottom:16px}}\
           .stack-grid .card{{margin-bottom:0}}\
           .sk{{font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:#6e6e73;margin-bottom:8px}}\
           .sv{{display:flex;flex-wrap:wrap;gap:6px}}\
           .stat,.card{{background:#fff;border:1px solid rgba(0,0,0,.08);border-radius:16px;padding:16px}}\
           .stat{{text-align:center}}\
           .stat .k{{font-size:12px;color:#6e6e73}}\
           .stat .v{{font-size:24px;font-weight:700;margin-top:4px}}\
           .card{{margin-bottom:14px}}\
           .table-wrap{{padding:0;overflow-x:auto}}\
           table{{width:100%;border-collapse:collapse;font-size:12px}}\
           th,td{{text-align:left;padding:10px 14px;border-bottom:1px solid rgba(0,0,0,.06)}}\
           th{{color:#6e6e73;font-weight:600;background:#fafafa}}\
           .mono{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}}\
           .pill{{background:#eef2ff;color:#4338ca;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600}}\
           .row-head{{display:flex;align-items:center;gap:10px;flex-wrap:wrap}}\
           .badge{{color:#fff;font-size:11px;font-weight:700;padding:3px 10px;border-radius:999px}}\
           .meta{{margin-left:auto;font-size:12px;color:#6e6e73}}\
           .target{{font-family:ui-monospace,monospace;font-size:12px;color:#2563eb;margin:8px 0 4px;word-break:break-all}}\
           .loc{{font-family:ui-monospace,monospace;font-size:11px;color:#6e6e73;margin-bottom:6px}}\
           .impact-box{{background:#f8fafc;border:1px solid rgba(0,0,0,.07);border-radius:12px;padding:10px 12px;font-size:12px;color:#334155;margin-top:8px}}\
           pre{{background:#0f172a;color:#a7f3d0;padding:12px 14px;border-radius:12px;white-space:pre-wrap;word-break:break-word;font-size:12px;margin:10px 0 0}}\
           @media print{{body{{background:#fff;padding:0}} .card{{break-inside:avoid}}}}\
         </style></head><body><div class='wrap'>\
         <div class='header'>\
           {}\
           <h1>TROIA · AppSec Studio</h1>\
           <div class='sub'>Relatório Padronizado de Segurança • Gerado em {} • Ctrl+P para salvar como PDF</div>\
         </div>\
         <div class='stats'>\
           <div class='stat'><div class='k'>Total</div><div class='v'>{}</div></div>\
           <div class='stat'><div class='k'>Critical</div><div class='v' style='color:#e11d48'>{}</div></div>\
           <div class='stat'><div class='k'>High</div><div class='v' style='color:#f43f5e'>{}</div></div>\
           <div class='stat'><div class='k'>Medium</div><div class='v' style='color:#d97706'>{}</div></div>\
           <div class='stat'><div class='k'>Low</div><div class='v' style='color:#2563eb'>{}</div></div>\
           <div class='stat'><div class='k'>Rotas</div><div class='v' style='color:#4f46e5'>{}</div></div>\
         </div>\
         {}\
         {}\
         <h2>Vulnerabilidades &amp; Achados ({})</h2>\
         {}\
         </div></body></html>",
        logo_svg,
        now,
        stats.total_findings,
        stats.critical,
        stats.high,
        stats.medium,
        stats.low,
        routes.len(),
        stack_section,
        routes_html,
        findings.len(),
        if rows.is_empty() {
            "<div class='card'>Nenhuma vulnerabilidade registrada neste relatório.</div>".to_string()
        } else {
            rows
        }
    )
}

pub fn generate_sarif_report(findings: &[Finding]) -> String {
    let mut rules_map = std::collections::BTreeMap::new();
    let mut results = Vec::with_capacity(findings.len());

    for f in findings {
        let slug: String = f
            .category
            .to_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect();
        let rule_id = format!("troia/{}/{}", f.tool, slug.trim_matches('-'));
        rules_map.entry(rule_id.clone()).or_insert_with(|| {
            json!({
                "id": rule_id,
                "name": f.category,
                "shortDescription": { "text": f.title },
                "help": { "text": f.remediation.as_deref().unwrap_or(&f.description) }
            })
        });

        let level = match f.severity.as_str() {
            "critical" | "high" => "error",
            "medium" => "warning",
            _ => "note",
        };
        let raw_loc = f.file_location.as_deref().unwrap_or(&f.target);
        let (uri, start_line) = match raw_loc.rsplit_once(':') {
            Some((path_part, line_part)) if !path_part.is_empty() && !path_part.ends_with("//") => {
                if let Ok(line_num) = line_part.parse::<u64>() {
                    (path_part, Some(line_num.max(1)))
                } else {
                    (raw_loc, None)
                }
            }
            _ => (raw_loc, None),
        };
        let mut phys_loc = json!({
            "artifactLocation": { "uri": uri }
        });
        if let Some(line_num) = start_line {
            phys_loc["region"] = json!({ "startLine": line_num });
        }

        results.push(json!({
            "ruleId": rule_id,
            "level": level,
            "message": { "text": format!("{}: {}", f.title, f.description) },
            "partialFingerprints": { "primaryLocationLineHash": f.fingerprint },
            "locations": [{ "physicalLocation": phys_loc }]
        }));
    }

    let rules: Vec<serde_json::Value> = rules_map.into_values().collect();
    let sarif = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Troia AppSec Studio",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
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
        .replace('\'', "&#39;")
}
