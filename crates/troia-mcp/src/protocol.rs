use serde_json::{json, Value};
use std::path::PathBuf;
use troia_core::auditors::api_auth::replay_har_entries;
use troia_core::db::Database;
use troia_core::orchestrator::{
    persist_scan_results, persist_scan_results_full, persist_scan_results_with_routes,
    run_audit_for_asset, run_audit_with_progress, run_native_audit_for_asset,
};
use troia_core::reports::{
    generate_html_report_full, generate_markdown_report_full, generate_sarif_report,
};

fn tool_definitions() -> Value {
    json!([
        {
            "name": "troia_list_assets",
            "description": "Lista todos os projetos/sites (assets) cadastrados no Troia, incluindo pasta local, URLs e perfil de scan.",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "troia_run_scan",
            "description": "Executa os auditores nativos do Troia (banco/RLS, bundles JS, Source Maps, headers/CORS) em um asset autorizado e salva no SQLite.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string", "description": "ID do asset retornado por troia_list_assets" },
                    "profile": { "type": "string", "enum": ["passive_prod", "active_local"], "description": "Opcional: sobrescreve o perfil padrão do asset" }
                },
                "required": ["asset_id"]
            }
        },
        {
            "name": "troia_get_findings",
            "description": "Lista vulnerabilidades e exposições encontradas pelo Troia, ordenadas por severidade.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "severity": { "type": "string", "enum": ["all", "critical", "high", "medium", "low"] },
                    "status": { "type": "string", "enum": ["all", "pending", "confirmed", "fixed", "false_positive", "accepted_risk"] },
                    "search": { "type": "string" }
                }
            }
        },
        {
            "name": "troia_get_evidence",
            "description": "Retorna os detalhes completos, sugestão de correção e evidências técnicas de um achado específico.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "finding_id": { "type": "string" }
                },
                "required": ["finding_id"]
            }
        },
        {
            "name": "troia_update_finding",
            "description": "Atualiza o status de triagem de um achado (ex.: confirmed, fixed, false_positive).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "finding_id": { "type": "string" },
                    "status": { "type": "string", "enum": ["pending", "confirmed", "fixed", "false_positive", "accepted_risk"] }
                },
                "required": ["finding_id", "status"]
            }
        },
        {
            "name": "troia_retest_finding",
            "description": "Re-executa a auditoria no asset de um achado para verificar se a vulnerabilidade foi corrigida. Marca como 'fixed' automaticamente se não reproduzir.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "finding_id": { "type": "string" }
                },
                "required": ["finding_id"]
            }
        },
        {
            "name": "troia_export_report",
            "description": "Gera um relatório de segurança padronizado do Troia (com logo, stack, rotas descobertas e achados) em markdown, html ou sarif.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "format": { "type": "string", "enum": ["markdown", "html", "sarif"] }
                }
            }
        },
        {
            "name": "troia_get_routes",
            "description": "Lista todas as rotas/endpoints descobertos nos scans (com classificação auth/admin/api/static, status HTTP e formato de retorno).",
            "inputSchema": {
                "type": "object",
                "properties": {}
            }
        },
        {
            "name": "troia_clear_asset_results",
            "description": "Limpa apenas os resultados de testes (findings, scans, rotas e notificações) de um asset, preservando o cadastro e credenciais de teste.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string" }
                },
                "required": ["asset_id"]
            }
        },
        {
            "name": "troia_import_har",
            "description": "Importa um arquivo .har (exportado do DevTools) para fazer replay autenticado/não-autenticado das rotas reais em busca de exposição e IDOR.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "asset_id": { "type": "string" },
                    "har_path": { "type": "string" }
                },
                "required": ["asset_id", "har_path"]
            }
        }
    ])
}

fn ok_text(value: Value) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
            }
        ]
    })
}

fn err_text(msg: &str) -> Value {
    json!({
        "isError": true,
        "content": [{ "type": "text", "text": msg }]
    })
}

async fn call_tool(db_path: &PathBuf, name: &str, args: &Value) -> Value {
    let db = match Database::open(db_path) {
        Ok(d) => d,
        Err(e) => return err_text(&format!("Erro ao abrir SQLite: {}", e)),
    };

    match name {
        "troia_list_assets" => match db.list_assets() {
            Ok(assets) => {
                let redacted: Vec<Value> = assets
                    .into_iter()
                    .map(|a| {
                        let has_credentials = a.auth_config.user_a_password.is_some()
                            || a.auth_config.user_b_password.is_some()
                            || a.auth_config.user_a_token.is_some()
                            || a.auth_config.user_b_token.is_some()
                            || a.auth_config.user_a_cookie.is_some()
                            || a.auth_config.user_b_cookie.is_some()
                            || a.auth_config.admin_token.is_some();
                        json!({
                            "id": a.id,
                            "name": a.name,
                            "local_path": a.local_path,
                            "local_url": a.local_url,
                            "prod_url": a.prod_url,
                            "whitelist": a.whitelist,
                            "scan_profile": a.scan_profile,
                            "tech_stack": a.tech_stack,
                            "auth_summary": {
                                "auth_mode": a.auth_config.auth_mode,
                                "login_url": a.auth_config.login_url,
                                "has_credentials": has_credentials
                            },
                            "created_at": a.created_at
                        })
                    })
                    .collect();
                ok_text(json!({ "assets": redacted }))
            }
            Err(e) => err_text(&e.to_string()),
        },
        "troia_get_findings" => {
            let sev = args.get("severity").and_then(|v| v.as_str());
            let st = args.get("status").and_then(|v| v.as_str());
            let q = args.get("search").and_then(|v| v.as_str());
            match db.list_findings(sev, st, q) {
                Ok(findings) => ok_text(json!({ "count": findings.len(), "findings": findings })),
                Err(e) => err_text(&e.to_string()),
            }
        }
        "troia_get_evidence" => {
            let Some(id) = args.get("finding_id").and_then(|v| v.as_str()) else {
                return err_text("finding_id é obrigatório");
            };
            match (db.get_finding(id), db.list_evidence_for_finding(id)) {
                (Ok(finding), Ok(evidences)) => ok_text(json!({
                    "finding": finding,
                    "evidences": evidences
                })),
                (Err(e), _) | (_, Err(e)) => err_text(&e.to_string()),
            }
        }
        "troia_update_finding" => {
            let Some(id) = args.get("finding_id").and_then(|v| v.as_str()) else {
                return err_text("finding_id é obrigatório");
            };
            let Some(status) = args.get("status").and_then(|v| v.as_str()) else {
                return err_text("status é obrigatório");
            };
            match db.update_finding_status_checked(id, status) {
                Ok(0) => err_text(&format!("Finding '{}' não encontrado", id)),
                Ok(_) => ok_text(json!({ "updated": true, "finding_id": id, "status": status })),
                Err(e) => err_text(&e.to_string()),
            }
        }
        "troia_run_scan" => {
            let Some(asset_id) = args.get("asset_id").and_then(|v| v.as_str()) else {
                return err_text("asset_id é obrigatório");
            };
            let profile_override = args.get("profile").and_then(|v| v.as_str());
            if let Some(p) = profile_override {
                if !matches!(p, "passive_prod" | "active_local") {
                    return err_text("profile deve ser 'passive_prod' ou 'active_local'");
                }
            }
            let asset = match db.get_asset(asset_id) {
                Ok(a) => a,
                Err(e) => return err_text(&format!("Asset não encontrado: {}", e)),
            };
            let effective_profile = profile_override.unwrap_or(&asset.scan_profile).to_string();
            drop(db);

            let (findings, routes, tech_stack) =
                match run_audit_with_progress(&asset, profile_override, false, None, |_, _| {})
                    .await
                {
                    Ok(res) => res,
                    Err(e) => return err_text(&e.to_string()),
                };

            let db2 = match Database::open(db_path) {
                Ok(d) => d,
                Err(e) => return err_text(&e.to_string()),
            };
            match persist_scan_results_full(
                &db2,
                &asset,
                &effective_profile,
                &findings,
                &routes,
                &tech_stack,
            ) {
                Ok(summary) => ok_text(json!(summary)),
                Err(e) => err_text(&e.to_string()),
            }
        }
        "troia_retest_finding" => {
            let Some(finding_id) = args.get("finding_id").and_then(|v| v.as_str()) else {
                return err_text("finding_id é obrigatório");
            };
            let finding = match db.get_finding(finding_id) {
                Ok(f) => f,
                Err(e) => return err_text(&format!("Finding não encontrado: {}", e)),
            };
            if finding.tool == "har_replay" {
                return err_text("Achados de har_replay exigem re-importação de um novo arquivo .har via troia_import_har.");
            }
            let asset = match db.get_asset(&finding.asset_id) {
                Ok(a) => a,
                Err(e) => return err_text(&format!("Asset não encontrado: {}", e)),
            };
            let include_external = !finding.tool.starts_with("troia-");
            let target_fp = finding.fingerprint.clone();
            let effective_profile = asset.scan_profile.clone();
            drop(db);

            let new_findings = if include_external {
                match run_audit_for_asset(&asset, None, true).await {
                    Ok(f) => f,
                    Err(e) => return err_text(&e.to_string()),
                }
            } else {
                match run_native_audit_for_asset(&asset, None).await {
                    Ok(f) => f,
                    Err(e) => return err_text(&e.to_string()),
                }
            };

            let still_present = new_findings.iter().any(|f| f.fingerprint == target_fp);
            let db2 = match Database::open(db_path) {
                Ok(d) => d,
                Err(e) => return err_text(&e.to_string()),
            };
            if let Err(e) = persist_scan_results(&db2, &asset, &effective_profile, &new_findings) {
                return err_text(&format!("Falha ao salvar retest: {}", e));
            }

            if !still_present {
                if let Err(e) = db2.update_finding_status_checked(finding_id, "fixed") {
                    return err_text(&format!("Falha ao atualizar status: {}", e));
                }
            }

            ok_text(json!({
                "finding_id": finding_id,
                "still_vulnerable": still_present,
                "new_status": if still_present { finding.status } else { "fixed".to_string() }
            }))
        }
        "troia_export_report" => {
            let fmt = args
                .get("format")
                .and_then(|v| v.as_str())
                .unwrap_or("markdown");
            match (
                db.get_dashboard_stats(),
                db.list_findings(None, None, None),
                db.list_discovered_routes(),
                db.list_assets(),
            ) {
                (Ok(stats), Ok(findings), Ok(routes), Ok(assets)) => {
                    let stacks: Vec<String> =
                        assets.into_iter().flat_map(|a| a.tech_stack).collect();
                    let content = match fmt {
                        "html" => generate_html_report_full(&stats, &findings, &routes, &stacks),
                        "sarif" => generate_sarif_report(&findings),
                        _ => generate_markdown_report_full(&stats, &findings, &routes, &stacks),
                    };
                    ok_text(json!({ "format": fmt, "content": content }))
                }
                (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
                    err_text(&e.to_string())
                }
            }
        }
        "troia_get_routes" => match db.list_discovered_routes() {
            Ok(routes) => ok_text(json!({ "count": routes.len(), "routes": routes })),
            Err(e) => err_text(&e.to_string()),
        },
        "troia_clear_asset_results" => {
            let Some(asset_id) = args.get("asset_id").and_then(|v| v.as_str()) else {
                return err_text("asset_id é obrigatório");
            };
            match db.clear_asset_results(asset_id) {
                Ok(()) => ok_text(json!({ "cleared": true, "asset_id": asset_id })),
                Err(e) => err_text(&e.to_string()),
            }
        }
        "troia_import_har" => {
            let Some(asset_id) = args.get("asset_id").and_then(|v| v.as_str()) else {
                return err_text("asset_id é obrigatório");
            };
            let Some(har_path) = args.get("har_path").and_then(|v| v.as_str()) else {
                return err_text("har_path é obrigatório");
            };
            let asset = match db.get_asset(asset_id) {
                Ok(a) => a,
                Err(e) => return err_text(&e.to_string()),
            };
            if asset.whitelist.is_empty() {
                return err_text("Asset precisa ter whitelist configurada para importar .har.");
            }
            let har_p = std::path::Path::new(har_path);
            let meta = match std::fs::metadata(har_p) {
                Ok(m) => m,
                Err(e) => return err_text(&format!("Erro ao acessar HAR: {}", e)),
            };
            if !meta.is_file() {
                return err_text("har_path deve apontar para um arquivo regular.");
            }
            let ext_ok = har_p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("har") || e.eq_ignore_ascii_case("json"));
            if !ext_ok {
                return err_text("har_path deve ter extensão .har ou .json.");
            }
            if meta.len() > 50 * 1024 * 1024 {
                return err_text("Arquivo HAR excede o limite de 50 MB.");
            }
            let har_json = match std::fs::read_to_string(har_p) {
                Ok(c) => c,
                Err(e) => return err_text(&format!("Erro ao ler HAR: {}", e)),
            };
            drop(db);
            let (findings, routes) = replay_har_entries(&har_json, &asset).await;
            let db2 = match Database::open(db_path) {
                Ok(d) => d,
                Err(e) => return err_text(&e.to_string()),
            };
            match persist_scan_results_with_routes(&db2, &asset, "har_replay", &findings, &routes) {
                Ok(summary) => ok_text(json!(summary)),
                Err(e) => err_text(&e.to_string()),
            }
        }
        _ => err_text(&format!("Tool desconhecida: {}", name)),
    }
}

pub async fn handle_json_rpc(db_path: &PathBuf, req: &Value) -> Option<Value> {
    if !req.is_object() {
        return Some(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32600, "message": "Invalid Request" }
        }));
    }
    let id = req.get("id").cloned();
    if req.get("jsonrpc").and_then(|v| v.as_str()) != Some("2.0") {
        return id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32600, "message": "Invalid Request: jsonrpc must be '2.0'" }
            })
        });
    }
    let Some(method) = req.get("method").and_then(|m| m.as_str()) else {
        return id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": -32600, "message": "Invalid Request: missing method" }
            })
        });
    };

    // Notifications without id don't expect a response
    if method == "notifications/initialized" || id.is_none() {
        return None;
    }

    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {}
            },
            "serverInfo": {
                "name": "troia-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
        "ping" => json!({}),
        "tools/list" => json!({
            "tools": tool_definitions()
        }),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or(json!({}));
            let Some(name) = params
                .get("name")
                .and_then(|n| n.as_str())
                .filter(|s| !s.trim().is_empty())
            else {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": { "code": -32602, "message": "Invalid params: missing tool name" }
                }));
            };
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            call_tool(db_path, name, &args).await
        }
        _ => {
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", method)
                }
            }));
        }
    };

    Some(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mcp_initialize_and_tools_list() {
        let tmp_db = std::env::temp_dir().join(format!("troia_mcp_test_{}.db", std::process::id()));
        let _ = Database::open(&tmp_db).unwrap();

        let init_req = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize" });
        let init_resp = handle_json_rpc(&tmp_db, &init_req).await.unwrap();
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "troia-mcp");

        let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
        let list_resp = handle_json_rpc(&tmp_db, &list_req).await.unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 10);

        let call_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "troia_list_assets", "arguments": {} }
        });
        let call_resp = handle_json_rpc(&tmp_db, &call_req).await.unwrap();
        assert!(call_resp["result"]["content"][0]["text"].is_string());

        let _ = std::fs::remove_file(&tmp_db);
    }
}
