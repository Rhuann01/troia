#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_notification::NotificationExt;
use troia_core::auditors::api_auth::replay_har_entries;
use troia_core::auditors::attack_lab::run_pentest_vector;
use troia_core::db::Database;
use troia_core::models::{
    Asset, CreateAssetInput, DashboardStats, Evidence, Finding, NotificationItem,
    PentestCheckResult, RouteRecord, SavedReport, ScanRecord, ScanRunSummary, ToolStatus,
};
use troia_core::notify::{dispatch_scan_webhook, dispatch_webhook};
use troia_core::orchestrator::{
    persist_scan_results, persist_scan_results_full, persist_scan_results_with_routes,
    run_audit_for_asset, run_audit_with_progress,
};
use troia_core::reports::{
    generate_html_report_full, generate_markdown_report_full, generate_sarif_report,
};
use troia_core::tools::{install_tool_linux, list_tool_statuses};

struct AppState {
    db: Mutex<Database>,
    tools_cache: Mutex<Option<Vec<ToolStatus>>>,
    cancellations: Mutex<HashMap<String, Arc<AtomicBool>>>,
}

#[tauri::command]
fn get_dashboard_stats(state: State<AppState>) -> Result<DashboardStats, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.get_dashboard_stats().map_err(|e| e.to_string())
}

#[tauri::command]
fn list_assets(state: State<AppState>) -> Result<Vec<Asset>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_assets().map_err(|e| e.to_string())
}

#[tauri::command]
fn create_asset(state: State<AppState>, input: CreateAssetInput) -> Result<Asset, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.create_asset(input).map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_asset(state: State<AppState>, id: String) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.delete_asset(&id).map_err(|e| e.to_string())
}

#[tauri::command]
fn update_asset(
    state: State<AppState>,
    id: String,
    input: CreateAssetInput,
) -> Result<Asset, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.update_asset(&id, input).map_err(|e| e.to_string())
}

#[tauri::command]
fn list_findings(
    state: State<AppState>,
    severity: Option<String>,
    status: Option<String>,
    search: Option<String>,
) -> Result<Vec<Finding>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_findings(severity.as_deref(), status.as_deref(), search.as_deref())
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn update_finding_status(state: State<AppState>, id: String, status: String) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.update_finding_status(&id, &status)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_evidence(state: State<AppState>, finding_id: String) -> Result<Vec<Evidence>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_evidence_for_finding(&finding_id)
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_notifications(state: State<AppState>) -> Result<Vec<NotificationItem>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_notifications().map_err(|e| e.to_string())
}

#[tauri::command]
fn mark_notification_read(state: State<AppState>, id: String) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.mark_notification_read(&id).map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_tools_status(state: State<'_, AppState>) -> Result<Vec<ToolStatus>, String> {
    if let Ok(guard) = state.tools_cache.lock() {
        if let Some(cached) = guard.as_ref() {
            return Ok(cached.clone());
        }
    }
    let fresh = tokio::task::spawn_blocking(list_tool_statuses)
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(mut guard) = state.tools_cache.lock() {
        *guard = Some(fresh.clone());
    }
    Ok(fresh)
}

#[derive(serde::Serialize)]
struct McpInfo {
    binary_path: String,
    db_path: String,
}

#[tauri::command]
fn get_mcp_info() -> McpInfo {
    let db_path = Database::default_path().display().to_string();
    let binary_path = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| dir.join("troia-mcp")))
        .filter(|p| p.exists())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| {
            "/home/rhuann/Documentos/Projetos/Troia/target/debug/troia-mcp".to_string()
        });
    McpInfo {
        binary_path,
        db_path,
    }
}

#[tauri::command]
fn list_scans(state: State<AppState>) -> Result<Vec<ScanRecord>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_scans().map_err(|e| e.to_string())
}

#[tauri::command]
fn list_routes(state: State<AppState>) -> Result<Vec<RouteRecord>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_discovered_routes().map_err(|e| e.to_string())
}

#[derive(Clone, serde::Serialize)]
struct ScanProgressPayload {
    asset_id: String,
    asset_name: String,
    percent: u8,
    message: String,
}

#[tauri::command]
async fn run_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    asset_id: String,
    profile: Option<String>,
    include_external: Option<bool>,
) -> Result<ScanRunSummary, String> {
    let asset = {
        let db = state.db.lock().map_err(|e| e.to_string())?;
        db.get_asset(&asset_id).map_err(|e| e.to_string())?
    };

    let effective_profile = profile
        .clone()
        .unwrap_or_else(|| asset.scan_profile.clone());
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut map) = state.cancellations.lock() {
        map.insert(asset.id.clone(), cancel_flag.clone());
    }

    let _ = app.emit(
        "troia://scan-progress",
        ScanProgressPayload {
            asset_id: asset.id.clone(),
            asset_name: asset.name.clone(),
            percent: 5,
            message: format!("Iniciando scan ({})...", effective_profile),
        },
    );

    let scan_res = run_audit_with_progress(
        &asset,
        profile.as_deref(),
        include_external.unwrap_or(false),
        Some(cancel_flag.as_ref()),
        |pct, msg| {
            let _ = app.emit(
                "troia://scan-progress",
                ScanProgressPayload {
                    asset_id: asset.id.clone(),
                    asset_name: asset.name.clone(),
                    percent: pct,
                    message: msg.to_string(),
                },
            );
        },
    )
    .await;

    if let Ok(mut map) = state.cancellations.lock() {
        map.remove(&asset.id);
    }

    let (findings, routes, tech_stack) = scan_res.map_err(|e| e.to_string())?;

    let (summary, webhook_url) = {
        let db = state.db.lock().map_err(|e| e.to_string())?;
        let sum = persist_scan_results_full(
            &db,
            &asset,
            &effective_profile,
            &findings,
            &routes,
            &tech_stack,
        )
        .map_err(|e| e.to_string())?;
        let wh_enabled = db
            .get_setting("webhook_enabled")
            .ok()
            .flatten()
            .map(|v| v != "false")
            .unwrap_or(true);
        let wh = if wh_enabled {
            db.get_setting("webhook_url").ok().flatten()
        } else {
            None
        };
        (sum, wh)
    };

    if let Some(url) = webhook_url.filter(|u| !u.trim().is_empty()) {
        let app_clone = app.clone();
        let sum_clone = summary.clone();
        let prof_clone = effective_profile.clone();
        let asset_id_clone = asset.id.clone();
        let asset_name_clone = asset.name.clone();
        tokio::spawn(async move {
            match dispatch_scan_webhook(&url, &sum_clone, &prof_clone).await {
                Ok(()) => {
                    let _ = app_clone.emit(
                        "troia://scan-progress",
                        ScanProgressPayload {
                            asset_id: asset_id_clone,
                            asset_name: asset_name_clone,
                            percent: 100,
                            message: "Alerta enviado para o Webhook Discord/Slack.".to_string(),
                        },
                    );
                }
                Err(err) => {
                    let _ = app_clone.emit(
                        "troia://scan-progress",
                        ScanProgressPayload {
                            asset_id: asset_id_clone,
                            asset_name: asset_name_clone,
                            percent: 100,
                            message: format!("Erro ao enviar webhook: {}", err),
                        },
                    );
                }
            }
        });
    }

    if summary.critical_count > 0 {
        let _ = app
            .notification()
            .builder()
            .title(format!("Troia CRITICAL: {}", summary.asset_name))
            .body(format!(
                "{} falha(s) crítica(s) detectada(s) (ex.: exposição de banco/segredos).",
                summary.critical_count
            ))
            .show();
    } else {
        let _ = app
            .notification()
            .builder()
            .title(format!("Troia: Scan concluído ({})", summary.asset_name))
            .body(format!(
                "{} achado(s) registrado(s).",
                summary.findings_count
            ))
            .show();
    }

    Ok(summary)
}

#[tauri::command]
async fn retest_finding(state: State<'_, AppState>, finding_id: String) -> Result<bool, String> {
    let (finding, asset) = {
        let db = state.db.lock().map_err(|e| e.to_string())?;
        let f = db.get_finding(&finding_id).map_err(|e| e.to_string())?;
        let a = db.get_asset(&f.asset_id).map_err(|e| e.to_string())?;
        (f, a)
    };

    let include_external = !finding.tool.starts_with("troia-");
    let new_findings = run_audit_for_asset(&asset, None, include_external)
        .await
        .map_err(|e| e.to_string())?;

    let still_present = new_findings
        .iter()
        .any(|f| f.fingerprint == finding.fingerprint);
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let _ = persist_scan_results(&db, &asset, &asset.scan_profile, &new_findings);
    if !still_present {
        db.update_finding_status(&finding_id, "fixed")
            .map_err(|e| e.to_string())?;
    }
    Ok(!still_present)
}

#[tauri::command]
fn cancel_scan(state: State<AppState>, asset_id: String) -> Result<(), String> {
    if let Ok(map) = state.cancellations.lock() {
        if let Some(flag) = map.get(&asset_id) {
            flag.store(true, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[tauri::command]
fn clear_asset_results(state: State<AppState>, asset_id: String) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.clear_asset_results(&asset_id).map_err(|e| e.to_string())
}

#[tauri::command]
async fn import_har(
    state: State<'_, AppState>,
    asset_id: String,
    har_json: String,
) -> Result<ScanRunSummary, String> {
    let asset = {
        let db = state.db.lock().map_err(|e| e.to_string())?;
        db.get_asset(&asset_id).map_err(|e| e.to_string())?
    };
    let (findings, routes) = replay_har_entries(&har_json, &asset).await;
    let db = state.db.lock().map_err(|e| e.to_string())?;
    persist_scan_results_with_routes(&db, &asset, "har_replay", &findings, &routes)
        .map_err(|e| e.to_string())
}

fn slugify_name(name: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in name.to_lowercase().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "geral".to_string()
    } else {
        trimmed
    }
}

fn build_report_payload(
    db: &Database,
    asset_id: Option<&str>,
    format: &str,
) -> Result<(String, String, String, i64, i64), String> {
    let all_assets = db.list_assets().map_err(|e| e.to_string())?;
    let target_asset = asset_id.and_then(|id| all_assets.iter().find(|a| a.id == id).cloned());
    let asset_name = target_asset
        .as_ref()
        .map(|a| a.name.clone())
        .unwrap_or_else(|| "Geral".to_string());

    let mut findings = db
        .list_findings(None, None, None)
        .map_err(|e| e.to_string())?;
    let mut routes = db.list_discovered_routes().unwrap_or_default();
    if let Some(aid) = asset_id {
        findings.retain(|f| f.asset_id == aid);
        routes.retain(|r| r.asset_id == aid);
    }

    let stacks: Vec<String> = if let Some(ref a) = target_asset {
        a.tech_stack.clone()
    } else {
        all_assets.into_iter().flat_map(|a| a.tech_stack).collect()
    };

    let stats = DashboardStats {
        total_findings: findings.len() as i64,
        pending: findings.iter().filter(|f| f.status == "pending").count() as i64,
        critical: findings.iter().filter(|f| f.severity == "critical").count() as i64,
        high: findings.iter().filter(|f| f.severity == "high").count() as i64,
        medium: findings.iter().filter(|f| f.severity == "medium").count() as i64,
        low: findings.iter().filter(|f| f.severity == "low").count() as i64,
        assets_count: if target_asset.is_some() {
            1
        } else {
            db.get_dashboard_stats()
                .map(|s| s.assets_count)
                .unwrap_or(0)
        },
        unread_notifications: 0,
    };

    let (norm_fmt, ext, content) = match format {
        "html" => (
            "html",
            "html",
            generate_html_report_full(&stats, &findings, &routes, &stacks),
        ),
        "sarif" => ("sarif", "sarif.json", generate_sarif_report(&findings)),
        _ => (
            "md",
            "md",
            generate_markdown_report_full(&stats, &findings, &routes, &stacks),
        ),
    };

    Ok((
        asset_name,
        norm_fmt.to_string(),
        format!("{}::{}", ext, content),
        findings.len() as i64,
        routes.len() as i64,
    ))
}

#[tauri::command]
fn delete_findings(state: State<AppState>, ids: Vec<String>) -> Result<usize, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.delete_findings(&ids).map_err(|e| e.to_string())
}

#[tauri::command]
fn generate_and_save_report(
    state: State<AppState>,
    asset_id: Option<String>,
    format: String,
) -> Result<SavedReport, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let (asset_name, norm_fmt, ext_and_content, f_count, r_count) =
        build_report_payload(&db, asset_id.as_deref(), &format)?;
    let (_, content) = ext_and_content
        .split_once("::")
        .unwrap_or(("md", &ext_and_content));
    let title = format!("Relatório {} ({})", asset_name, norm_fmt.to_uppercase());
    db.save_report(
        asset_id.as_deref(),
        &asset_name,
        &title,
        &norm_fmt,
        content,
        f_count,
        r_count,
    )
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn list_reports(state: State<AppState>) -> Result<Vec<SavedReport>, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.list_reports().map_err(|e| e.to_string())
}

#[tauri::command]
fn delete_reports(state: State<AppState>, ids: Vec<String>) -> Result<usize, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.delete_reports(&ids).map_err(|e| e.to_string())
}

#[tauri::command]
async fn download_report_as(
    state: State<'_, AppState>,
    report_id: String,
) -> Result<Option<String>, String> {
    let report = {
        let db = state.db.lock().map_err(|e| e.to_string())?;
        db.get_report(&report_id).map_err(|e| e.to_string())?
    };

    let ext = match report.format.as_str() {
        "html" => "html",
        "sarif" => "sarif.json",
        _ => "md",
    };
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let slug = slugify_name(&report.asset_name);
    let default_dir = dirs::download_dir().unwrap_or_else(|| dirs::home_dir().unwrap_or_default());
    let default_path = default_dir.join(format!("troia-report-{}-{}.{}", slug, ts, ext));
    let default_str = default_path.display().to_string();

    let chosen_path = tokio::task::spawn_blocking(move || -> Result<Option<String>, String> {
        if let Ok(out) = std::process::Command::new("zenity")
            .args([
                "--file-selection",
                "--save",
                "--confirm-overwrite",
                "--title=Salvar relatório Troia",
                &format!("--filename={}", default_str),
            ])
            .output()
        {
            if out.status.success() {
                let p = String::from_utf8_lossy(&out.stdout).trim().to_string();
                if !p.is_empty() {
                    return Ok(Some(p));
                }
            } else {
                // User cancelled dialog (code 1) vs zenity missing
                if out.status.code() == Some(1) {
                    return Ok(None);
                }
            }
        }
        Ok(Some(default_str))
    })
    .await
    .map_err(|e| e.to_string())??;

    let Some(target_path) = chosen_path else {
        return Ok(None);
    };

    std::fs::write(&target_path, report.content).map_err(|e| e.to_string())?;
    Ok(Some(target_path))
}

#[tauri::command]
async fn run_pentest_check(
    state: State<'_, AppState>,
    asset_id: String,
    vector: String,
    custom_path: Option<String>,
) -> Result<Vec<PentestCheckResult>, String> {
    let (asset, routes) = {
        let db = state.db.lock().map_err(|e| e.to_string())?;
        let a = db.get_asset(&asset_id).map_err(|e| e.to_string())?;
        let r = db.list_discovered_routes().unwrap_or_default();
        (a, r)
    };
    run_pentest_vector(&asset, &vector, &routes, custom_path.as_deref()).await
}

#[tauri::command]
fn get_webhook_enabled(state: State<AppState>) -> Result<bool, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let val = db
        .get_setting("webhook_enabled")
        .map_err(|e| e.to_string())?;
    Ok(val.as_deref() != Some("false"))
}

#[tauri::command]
fn set_webhook_enabled(state: State<AppState>, enabled: bool) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.set_setting("webhook_enabled", if enabled { "true" } else { "false" })
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn export_report_file(
    state: State<AppState>,
    format: String,
    asset_id: Option<String>,
) -> Result<String, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let (asset_name, norm_fmt, ext_and_content, f_count, r_count) =
        build_report_payload(&db, asset_id.as_deref(), &format)?;
    let (ext, content) = ext_and_content
        .split_once("::")
        .unwrap_or(("md", &ext_and_content));

    let title = format!("Relatório {} ({})", asset_name, norm_fmt.to_uppercase());
    let _ = db.save_report(
        asset_id.as_deref(),
        &asset_name,
        &title,
        &norm_fmt,
        content,
        f_count,
        r_count,
    );

    let dir = dirs::download_dir().unwrap_or_else(|| dirs::home_dir().unwrap_or_default());
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let slug = slugify_name(&asset_name);
    let path = dir.join(format!("troia-report-{}-{}.{}", slug, ts, ext));
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[tauri::command]
fn get_webhook_url(state: State<AppState>) -> Result<String, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    Ok(db
        .get_setting("webhook_url")
        .map_err(|e| e.to_string())?
        .unwrap_or_default())
}

#[tauri::command]
fn save_webhook_url(state: State<AppState>, url: String) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.set_setting("webhook_url", url.trim())
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn test_webhook(url: String) -> Result<(), String> {
    dispatch_webhook(
        &url,
        "Webhook conectado com sucesso! Você receberá alertas em tempo real aqui.",
    )
    .await
}

#[tauri::command]
async fn install_tool(state: State<'_, AppState>, tool_id: String) -> Result<String, String> {
    let res = tokio::task::spawn_blocking(move || install_tool_linux(&tool_id))
        .await
        .map_err(|e| e.to_string())??;
    if let Ok(mut guard) = state.tools_cache.lock() {
        *guard = None;
    }
    Ok(res)
}

fn main() {
    #[cfg(target_os = "linux")]
    std::env::set_var("GDK_BACKEND", "x11");

    let db_path = Database::default_path();
    let db = Database::open(&db_path).expect("Failed to initialize Troia SQLite database");

    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .manage(AppState {
            db: Mutex::new(db),
            tools_cache: Mutex::new(None),
            cancellations: Mutex::new(HashMap::new()),
        })
        .invoke_handler(tauri::generate_handler![
            get_dashboard_stats,
            list_assets,
            create_asset,
            update_asset,
            delete_asset,
            clear_asset_results,
            list_findings,
            update_finding_status,
            delete_findings,
            list_evidence,
            list_notifications,
            mark_notification_read,
            get_tools_status,
            get_mcp_info,
            list_scans,
            list_routes,
            run_scan,
            cancel_scan,
            import_har,
            retest_finding,
            export_report_file,
            generate_and_save_report,
            list_reports,
            delete_reports,
            download_report_as,
            run_pentest_check,
            get_webhook_url,
            save_webhook_url,
            get_webhook_enabled,
            set_webhook_enabled,
            test_webhook,
            install_tool,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Troia");
}
