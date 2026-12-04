#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_notification::NotificationExt;
use troia_core::auditors::api_auth::replay_har_entries;
use troia_core::db::Database;
use troia_core::models::{
    Asset, CreateAssetInput, DashboardStats, Evidence, Finding, NotificationItem, RouteRecord,
    ScanRecord, ScanRunSummary, ToolStatus,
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
fn update_finding_status(
    state: State<AppState>,
    id: String,
    status: String,
) -> Result<(), String> {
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

    let effective_profile = profile.clone().unwrap_or_else(|| asset.scan_profile.clone());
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
        let wh = db.get_setting("webhook_url").ok().flatten();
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
            .body(format!("{} achado(s) registrado(s).", summary.findings_count))
            .show();
    }

    Ok(summary)
}

#[tauri::command]
async fn retest_finding(
    state: State<'_, AppState>,
    finding_id: String,
) -> Result<bool, String> {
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

    let still_present = new_findings.iter().any(|f| f.fingerprint == finding.fingerprint);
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

#[tauri::command]
fn export_report_file(state: State<AppState>, format: String) -> Result<String, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    let stats = db.get_dashboard_stats().map_err(|e| e.to_string())?;
    let findings = db.list_findings(None, None, None).map_err(|e| e.to_string())?;
    let routes = db.list_discovered_routes().unwrap_or_default();
    let stacks: Vec<String> = db
        .list_assets()
        .unwrap_or_default()
        .into_iter()
        .flat_map(|a| a.tech_stack)
        .collect();

    let (ext, content) = match format.as_str() {
        "html" => ("html", generate_html_report_full(&stats, &findings, &routes, &stacks)),
        "sarif" => ("sarif.json", generate_sarif_report(&findings)),
        _ => ("md", generate_markdown_report_full(&stats, &findings, &routes, &stacks)),
    };

    let dir = dirs::download_dir().unwrap_or_else(|| dirs::home_dir().unwrap_or_default());
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = dir.join(format!("troia-report-{}.{}", ts, ext));
    std::fs::write(&path, content).map_err(|e| e.to_string())?;
    Ok(path.display().to_string())
}

#[tauri::command]
fn get_webhook_url(state: State<AppState>) -> Result<String, String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    Ok(db.get_setting("webhook_url").map_err(|e| e.to_string())?.unwrap_or_default())
}

#[tauri::command]
fn save_webhook_url(state: State<AppState>, url: String) -> Result<(), String> {
    let db = state.db.lock().map_err(|e| e.to_string())?;
    db.set_setting("webhook_url", url.trim()).map_err(|e| e.to_string())
}

#[tauri::command]
async fn test_webhook(url: String) -> Result<(), String> {
    dispatch_webhook(&url, "Webhook conectado com sucesso! Você receberá alertas em tempo real aqui.").await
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
            get_webhook_url,
            save_webhook_url,
            test_webhook,
            install_tool,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Troia");
}
