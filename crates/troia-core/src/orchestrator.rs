use crate::auditors::{api_auth, bundles, database, headers, is_url_in_whitelist, DiscoveredFinding};
use crate::db::Database;
use crate::models::{Asset, ScanRunSummary};
use crate::scanners;
use crate::TroiaError;

pub async fn run_native_audit_for_asset(
    asset: &Asset,
    profile_override: Option<&str>,
) -> Result<Vec<DiscoveredFinding>, TroiaError> {
    run_audit_for_asset(asset, profile_override, false).await
}

pub async fn run_audit_for_asset(
    asset: &Asset,
    profile_override: Option<&str>,
    include_external: bool,
) -> Result<Vec<DiscoveredFinding>, TroiaError> {
    run_audit_with_progress(asset, profile_override, include_external, |_, _| {}).await
}

pub async fn run_audit_with_progress<F>(
    asset: &Asset,
    profile_override: Option<&str>,
    include_external: bool,
    mut on_progress: F,
) -> Result<Vec<DiscoveredFinding>, TroiaError>
where
    F: FnMut(u8, &str),
{
    let profile = profile_override.unwrap_or(&asset.scan_profile);
    let target_url = if profile == "active_local" {
        asset.local_url.as_deref().or(asset.prod_url.as_deref())
    } else {
        asset.prod_url.as_deref().or(asset.local_url.as_deref())
    };

    if let Some(url) = target_url {
        if !is_url_in_whitelist(url, asset) {
            return Err(TroiaError::Validation(format!(
                "URL '{}' não está na whitelist autorizada do asset '{}'.",
                url, asset.name
            )));
        }
    }

    let mut all_findings = Vec::new();
    let mut js_text = String::new();

    if let Some(url) = target_url {
        on_progress(15, &format!("Auditando Headers, CORS e arquivos expostos em {}...", url));
        let header_findings = headers::audit_headers_and_exposed_files(url, profile).await;
        all_findings.extend(header_findings);

        on_progress(32, "Baixando e varrendo bundles .js e Source Maps...");
        let bundle_res = bundles::audit_web_bundles(url).await;
        js_text = bundle_res.collected_js_text;
        all_findings.extend(bundle_res.findings);
    }

    let mut discovered_routes = Vec::new();
    if let Some(lp) = asset.local_path.as_deref() {
        on_progress(48, &format!("Analisando código local, Server Actions e rotas em {}...", lp));
        all_findings.extend(bundles::audit_local_frontend_files(lp));
        let (api_code_findings, routes) = api_auth::audit_local_api_and_actions(lp);
        all_findings.extend(api_code_findings);
        discovered_routes = routes;
    }

    if let Some(url) = target_url {
        on_progress(62, "Testando rotas de API, IDOR e controle de acesso...");
        all_findings.extend(api_auth::audit_runtime_api_auth(url, asset, &discovered_routes).await);
    }

    on_progress(76, "Auditando bancos de dados (Supabase, Firebase, portas TCP)...");
    let db_findings =
        database::audit_databases_from_context(target_url, &js_text, asset.local_path.as_deref())
            .await;
    all_findings.extend(db_findings);

    if include_external {
        on_progress(88, "Executando scanners Linux externos (Gitleaks, Trivy, Semgrep, Nuclei, Nmap)...");
        all_findings.extend(scanners::run_external_scanners(asset, target_url, profile).await);
    }

    on_progress(100, &format!("Auditoria finalizada com {} achado(s).", all_findings.len()));
    Ok(all_findings)
}

pub fn persist_scan_results(
    db: &Database,
    asset: &Asset,
    profile: &str,
    findings: &[DiscoveredFinding],
) -> Result<ScanRunSummary, TroiaError> {
    let modules = vec![
        "troia-db".to_string(),
        "troia-bundles".to_string(),
        "troia-headers".to_string(),
    ];
    let scan_id = db.create_scan(&asset.id, profile, &modules)?;

    let mut critical_count = 0usize;
    let mut high_count = 0usize;

    for f in findings {
        if f.severity == "critical" {
            critical_count += 1;
        } else if f.severity == "high" {
            high_count += 1;
        }
        let finding_id = db.upsert_finding(&scan_id, &asset.id, f)?;
        if f.severity == "critical" {
            db.create_notification(
                &format!("CRITICAL: {}", f.title),
                &format!("{} ({})", f.description, asset.name),
                "critical",
                Some(&finding_id),
            )?;
        }
    }

    db.complete_scan(&scan_id, "completed", findings.len() as i64)?;

    if critical_count == 0 && !findings.is_empty() {
        db.create_notification(
            &format!("Scan concluído: {}", asset.name),
            &format!("{} achado(s) detectado(s).", findings.len()),
            "info",
            None,
        )?;
    }

    Ok(ScanRunSummary {
        scan_id,
        asset_name: asset.name.clone(),
        findings_count: findings.len(),
        critical_count,
        high_count,
    })
}
