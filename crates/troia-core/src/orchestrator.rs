use crate::auditors::{api_auth, bundles, database, headers, is_url_in_whitelist, DiscoveredFinding};
use crate::db::Database;
use crate::models::{Asset, RouteRecord, ScanRunSummary};
use crate::scanners;
use crate::TroiaError;

pub async fn run_native_audit_for_asset(
    asset: &Asset,
    profile_override: Option<&str>,
) -> Result<Vec<DiscoveredFinding>, TroiaError> {
    let (findings, _) = run_audit_with_progress(asset, profile_override, false, |_, _| {}).await?;
    Ok(findings)
}

pub async fn run_audit_for_asset(
    asset: &Asset,
    profile_override: Option<&str>,
    include_external: bool,
) -> Result<Vec<DiscoveredFinding>, TroiaError> {
    let (findings, _) =
        run_audit_with_progress(asset, profile_override, include_external, |_, _| {}).await?;
    Ok(findings)
}

pub async fn run_audit_with_progress<F>(
    asset: &Asset,
    profile_override: Option<&str>,
    include_external: bool,
    mut on_progress: F,
) -> Result<(Vec<DiscoveredFinding>, Vec<RouteRecord>), TroiaError>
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
    let mut chained_urls: Vec<(String, String)> = Vec::new();

    if let Some(url) = target_url {
        on_progress(12, &format!("Auditando Headers, CORS e arquivos expostos em {}...", url));
        all_findings.extend(headers::audit_headers_and_exposed_files(url, profile).await);

        on_progress(26, "Varrendo HTML (__NEXT_DATA__), bundles .js e Source Maps...");
        let bundle_res = bundles::audit_web_bundles(url).await;
        js_text = bundle_res.collected_js_text;
        for p in bundle_res.extracted_api_paths {
            chained_urls.push((p, "js-bundle".into()));
        }
        all_findings.extend(bundle_res.findings);
    }

    let mut discovered_routes = Vec::new();
    if let Some(lp) = asset.local_path.as_deref() {
        on_progress(40, &format!("Analisando código local, Server Actions e rotas em {}...", lp));
        all_findings.extend(bundles::audit_local_frontend_files(lp));
        let (api_code_findings, routes) = api_auth::audit_local_api_and_actions(lp);
        for r in &routes {
            chained_urls.push((r.api_path.clone(), "local-code".into()));
        }
        all_findings.extend(api_code_findings);
        discovered_routes = routes;
    }

    if include_external {
        on_progress(55, "Executando Recon & Scanners Linux (Katana, Feroxbuster, Subfinder, Checkov, Nuclei, Nmap)...");
        let ext = scanners::run_external_scanners(asset, target_url, profile).await;
        all_findings.extend(ext.findings);
        chained_urls.extend(ext.discovered_urls);
    }

    let mut route_records = Vec::new();
    if let Some(url) = target_url {
        on_progress(72, &format!("Encadeando {} rota(s) descoberta(s) para testes sem login, GraphQL e IDOR...", chained_urls.len()));
        let (chain_findings, recs) =
            api_auth::probe_discovered_routes_and_graphql(url, asset, &chained_urls).await;
        all_findings.extend(chain_findings);
        route_records = recs;

        all_findings.extend(api_auth::audit_runtime_api_auth(url, asset, &discovered_routes).await);
    }

    on_progress(88, "Auditando bancos de dados (Supabase, Firebase, portas TCP)...");
    let db_findings =
        database::audit_databases_from_context(target_url, &js_text, asset.local_path.as_deref())
            .await;
    all_findings.extend(db_findings);

    on_progress(
        100,
        &format!(
            "Auditoria finalizada: {} achado(s), {} rota(s) mapeada(s).",
            all_findings.len(),
            route_records.len()
        ),
    );
    Ok((all_findings, route_records))
}

pub fn persist_scan_results(
    db: &Database,
    asset: &Asset,
    profile: &str,
    findings: &[DiscoveredFinding],
) -> Result<ScanRunSummary, TroiaError> {
    persist_scan_results_with_routes(db, asset, profile, findings, &[])
}

pub fn persist_scan_results_with_routes(
    db: &Database,
    asset: &Asset,
    profile: &str,
    findings: &[DiscoveredFinding],
    routes: &[RouteRecord],
) -> Result<ScanRunSummary, TroiaError> {
    let modules = vec![
        "troia-db".to_string(),
        "troia-bundles".to_string(),
        "troia-api".to_string(),
        "troia-headers".to_string(),
    ];
    let scan_id = db.create_scan(&asset.id, profile, &modules)?;

    let mut critical_count = 0usize;
    let mut high_count = 0usize;
    let mut top_findings = Vec::new();

    for f in findings {
        if f.severity == "critical" {
            critical_count += 1;
            if top_findings.len() < 3 {
                top_findings.push(format!("[CRITICAL] {}", f.title));
            }
        } else if f.severity == "high" {
            high_count += 1;
            if top_findings.len() < 3 {
                top_findings.push(format!("[HIGH] {}", f.title));
            }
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

    if !routes.is_empty() {
        db.save_discovered_routes(&scan_id, &asset.id, routes)?;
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
        routes_count: routes.len(),
        top_findings,
    })
}
