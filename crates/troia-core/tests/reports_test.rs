use troia_core::db::Database;
use troia_core::models::{DashboardStats, Finding, RouteRecord};
use troia_core::reports::{
    generate_html_report_with_routes, generate_markdown_report_with_routes, generate_sarif_report,
};

fn sample_data() -> (DashboardStats, Vec<Finding>) {
    let stats = DashboardStats {
        total_findings: 1,
        pending: 1,
        critical: 1,
        high: 0,
        medium: 0,
        low: 0,
        assets_count: 1,
        unread_notifications: 0,
    };
    let findings = vec![Finding {
        id: "f1".into(),
        scan_id: "s1".into(),
        asset_id: "a1".into(),
        asset_name: "MeuSaaS".into(),
        title: "Supabase Table 'users' Exposed".into(),
        description: "42 rows accessible via anon_key".into(),
        category: "Database & RLS".into(),
        severity: "critical".into(),
        status: "pending".into(),
        tool: "troia-db".into(),
        target: "https://xyz.supabase.co/rest/v1/users".into(),
        file_location: Some("supabase/migrations/001.sql".into()),
        remediation: Some("ALTER TABLE public.users ENABLE ROW LEVEL SECURITY;".into()),
        evidence_count: 1,
        fingerprint: "abcd1234".into(),
        created_at: "2026-12-03T18:00:00Z".into(),
    }];
    (stats, findings)
}

#[test]
fn test_report_exporters() {
    let (stats, findings) = sample_data();
    let routes = vec![RouteRecord {
        id: "r1".into(),
        scan_id: "s1".into(),
        asset_id: "a1".into(),
        url: "https://meuapp.com/api/orders".into(),
        source: "katana".into(),
        status_code: 200,
        content_type: "application/json".into(),
        response_shape: "JSON array[5] { id, email, total }".into(),
        created_at: "2026-12-03T18:00:00Z".into(),
    }];

    let md = generate_markdown_report_with_routes(&stats, &findings, &routes);
    assert!(md.contains("Troia · Relatório Padronizado de Segurança"));
    assert!(md.contains("[CRITICAL] Supabase Table 'users' Exposed"));
    assert!(md.contains("JSON array[5] { id, email, total }"));

    let html = generate_html_report_with_routes(&stats, &findings, &routes);
    assert!(html.contains("<svg"));
    assert!(html.contains("TROIA · AppSec Studio"));
    assert!(html.contains("Rotas &amp; Endpoints Descobertos"));

    let sarif = generate_sarif_report(&findings);
    assert!(sarif.contains("\"version\": \"2.1.0\""));
    assert!(sarif.contains("Troia AppSec Studio"));
}

#[test]
fn test_sqlite_settings_persistence() {
    let tmp = std::env::temp_dir().join(format!("troia_settings_test_{}.db", std::process::id()));
    let db = Database::open(&tmp).unwrap();

    assert_eq!(db.get_setting("webhook_url").unwrap(), None);
    db.set_setting("webhook_url", "https://discord.com/api/webhooks/123")
        .unwrap();
    assert_eq!(
        db.get_setting("webhook_url").unwrap().as_deref(),
        Some("https://discord.com/api/webhooks/123")
    );

    let _ = std::fs::remove_file(&tmp);
}
