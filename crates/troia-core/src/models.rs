use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetAuthConfig {
    #[serde(default)]
    pub auth_mode: Option<String>,
    #[serde(default)]
    pub login_url: Option<String>,
    #[serde(default)]
    pub user_a_email: Option<String>,
    #[serde(default)]
    pub user_a_password: Option<String>,
    #[serde(default)]
    pub user_b_email: Option<String>,
    #[serde(default)]
    pub user_b_password: Option<String>,
    #[serde(default)]
    pub user_a_token: Option<String>,
    #[serde(default)]
    pub user_b_token: Option<String>,
    #[serde(default)]
    pub user_a_cookie: Option<String>,
    #[serde(default)]
    pub user_b_cookie: Option<String>,
    #[serde(default)]
    pub admin_token: Option<String>,
    #[serde(default)]
    pub sample_resource_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Asset {
    pub id: String,
    pub name: String,
    pub local_path: Option<String>,
    pub local_url: Option<String>,
    pub prod_url: Option<String>,
    pub whitelist: Vec<String>,
    pub scan_profile: String,
    pub auth_config: AssetAuthConfig,
    #[serde(default)]
    pub tech_stack: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateAssetInput {
    pub name: String,
    pub local_path: Option<String>,
    pub local_url: Option<String>,
    pub prod_url: Option<String>,
    pub whitelist: Vec<String>,
    pub scan_profile: String,
    #[serde(default)]
    pub auth_config: AssetAuthConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub scan_id: String,
    pub asset_id: String,
    pub asset_name: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub severity: String,
    pub status: String,
    pub tool: String,
    pub target: String,
    pub file_location: Option<String>,
    pub remediation: Option<String>,
    pub evidence_count: i64,
    pub fingerprint: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub id: String,
    pub finding_id: String,
    pub kind: String,
    pub summary: String,
    pub payload_json: String,
    pub masked: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotificationItem {
    pub id: String,
    pub title: String,
    pub body: String,
    pub severity: String,
    pub finding_id: Option<String>,
    pub read: bool,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DashboardStats {
    pub total_findings: i64,
    pub pending: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub assets_count: i64,
    pub unread_notifications: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolStatus {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub installed: bool,
    pub version: Option<String>,
    pub native_builtin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub id: String,
    pub asset_id: String,
    pub asset_name: String,
    pub profile: String,
    pub status: String,
    pub modules: Vec<String>,
    pub findings_count: i64,
    pub started_at: String,
    pub finished_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRunSummary {
    pub scan_id: String,
    pub asset_name: String,
    pub findings_count: usize,
    pub critical_count: usize,
    pub high_count: usize,
    #[serde(default)]
    pub routes_count: usize,
    #[serde(default)]
    pub top_findings: Vec<String>,
    #[serde(default)]
    pub tech_stack: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouteRecord {
    pub id: String,
    pub scan_id: String,
    pub asset_id: String,
    pub url: String,
    pub source: String,
    pub status_code: i64,
    pub content_type: String,
    pub response_shape: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedReport {
    pub id: String,
    pub asset_id: Option<String>,
    pub asset_name: String,
    pub title: String,
    pub format: String,
    pub content: String,
    pub findings_count: i64,
    pub routes_count: i64,
    pub created_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PentestCheckResult {
    pub vector: String,
    pub title: String,
    pub target_url: String,
    pub status_code: i64,
    pub latency_ms: u64,
    pub vulnerable: bool,
    pub severity: String,
    pub reaction_summary: String,
    pub impact_explanation: String,
    pub recommendation: String,
    pub headers_preview: Vec<String>,
    #[serde(default)]
    pub latencies_ms: Vec<u64>,
}
