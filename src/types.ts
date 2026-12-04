export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus =
  | "pending"
  | "confirmed"
  | "false_positive"
  | "accepted_risk"
  | "fixed";

export interface AssetAuthConfig {
  auth_mode?: "token" | "password" | "cookie" | string;
  login_url?: string | null;
  user_a_email?: string | null;
  user_a_password?: string | null;
  user_b_email?: string | null;
  user_b_password?: string | null;
  user_a_token?: string | null;
  user_b_token?: string | null;
  user_a_cookie?: string | null;
  user_b_cookie?: string | null;
  admin_token?: string | null;
  sample_resource_id?: string | null;
}

export interface Asset {
  id: string;
  name: string;
  local_path: string | null;
  local_url: string | null;
  prod_url: string | null;
  whitelist: string[];
  scan_profile: "passive_prod" | "active_local" | string;
  auth_config?: AssetAuthConfig;
  tech_stack?: string[];
  created_at: string;
}

export interface CreateAssetInput {
  name: string;
  local_path: string | null;
  local_url: string | null;
  prod_url: string | null;
  whitelist: string[];
  scan_profile: string;
  auth_config?: AssetAuthConfig;
}

export interface Finding {
  id: string;
  scan_id: string;
  asset_id: string;
  asset_name: string;
  title: string;
  description: string;
  category: string;
  severity: Severity;
  status: FindingStatus;
  tool: string;
  target: string;
  file_location: string | null;
  remediation: string | null;
  evidence_count: number;
  fingerprint: string;
  created_at: string;
}

export interface Evidence {
  id: string;
  finding_id: string;
  kind: string;
  summary: string;
  payload_json: string;
  masked: boolean;
  created_at: string;
}

export interface NotificationItem {
  id: string;
  title: string;
  body: string;
  severity: string;
  finding_id: string | null;
  read: boolean;
  created_at: string;
}

export interface DashboardStats {
  total_findings: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  assets_count: number;
  unread_notifications: number;
}

export interface ToolStatus {
  id: string;
  name: string;
  category: string;
  description: string;
  installed: boolean;
  version: string | null;
  native_builtin: boolean;
}

export interface ScanRecord {
  id: string;
  asset_id: string;
  asset_name: string;
  profile: string;
  status: string;
  modules: string[];
  findings_count: number;
  started_at: string;
  finished_at: string | null;
}

export interface ScanRunSummary {
  scan_id: string;
  asset_name: string;
  findings_count: number;
  critical_count: number;
  high_count: number;
  routes_count?: number;
  top_findings?: string[];
  tech_stack?: string[];
}

export interface McpInfo {
  binary_path: string;
  db_path: string;
}

export interface RouteRecord {
  id: string;
  scan_id: string;
  asset_id: string;
  url: string;
  source: string;
  status_code: number;
  content_type: string;
  response_shape: string;
  created_at: string;
}

export interface SavedReport {
  id: string;
  asset_id: string | null;
  asset_name: string;
  title: string;
  format: "html" | "md" | "sarif" | string;
  content: string;
  findings_count: number;
  routes_count: number;
  created_at: string;
}

export interface PentestCheckResult {
  vector: string;
  title: string;
  target_url: string;
  status_code: number;
  latency_ms: number;
  vulnerable: boolean;
  severity: string;
  reaction_summary: string;
  impact_explanation: string;
  recommendation: string;
  headers_preview: string[];
  latencies_ms?: number[];
}
