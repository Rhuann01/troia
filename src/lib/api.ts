import { invoke } from "@tauri-apps/api/core";
import type {
  Asset,
  CreateAssetInput,
  DashboardStats,
  Evidence,
  Finding,
  McpInfo,
  NotificationItem,
  PentestCheckResult,
  RouteRecord,
  SavedReport,
  ScanRecord,
  ScanRunSummary,
  ToolStatus,
} from "../types";

const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export const api = {
  async getDashboardStats(): Promise<DashboardStats> {
    if (!isTauri()) {
      return {
        total_findings: 0,
        pending: 0,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        assets_count: 0,
        unread_notifications: 0,
      };
    }
    return invoke<DashboardStats>("get_dashboard_stats");
  },

  async listAssets(): Promise<Asset[]> {
    if (!isTauri()) return [];
    return invoke<Asset[]>("list_assets");
  },

  async createAsset(input: CreateAssetInput): Promise<Asset> {
    if (!isTauri()) {
      throw new Error("Executando fora do Tauri desktop");
    }
    return invoke<Asset>("create_asset", { input });
  },

  async updateAsset(id: string, input: CreateAssetInput): Promise<Asset> {
    if (!isTauri()) {
      throw new Error("Executando fora do Tauri desktop");
    }
    return invoke<Asset>("update_asset", { id, input });
  },

  async deleteAsset(id: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("delete_asset", { id });
  },

  async clearAssetResults(assetId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("clear_asset_results", { assetId });
  },

  async cancelScan(assetId: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("cancel_scan", { assetId });
  },

  async importHar(assetId: string, harJson: string): Promise<ScanRunSummary> {
    if (!isTauri()) throw new Error("Executando fora do Tauri desktop");
    return invoke<ScanRunSummary>("import_har", { assetId, harJson });
  },

  async listFindings(params?: {
    severity?: string;
    status?: string;
    search?: string;
  }): Promise<Finding[]> {
    if (!isTauri()) return [];
    return invoke<Finding[]>("list_findings", {
      severity: params?.severity ?? null,
      status: params?.status ?? null,
      search: params?.search ?? null,
    });
  },

  async updateFindingStatus(id: string, status: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("update_finding_status", { id, status });
  },

  async deleteFindings(ids: string[]): Promise<number> {
    if (!isTauri()) return 0;
    return invoke<number>("delete_findings", { ids });
  },

  async listEvidence(findingId: string): Promise<Evidence[]> {
    if (!isTauri()) return [];
    return invoke<Evidence[]>("list_evidence", { findingId });
  },

  async listNotifications(): Promise<NotificationItem[]> {
    if (!isTauri()) return [];
    return invoke<NotificationItem[]>("list_notifications");
  },

  async markNotificationRead(id: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("mark_notification_read", { id });
  },

  async getToolsStatus(): Promise<ToolStatus[]> {
    if (!isTauri()) return [];
    return invoke<ToolStatus[]>("get_tools_status");
  },

  async getMcpInfo(): Promise<McpInfo> {
    if (!isTauri()) {
      return {
        binary_path: "troia-mcp",
        db_path: "~/.local/share/troia/troia.db",
      };
    }
    return invoke<McpInfo>("get_mcp_info");
  },

  async listScans(): Promise<ScanRecord[]> {
    if (!isTauri()) return [];
    return invoke<ScanRecord[]>("list_scans");
  },

  async listRoutes(): Promise<RouteRecord[]> {
    if (!isTauri()) return [];
    return invoke<RouteRecord[]>("list_routes");
  },

  async runScan(
    assetId: string,
    profile?: string,
    includeExternal?: boolean
  ): Promise<ScanRunSummary> {
    if (!isTauri()) {
      throw new Error("Executando fora do Tauri desktop");
    }
    return invoke<ScanRunSummary>("run_scan", {
      assetId,
      profile: profile ?? null,
      includeExternal: includeExternal ?? false,
    });
  },

  async retestFinding(findingId: string): Promise<boolean> {
    if (!isTauri()) return false;
    return invoke<boolean>("retest_finding", { findingId });
  },

  async exportReportFile(
    format: "markdown" | "html" | "sarif",
    assetId?: string
  ): Promise<string> {
    if (!isTauri()) throw new Error("Executando fora do Tauri desktop");
    return invoke<string>("export_report_file", { format, assetId: assetId ?? null });
  },

  async generateAndSaveReport(
    format: "html" | "md" | "sarif",
    assetId?: string
  ): Promise<SavedReport> {
    if (!isTauri()) throw new Error("Executando fora do Tauri desktop");
    return invoke<SavedReport>("generate_and_save_report", {
      format,
      assetId: assetId ?? null,
    });
  },

  async listReports(): Promise<SavedReport[]> {
    if (!isTauri()) return [];
    return invoke<SavedReport[]>("list_reports");
  },

  async deleteReports(ids: string[]): Promise<number> {
    if (!isTauri()) return 0;
    return invoke<number>("delete_reports", { ids });
  },

  async downloadReportAs(reportId: string): Promise<string | null> {
    if (!isTauri()) return null;
    return invoke<string | null>("download_report_as", { reportId });
  },

  async runPentestCheck(
    assetId: string,
    vector: string,
    customPath?: string
  ): Promise<PentestCheckResult[]> {
    if (!isTauri()) throw new Error("Executando fora do Tauri desktop");
    return invoke<PentestCheckResult[]>("run_pentest_check", {
      assetId,
      vector,
      customPath: customPath ?? null,
    });
  },

  async getWebhookEnabled(): Promise<boolean> {
    if (!isTauri()) return true;
    return invoke<boolean>("get_webhook_enabled");
  },

  async setWebhookEnabled(enabled: boolean): Promise<void> {
    if (!isTauri()) return;
    return invoke("set_webhook_enabled", { enabled });
  },

  async getWebhookUrl(): Promise<string> {
    if (!isTauri()) return "";
    return invoke<string>("get_webhook_url");
  },

  async saveWebhookUrl(url: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("save_webhook_url", { url });
  },

  async testWebhook(url: string): Promise<void> {
    if (!isTauri()) return;
    return invoke("test_webhook", { url });
  },

  async installTool(toolId: string): Promise<string> {
    if (!isTauri()) throw new Error("Executando fora do Tauri desktop");
    return invoke<string>("install_tool", { toolId });
  },
};
