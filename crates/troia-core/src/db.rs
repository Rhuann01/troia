use crate::auditors::DiscoveredFinding;
use crate::models::{
    Asset, AssetAuthConfig, CreateAssetInput, DashboardStats, Evidence, Finding, NotificationItem,
    RouteRecord, SavedReport, ScanRecord,
};
use chrono::Utc;
use rusqlite::{params, Connection, Result};
use std::path::PathBuf;
use uuid::Uuid;

pub struct Database {
    conn: Connection,
}

impl Database {
    pub fn default_path() -> PathBuf {
        let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
        let dir = base.join("troia");
        std::fs::create_dir_all(&dir).ok();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        dir.join("troia.db")
    }

    pub fn open(path: &PathBuf) -> Result<Self> {
        let conn = Connection::open(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if path.exists() {
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
        }
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL;")?;

        let user_version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if user_version < 1 {
            conn.execute_batch(include_str!("../migrations/001_init.sql"))?;
            let _ = conn.execute(
                "ALTER TABLE assets ADD COLUMN auth_config TEXT NOT NULL DEFAULT '{}'",
                [],
            );
            let _ = conn.execute(
                "ALTER TABLE assets ADD COLUMN tech_stack TEXT NOT NULL DEFAULT '[]'",
                [],
            );
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE IF NOT EXISTS discovered_routes (
                    id TEXT PRIMARY KEY,
                    scan_id TEXT NOT NULL,
                    asset_id TEXT NOT NULL,
                    url TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status_code INTEGER NOT NULL DEFAULT 0,
                    content_type TEXT NOT NULL DEFAULT '',
                    response_shape TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS saved_reports (
                    id TEXT PRIMARY KEY,
                    asset_id TEXT,
                    asset_name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    format TEXT NOT NULL,
                    content TEXT NOT NULL,
                    findings_count INTEGER NOT NULL DEFAULT 0,
                    routes_count INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL
                 );
                 CREATE UNIQUE INDEX IF NOT EXISTS idx_findings_asset_fp ON findings(asset_id, fingerprint);
                 CREATE INDEX IF NOT EXISTS idx_findings_sev_status ON findings(severity, status, created_at);
                 CREATE INDEX IF NOT EXISTS idx_evidence_finding_id ON evidence(finding_id);
                 CREATE INDEX IF NOT EXISTS idx_routes_asset_id ON discovered_routes(asset_id);
                 CREATE INDEX IF NOT EXISTS idx_notifications_finding_read ON notifications(finding_id, read);
                 DELETE FROM discovered_routes WHERE asset_id NOT IN (SELECT id FROM assets);
                 PRAGMA user_version = 1;",
            )?;
        }
        Ok(Self { conn })
    }

    pub fn list_assets(&self) -> Result<Vec<Asset>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, local_path, local_url, prod_url, whitelist, scan_profile, auth_config, tech_stack, created_at
             FROM assets ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |row| {
            let wl_json: String = row.get(5)?;
            let whitelist: Vec<String> = serde_json::from_str(&wl_json).unwrap_or_default();
            let auth_json: String = row.get(7)?;
            let auth_config: AssetAuthConfig = serde_json::from_str(&auth_json).unwrap_or_default();
            let stack_json: String = row.get(8)?;
            let tech_stack: Vec<String> = serde_json::from_str(&stack_json).unwrap_or_default();
            Ok(Asset {
                id: row.get(0)?,
                name: row.get(1)?,
                local_path: row.get(2)?,
                local_url: row.get(3)?,
                prod_url: row.get(4)?,
                whitelist,
                scan_profile: row.get(6)?,
                auth_config,
                tech_stack,
                created_at: row.get(9)?,
            })
        })?;
        rows.collect()
    }

    pub fn create_asset(&self, input: CreateAssetInput) -> Result<Asset> {
        let asset = Asset {
            id: Uuid::new_v4().to_string(),
            name: input.name,
            local_path: input.local_path,
            local_url: input.local_url,
            prod_url: input.prod_url,
            whitelist: input.whitelist,
            scan_profile: input.scan_profile,
            auth_config: input.auth_config,
            tech_stack: Vec::new(),
            created_at: Utc::now().to_rfc3339(),
        };
        let wl_json = serde_json::to_string(&asset.whitelist).unwrap_or_else(|_| "[]".into());
        let auth_json = serde_json::to_string(&asset.auth_config).unwrap_or_else(|_| "{}".into());
        self.conn.execute(
            "INSERT INTO assets (id, name, local_path, local_url, prod_url, whitelist, scan_profile, auth_config, tech_stack, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, '[]', ?9)",
            params![
                asset.id,
                asset.name,
                asset.local_path,
                asset.local_url,
                asset.prod_url,
                wl_json,
                asset.scan_profile,
                auth_json,
                asset.created_at
            ],
        )?;
        Ok(asset)
    }

    pub fn delete_asset(&self, id: &str) -> Result<()> {
        let _ = self.clear_asset_results(id);
        self.conn
            .execute("DELETE FROM assets WHERE id = ?1", params![id])?;
        Ok(())
    }

    pub fn update_asset(&self, id: &str, input: CreateAssetInput) -> Result<Asset> {
        let wl_json = serde_json::to_string(&input.whitelist).unwrap_or_else(|_| "[]".into());
        let auth_json = serde_json::to_string(&input.auth_config).unwrap_or_else(|_| "{}".into());
        self.conn.execute(
            "UPDATE assets SET name = ?1, local_path = ?2, local_url = ?3, prod_url = ?4,
                               whitelist = ?5, scan_profile = ?6, auth_config = ?7
             WHERE id = ?8",
            params![
                input.name,
                input.local_path,
                input.local_url,
                input.prod_url,
                wl_json,
                input.scan_profile,
                auth_json,
                id
            ],
        )?;
        self.get_asset(id)
    }

    pub fn list_findings(
        &self,
        severity: Option<&str>,
        status: Option<&str>,
        search: Option<&str>,
    ) -> Result<Vec<Finding>> {
        let mut sql = String::from(
            "SELECT f.id, f.scan_id, f.asset_id, COALESCE(a.name, 'Unknown'), f.title, f.description,
                    f.category, f.severity, f.status, f.tool, f.target, f.file_location,
                    f.remediation, f.evidence_count, f.fingerprint, f.created_at
             FROM findings f
             LEFT JOIN assets a ON f.asset_id = a.id
             WHERE 1=1",
        );

        let mut bind_values: Vec<String> = Vec::new();
        if let Some(sev) = severity.filter(|s| !s.is_empty() && *s != "all") {
            sql.push_str(&format!(" AND f.severity = ?{}", bind_values.len() + 1));
            bind_values.push(sev.to_string());
        }
        if let Some(st) = status.filter(|s| !s.is_empty() && *s != "all") {
            sql.push_str(&format!(" AND f.status = ?{}", bind_values.len() + 1));
            bind_values.push(st.to_string());
        }
        if let Some(q) = search.filter(|s| !s.trim().is_empty()) {
            let escaped = q
                .trim()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let idx = bind_values.len() + 1;
            sql.push_str(&format!(
                " AND (f.title LIKE ?{0} ESCAPE '\\' OR f.description LIKE ?{0} ESCAPE '\\' OR f.target LIKE ?{0} ESCAPE '\\')",
                idx
            ));
            bind_values.push(format!("%{}%", escaped));
        }

        sql.push_str(
            " ORDER BY CASE f.severity
                WHEN 'critical' THEN 1
                WHEN 'high' THEN 2
                WHEN 'medium' THEN 3
                WHEN 'low' THEN 4
                ELSE 5 END, f.created_at DESC",
        );

        let mut stmt = self.conn.prepare(&sql)?;
        let params_refs: Vec<&dyn rusqlite::ToSql> = bind_values
            .iter()
            .map(|s| s as &dyn rusqlite::ToSql)
            .collect();

        let rows = stmt.query_map(params_refs.as_slice(), |row| {
            Ok(Finding {
                id: row.get(0)?,
                scan_id: row.get(1)?,
                asset_id: row.get(2)?,
                asset_name: row.get(3)?,
                title: row.get(4)?,
                description: row.get(5)?,
                category: row.get(6)?,
                severity: row.get(7)?,
                status: row.get(8)?,
                tool: row.get(9)?,
                target: row.get(10)?,
                file_location: row.get(11)?,
                remediation: row.get(12)?,
                evidence_count: row.get(13)?,
                fingerprint: row.get(14)?,
                created_at: row.get(15)?,
            })
        })?;
        rows.collect()
    }

    pub fn update_finding_status(&self, id: &str, status: &str) -> Result<()> {
        let _ = self.update_finding_status_checked(id, status)?;
        Ok(())
    }

    pub fn update_finding_status_checked(&self, id: &str, status: &str) -> Result<usize> {
        if !matches!(
            status,
            "pending" | "confirmed" | "fixed" | "false_positive" | "accepted_risk" | "ignored"
        ) {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "Status inválido: {}",
                status
            )));
        }
        self.conn.execute(
            "UPDATE findings SET status = ?1 WHERE id = ?2",
            params![status, id],
        )
    }

    pub fn get_finding(&self, id: &str) -> Result<Finding> {
        self.conn.query_row(
            "SELECT f.id, f.scan_id, f.asset_id, COALESCE(a.name, 'Unknown'), f.title, f.description,
                    f.category, f.severity, f.status, f.tool, f.target, f.file_location,
                    f.remediation, f.evidence_count, f.fingerprint, f.created_at
             FROM findings f
             LEFT JOIN assets a ON f.asset_id = a.id
             WHERE f.id = ?1",
            params![id],
            |row| {
                Ok(Finding {
                    id: row.get(0)?,
                    scan_id: row.get(1)?,
                    asset_id: row.get(2)?,
                    asset_name: row.get(3)?,
                    title: row.get(4)?,
                    description: row.get(5)?,
                    category: row.get(6)?,
                    severity: row.get(7)?,
                    status: row.get(8)?,
                    tool: row.get(9)?,
                    target: row.get(10)?,
                    file_location: row.get(11)?,
                    remediation: row.get(12)?,
                    evidence_count: row.get(13)?,
                    fingerprint: row.get(14)?,
                    created_at: row.get(15)?,
                })
            },
        )
    }

    pub fn list_evidence_for_finding(&self, finding_id: &str) -> Result<Vec<Evidence>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, finding_id, kind, summary, payload_json, masked, created_at
             FROM evidence WHERE finding_id = ?1 ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![finding_id], |row| {
            let masked_int: i64 = row.get(5)?;
            Ok(Evidence {
                id: row.get(0)?,
                finding_id: row.get(1)?,
                kind: row.get(2)?,
                summary: row.get(3)?,
                payload_json: row.get(4)?,
                masked: masked_int != 0,
                created_at: row.get(6)?,
            })
        })?;
        rows.collect()
    }

    pub fn list_notifications(&self) -> Result<Vec<NotificationItem>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, title, body, severity, finding_id, read, created_at
             FROM notifications ORDER BY created_at DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([], |row| {
            let read_int: i64 = row.get(5)?;
            Ok(NotificationItem {
                id: row.get(0)?,
                title: row.get(1)?,
                body: row.get(2)?,
                severity: row.get(3)?,
                finding_id: row.get(4)?,
                read: read_int != 0,
                created_at: row.get(6)?,
            })
        })?;
        rows.collect()
    }

    pub fn mark_notification_read(&self, id: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE notifications SET read = 1 WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn get_dashboard_stats(&self) -> Result<DashboardStats> {
        let (total_findings, pending, critical, high, medium, low): (i64, i64, i64, i64, i64, i64) =
            self.conn.query_row(
                "SELECT COUNT(*),
                    COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN severity = 'medium' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(CASE WHEN severity = 'low' THEN 1 ELSE 0 END), 0)
             FROM findings",
                [],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )?;
        let assets_count: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM assets", [], |r| r.get(0))?;
        let unread_notifications: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM notifications WHERE read = 0",
            [],
            |r| r.get(0),
        )?;

        Ok(DashboardStats {
            total_findings,
            pending,
            critical,
            high,
            medium,
            low,
            assets_count,
            unread_notifications,
        })
    }

    pub fn get_asset(&self, id: &str) -> Result<Asset> {
        self.conn.query_row(
            "SELECT id, name, local_path, local_url, prod_url, whitelist, scan_profile, auth_config, tech_stack, created_at
             FROM assets WHERE id = ?1",
            params![id],
            |row| {
                let wl_json: String = row.get(5)?;
                let whitelist: Vec<String> = serde_json::from_str(&wl_json).unwrap_or_default();
                let auth_json: String = row.get(7)?;
                let auth_config: AssetAuthConfig =
                    serde_json::from_str(&auth_json).unwrap_or_default();
                let stack_json: String = row.get(8)?;
                let tech_stack: Vec<String> = serde_json::from_str(&stack_json).unwrap_or_default();
                Ok(Asset {
                    id: row.get(0)?,
                    name: row.get(1)?,
                    local_path: row.get(2)?,
                    local_url: row.get(3)?,
                    prod_url: row.get(4)?,
                    whitelist,
                    scan_profile: row.get(6)?,
                    auth_config,
                    tech_stack,
                    created_at: row.get(9)?,
                })
            },
        )
    }

    pub fn update_asset_tech_stack(&self, asset_id: &str, stack: &[String]) -> Result<()> {
        let json = serde_json::to_string(stack).unwrap_or_else(|_| "[]".into());
        self.conn.execute(
            "UPDATE assets SET tech_stack = ?1 WHERE id = ?2",
            params![json, asset_id],
        )?;
        Ok(())
    }

    pub fn clear_asset_results(&self, asset_id: &str) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM notifications WHERE finding_id IN (SELECT id FROM findings WHERE asset_id = ?1)",
            params![asset_id],
        )?;
        tx.execute(
            "DELETE FROM findings WHERE asset_id = ?1",
            params![asset_id],
        )?;
        tx.execute("DELETE FROM scans WHERE asset_id = ?1", params![asset_id])?;
        tx.execute(
            "DELETE FROM discovered_routes WHERE asset_id = ?1",
            params![asset_id],
        )?;
        tx.execute(
            "UPDATE assets SET tech_stack = '[]' WHERE id = ?1",
            params![asset_id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn create_scan(&self, asset_id: &str, profile: &str, modules: &[String]) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        let mod_json = serde_json::to_string(modules).unwrap_or_else(|_| "[]".into());
        self.conn.execute(
            "INSERT INTO scans (id, asset_id, profile, status, modules, findings_count, started_at)
             VALUES (?1, ?2, ?3, 'running', ?4, 0, ?5)",
            params![id, asset_id, profile, mod_json, Utc::now().to_rfc3339()],
        )?;
        Ok(id)
    }

    pub fn complete_scan(&self, scan_id: &str, status: &str, findings_count: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE scans SET status = ?1, findings_count = ?2, finished_at = ?3 WHERE id = ?4",
            params![status, findings_count, Utc::now().to_rfc3339(), scan_id],
        )?;
        Ok(())
    }

    pub fn list_scans(&self) -> Result<Vec<ScanRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT s.id, s.asset_id, COALESCE(a.name, 'Unknown'), s.profile, s.status,
                    s.modules, s.findings_count, s.started_at, s.finished_at
             FROM scans s LEFT JOIN assets a ON s.asset_id = a.id
             ORDER BY s.started_at DESC LIMIT 50",
        )?;
        let rows = stmt.query_map([], |row| {
            let mod_json: String = row.get(5)?;
            let modules: Vec<String> = serde_json::from_str(&mod_json).unwrap_or_default();
            Ok(ScanRecord {
                id: row.get(0)?,
                asset_id: row.get(1)?,
                asset_name: row.get(2)?,
                profile: row.get(3)?,
                status: row.get(4)?,
                modules,
                findings_count: row.get(6)?,
                started_at: row.get(7)?,
                finished_at: row.get(8)?,
            })
        })?;
        rows.collect()
    }

    pub fn upsert_finding(
        &self,
        scan_id: &str,
        asset_id: &str,
        f: &DiscoveredFinding,
    ) -> Result<String> {
        let tx = self.conn.unchecked_transaction()?;
        let existing_id: Option<String> = tx
            .query_row(
                "SELECT id FROM findings WHERE asset_id = ?1 AND fingerprint = ?2 LIMIT 1",
                params![asset_id, f.fingerprint],
                |r| r.get(0),
            )
            .ok();

        let finding_id = if let Some(id) = existing_id {
            tx.execute(
                "UPDATE findings SET scan_id = ?1, title = ?2, description = ?3, severity = ?4,
                        evidence_count = ?5, status = CASE WHEN status = 'fixed' THEN 'pending' ELSE status END
                 WHERE id = ?6",
                params![
                    scan_id,
                    f.title,
                    f.description,
                    f.severity,
                    f.evidences.len() as i64,
                    id
                ],
            )?;
            tx.execute("DELETE FROM evidence WHERE finding_id = ?1", params![id])?;
            id
        } else {
            let id = Uuid::new_v4().to_string();
            tx.execute(
                "INSERT INTO findings (id, scan_id, asset_id, title, description, category, severity,
                                       status, tool, target, file_location, remediation,
                                       evidence_count, fingerprint, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'pending', ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    id,
                    scan_id,
                    asset_id,
                    f.title,
                    f.description,
                    f.category,
                    f.severity,
                    f.tool,
                    f.target,
                    f.file_location,
                    f.remediation,
                    f.evidences.len() as i64,
                    f.fingerprint,
                    Utc::now().to_rfc3339()
                ],
            )?;
            id
        };

        for ev in &f.evidences {
            tx.execute(
                "INSERT INTO evidence (id, finding_id, kind, summary, payload_json, masked, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    Uuid::new_v4().to_string(),
                    finding_id,
                    ev.kind,
                    ev.summary,
                    ev.payload_json,
                    if ev.masked { 1 } else { 0 },
                    Utc::now().to_rfc3339()
                ],
            )?;
        }

        tx.commit()?;
        Ok(finding_id)
    }

    pub fn create_notification(
        &self,
        title: &str,
        body: &str,
        severity: &str,
        finding_id: Option<&str>,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO notifications (id, title, body, severity, finding_id, read, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                Uuid::new_v4().to_string(),
                title,
                body,
                severity,
                finding_id,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT value FROM settings WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn save_discovered_routes(
        &self,
        scan_id: &str,
        asset_id: &str,
        routes: &[RouteRecord],
    ) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "DELETE FROM discovered_routes WHERE asset_id = ?1",
            params![asset_id],
        )?;
        for r in routes {
            tx.execute(
                "INSERT INTO discovered_routes (id, scan_id, asset_id, url, source, status_code, content_type, response_shape, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    Uuid::new_v4().to_string(),
                    scan_id,
                    asset_id,
                    r.url,
                    r.source,
                    r.status_code,
                    r.content_type,
                    r.response_shape,
                    Utc::now().to_rfc3339()
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn list_discovered_routes(&self) -> Result<Vec<RouteRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT d.id, d.scan_id, d.asset_id, d.url, d.source, d.status_code, d.content_type, d.response_shape, d.created_at
             FROM discovered_routes d
             INNER JOIN assets a ON d.asset_id = a.id
             ORDER BY d.created_at DESC LIMIT 200",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(RouteRecord {
                id: row.get(0)?,
                scan_id: row.get(1)?,
                asset_id: row.get(2)?,
                url: row.get(3)?,
                source: row.get(4)?,
                status_code: row.get(5)?,
                content_type: row.get(6)?,
                response_shape: row.get(7)?,
                created_at: row.get(8)?,
            })
        })?;
        rows.collect()
    }

    pub fn delete_findings(&self, ids: &[String]) -> Result<usize> {
        let mut deleted = 0;
        for id in ids {
            self.conn.execute(
                "DELETE FROM notifications WHERE finding_id = ?1",
                params![id],
            )?;
            deleted += self
                .conn
                .execute("DELETE FROM findings WHERE id = ?1", params![id])?;
        }
        Ok(deleted)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn save_report(
        &self,
        asset_id: Option<&str>,
        asset_name: &str,
        title: &str,
        format: &str,
        content: &str,
        findings_count: i64,
        routes_count: i64,
    ) -> Result<SavedReport> {
        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO saved_reports (id, asset_id, asset_name, title, format, content, findings_count, routes_count, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                asset_id,
                asset_name,
                title,
                format,
                content,
                findings_count,
                routes_count,
                created_at
            ],
        )?;
        Ok(SavedReport {
            id,
            asset_id: asset_id.map(|s| s.to_string()),
            asset_name: asset_name.to_string(),
            title: title.to_string(),
            format: format.to_string(),
            content: content.to_string(),
            findings_count,
            routes_count,
            created_at,
        })
    }

    pub fn list_reports(&self) -> Result<Vec<SavedReport>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, asset_id, asset_name, title, format, content, findings_count, routes_count, created_at
             FROM saved_reports ORDER BY created_at DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(SavedReport {
                id: row.get(0)?,
                asset_id: row.get(1)?,
                asset_name: row.get(2)?,
                title: row.get(3)?,
                format: row.get(4)?,
                content: row.get(5)?,
                findings_count: row.get(6)?,
                routes_count: row.get(7)?,
                created_at: row.get(8)?,
            })
        })?;
        rows.collect()
    }

    pub fn get_report(&self, id: &str) -> Result<SavedReport> {
        self.conn.query_row(
            "SELECT id, asset_id, asset_name, title, format, content, findings_count, routes_count, created_at
             FROM saved_reports WHERE id = ?1",
            params![id],
            |row| {
                Ok(SavedReport {
                    id: row.get(0)?,
                    asset_id: row.get(1)?,
                    asset_name: row.get(2)?,
                    title: row.get(3)?,
                    format: row.get(4)?,
                    content: row.get(5)?,
                    findings_count: row.get(6)?,
                    routes_count: row.get(7)?,
                    created_at: row.get(8)?,
                })
            },
        )
    }

    pub fn delete_reports(&self, ids: &[String]) -> Result<usize> {
        let mut deleted = 0;
        for id in ids {
            deleted += self
                .conn
                .execute("DELETE FROM saved_reports WHERE id = ?1", params![id])?;
        }
        Ok(deleted)
    }
}
