import { Suspense, lazy, useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Bell, Check, Play, Terminal } from "lucide-react";
import { Sidebar, type NavTab } from "./components/layout/Sidebar";
import { Titlebar } from "./components/layout/Titlebar";
import { AppleToastProvider, useAppleToast } from "./components/apple/AppleToast";
import { TroiaActivityProvider, useTroiaActivity } from "./components/apple/ActivityContext";
import { CommandPalette } from "./components/apple/CommandPalette";
import { DashboardView } from "./pages/DashboardView";
import { api } from "./lib/api";

const FindingsView = lazy(() =>
  import("./pages/FindingsView").then((m) => ({ default: m.FindingsView }))
);
const AssetsView = lazy(() =>
  import("./pages/AssetsView").then((m) => ({ default: m.AssetsView }))
);
const ToolsView = lazy(() =>
  import("./pages/ToolsView").then((m) => ({ default: m.ToolsView }))
);
const SettingsView = lazy(() =>
  import("./pages/SettingsView").then((m) => ({ default: m.SettingsView }))
);
const ReportsView = lazy(() =>
  import("./pages/ReportsView").then((m) => ({ default: m.ReportsView }))
);
const AttackLabView = lazy(() =>
  import("./pages/AttackLabView").then((m) => ({ default: m.AttackLabView }))
);
import { I18nProvider, useI18n } from "./lib/i18n";
import type {
  Asset,
  DashboardStats,
  Finding,
  NotificationItem,
  RouteRecord,
  SavedReport,
  ScanRecord,
  ToolStatus,
} from "./types";

const INITIAL_STATS: DashboardStats = {
  total_findings: 0,
  pending: 0,
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  assets_count: 0,
  unread_notifications: 0,
};

function TroiaShell() {
  const { openLogs } = useTroiaActivity();
  const { notify } = useAppleToast();
  const { t } = useI18n();
  const [tab, setTab] = useState<NavTab>("dashboard");
  const [dark, setDark] = useState<boolean>(() => {
    try {
      return localStorage.getItem("troia:theme") === "dark";
    } catch {
      return false;
    }
  });
  const [previewReport, setPreviewReport] = useState<SavedReport | null>(null);
  const [mediaMode, setMediaMode] = useState<boolean>(false);
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [stats, setStats] = useState<DashboardStats>(INITIAL_STATS);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [routes, setRoutes] = useState<RouteRecord[]>([]);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    try {
      localStorage.setItem("troia:theme", dark ? "dark" : "light");
    } catch {
      // ignore storage errors
    }
  }, [dark]);

  const refreshAll = useCallback(async () => {
    try {
      const [st, as, fi, no, sc, rt] = await Promise.all([
        api.getDashboardStats(),
        api.listAssets(),
        api.listFindings(),
        api.listNotifications(),
        api.listScans(),
        api.listRoutes(),
      ]);
      setStats(st);
      setAssets(as);
      setFindings(fi);
      setNotifications(no);
      setScans(sc);
      setRoutes(rt);
    } catch {
      // ignore outside Tauri
    }
  }, []);

  const refreshTools = useCallback(async () => {
    try {
      const to = await api.getToolsStatus();
      setTools(to);
    } catch {
      // ignore outside Tauri
    }
  }, []);

  const clearInitialPreview = useCallback(() => setPreviewReport(null), []);

  useEffect(() => {
    refreshAll();
    const timer = setTimeout(() => {
      refreshTools();
    }, 150);
    return () => clearTimeout(timer);
  }, [refreshAll, refreshTools]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && (e.code === "Space" || e.key.toLowerCase() === "k")) {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  return (
    <div
      className={`troia-window-shell h-screen w-screen flex flex-col overflow-hidden rounded-2xl border border-black/10 dark:border-white/12 ${
        mediaMode ? "media-mode-active" : ""
      }`}
    >
      <Titlebar />
      <div className="flex-1 min-h-0 flex overflow-hidden">
        <Sidebar
          activeTab={tab}
          onSelect={setTab}
          unreadCount={stats.unread_notifications}
          dark={dark}
          onToggleDark={() => setDark((d) => !d)}
        />

        <main className="flex-1 h-full overflow-y-auto px-7 py-6">
        <Suspense fallback={null}>
        <AnimatePresence mode="wait">
          <motion.div
            key={tab}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ type: "spring", bounce: 0, duration: 0.25 }}
          >
            {tab === "dashboard" && (
              <DashboardView
                stats={stats}
                assets={assets}
                findings={findings}
                scans={scans}
                routes={routes}
                tools={tools}
                mediaMode={mediaMode}
                onToggleMediaMode={() => setMediaMode((m) => !m)}
                onNavigate={(nextTab) => setTab(nextTab)}
              />
            )}

            {tab === "findings" && (
              <FindingsView
                stats={stats}
                assets={assets}
                findings={findings}
                onRefresh={refreshAll}
                onGoAssets={() => setTab("assets")}
              />
            )}

            {tab === "assets" && (
              <AssetsView
                assets={assets}
                onRefresh={refreshAll}
                onScanComplete={() => setTab("findings")}
                onReportGenerated={(rep) => {
                  setPreviewReport(rep);
                  setTab("reports");
                }}
              />
            )}

            {tab === "pentest" && <AttackLabView assets={assets} />}

            {tab === "reports" && (
              <ReportsView
                assets={assets}
                initialPreviewReport={previewReport}
                onClearInitialPreview={clearInitialPreview}
              />
            )}

            {tab === "tasks" && (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h1 className="apple-display text-2xl font-bold">{t("tasks.title")}</h1>
                    <p className="text-[13px] text-neutral-500 dark:text-neutral-400">
                      {t("tasks.subtitle")}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={openLogs}
                    className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-2"
                  >
                    <Terminal className="h-3.5 w-3.5 text-blue-500" />
                    {t("tasks.liveLogs")}
                  </button>
                </div>
                {scans.length === 0 ? (
                  <div className="apple-card rounded-2xl py-14 text-center">
                    <Play className="h-7 w-7 mx-auto text-blue-500 mb-2" />
                    <p className="text-[13px] text-neutral-500">
                      {t("tasks.emptyPrefix")} <strong>{t("tasks.emptyHighlight")}</strong>{" "}
                      {t("tasks.emptySuffix")}
                    </p>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {scans.map((s) => (
                      <div
                        key={s.id}
                        className="apple-card rounded-2xl p-4 flex items-center justify-between gap-4"
                      >
                        <div>
                          <div className="font-semibold text-[14px] text-neutral-900 dark:text-neutral-100">
                            {s.asset_name}
                          </div>
                          <div className="text-[12px] text-neutral-500 mt-0.5">
                            {t("tasks.profile")}: <span className="font-mono">{s.profile}</span> •{" "}
                            {t("tasks.modules")}: {s.modules.join(", ")}
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="text-[12px] font-medium px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 capitalize">
                            {s.status}
                          </span>
                          <span className="text-[13px] font-semibold">
                            {s.findings_count} {t("tasks.findingsCount")}
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {routes.length > 0 && (
                  <div className="space-y-2.5 pt-2">
                    <h2 className="apple-title text-base font-semibold">
                      {t("tasks.routesTitle")} ({routes.length})
                    </h2>
                    <div className="apple-card rounded-2xl overflow-hidden">
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-[12px]">
                          <thead>
                            <tr className="border-b border-black/7 dark:border-white/8 text-neutral-500 dark:text-neutral-400">
                              <th className="py-2.5 px-4 font-medium">{t("tasks.col.url")}</th>
                              <th className="py-2.5 px-4 font-medium">{t("tasks.col.source")}</th>
                              <th className="py-2.5 px-4 font-medium">{t("tasks.col.status")}</th>
                              <th className="py-2.5 px-4 font-medium">{t("tasks.col.shape")}</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-black/6 dark:divide-white/6">
                            {routes.map((r) => (
                              <tr key={r.id}>
                                <td className="media-sensitive py-2.5 px-4 font-mono text-blue-600 dark:text-blue-400 break-all">
                                  {r.url}
                                </td>
                                <td className="py-2.5 px-4 whitespace-nowrap">
                                  <span className="px-2 py-0.5 rounded-full bg-indigo-500/12 text-indigo-600 dark:text-indigo-400 font-medium">
                                    {r.source}
                                  </span>
                                </td>
                                <td className="py-2.5 px-4 font-mono whitespace-nowrap">
                                  {r.status_code}
                                </td>
                                <td className="py-2.5 px-4 font-mono text-neutral-500 dark:text-neutral-400">
                                  {r.response_shape || "-"}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  </div>
                )}
              </div>
            )}

            {tab === "tools" && <ToolsView tools={tools} onRefresh={refreshTools} />}

            {tab === "notifications" && (
              <div className="space-y-4">
                <div>
                  <h1 className="apple-display text-2xl font-bold">{t("notifications.title")}</h1>
                  <p className="text-[13px] text-neutral-500 dark:text-neutral-400">
                    {t("notifications.subtitle")}
                  </p>
                </div>
                {notifications.length === 0 ? (
                  <div className="apple-card rounded-2xl py-14 text-center">
                    <Bell className="h-7 w-7 mx-auto text-neutral-400 mb-2" />
                    <p className="text-[13px] text-neutral-500">{t("notifications.empty")}</p>
                  </div>
                ) : (
                  <div className="space-y-2.5">
                    {notifications.map((n) => (
                      <div
                        key={n.id}
                        className="apple-card rounded-2xl p-4 flex items-center justify-between gap-4"
                      >
                        <div>
                          <div className="font-semibold text-[14px]">{n.title}</div>
                          <div className="text-[12px] text-neutral-500">{n.body}</div>
                        </div>
                        {!n.read && (
                          <button
                            type="button"
                            onClick={async () => {
                              try {
                                await api.markNotificationRead(n.id);
                                refreshAll();
                              } catch (err) {
                                notify({
                                  kind: "error",
                                  title: "Erro ao marcar notificação",
                                  description: String(err),
                                });
                              }
                            }}
                            className="apple-pressable px-3 py-1.5 rounded-xl bg-black/5 dark:bg-white/10 text-[12px] flex items-center gap-1"
                          >
                            <Check className="h-3.5 w-3.5" />
                            {t("notifications.markRead")}
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {tab === "settings" && <SettingsView />}
          </motion.div>
        </AnimatePresence>
        </Suspense>
        </main>
      </div>
      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onNavigate={setTab}
        dark={dark}
        onToggleDark={() => setDark((d) => !d)}
        mediaMode={mediaMode}
        onToggleMediaMode={() => setMediaMode((m) => !m)}
        onOpenLogs={openLogs}
      />
    </div>
  );
}

export default function App() {
  return (
    <I18nProvider>
      <AppleToastProvider>
        <TroiaActivityProvider>
          <TroiaShell />
        </TroiaActivityProvider>
      </AppleToastProvider>
    </I18nProvider>
  );
}
