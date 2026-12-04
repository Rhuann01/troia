import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import { Bell, Check, Play, ShieldCheck, Terminal } from "lucide-react";
import { Sidebar, type NavTab } from "./components/layout/Sidebar";
import { Titlebar } from "./components/layout/Titlebar";
import { AppleToastProvider } from "./components/apple/AppleToast";
import { TroiaActivityProvider, useTroiaActivity } from "./components/apple/ActivityContext";
import { FindingsView } from "./pages/FindingsView";
import { AssetsView } from "./pages/AssetsView";
import { ToolsView } from "./pages/ToolsView";
import { SettingsView } from "./pages/SettingsView";
import { api } from "./lib/api";
import type {
  Asset,
  DashboardStats,
  Finding,
  NotificationItem,
  RouteRecord,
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
  const [tab, setTab] = useState<NavTab>("findings");
  const [dark, setDark] = useState<boolean>(false);
  const [stats, setStats] = useState<DashboardStats>(INITIAL_STATS);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [tools, setTools] = useState<ToolStatus[]>([]);
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [routes, setRoutes] = useState<RouteRecord[]>([]);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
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

  useEffect(() => {
    refreshAll();
    const timer = setTimeout(() => {
      refreshTools();
    }, 150);
    return () => clearTimeout(timer);
  }, [refreshAll, refreshTools]);

  return (
    <div className="troia-window-shell h-screen w-screen flex flex-col overflow-hidden rounded-2xl border border-black/10 dark:border-white/12">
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
        <AnimatePresence mode="wait">
          <motion.div
            key={tab}
            initial={{ opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ type: "spring", bounce: 0, duration: 0.25 }}
          >
            {tab === "dashboard" && (
              <div className="space-y-5">
                <div>
                  <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
                    Dashboard
                  </h1>
                  <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
                    Postura geral de segurança dos seus apps e sites
                  </p>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <div className="apple-card rounded-2xl p-5">
                    <div className="text-[12px] text-neutral-500">Assets Monitorados</div>
                    <div className="apple-display text-3xl font-bold mt-2">{stats.assets_count}</div>
                  </div>
                  <div className="apple-card rounded-2xl p-5">
                    <div className="text-[12px] text-neutral-500">Críticos + Altos</div>
                    <div className="apple-display text-3xl font-bold mt-2 text-rose-500">
                      {stats.critical + stats.high}
                    </div>
                  </div>
                  <div className="apple-card rounded-2xl p-5">
                    <div className="text-[12px] text-neutral-500">Scanners Prontos</div>
                    <div className="apple-display text-3xl font-bold mt-2 text-emerald-500">
                      {tools.filter((t) => t.installed).length} / {tools.length}
                    </div>
                  </div>
                </div>
                <div className="apple-card rounded-2xl p-6 flex items-center gap-4">
                  <div className="h-11 w-11 rounded-2xl bg-blue-500/12 text-blue-500 flex items-center justify-center shrink-0">
                    <ShieldCheck className="h-6 w-6" />
                  </div>
                  <div className="flex-1">
                    <h3 className="apple-title font-semibold text-base">Troia AppSec Studio ativo</h3>
                    <p className="text-[13px] text-neutral-500 dark:text-neutral-400">
                      Auditores nativos (Banco/RLS, Bundles JS, IDOR, Cost-Bomb), scanners Linux, servidor MCP e alertas via Discord/Linux prontos para uso.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setTab("assets")}
                    className="apple-pressable px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[13px] font-medium"
                  >
                    Ver Assets
                  </button>
                </div>
              </div>
            )}

            {tab === "findings" && (
              <FindingsView
                stats={stats}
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
              />
            )}

            {tab === "tasks" && (
              <div className="space-y-4">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <h1 className="apple-display text-2xl font-bold">Tasks & Scans</h1>
                    <p className="text-[13px] text-neutral-500 dark:text-neutral-400">
                      Histórico de execuções e auditorias realizadas nos seus assets
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={openLogs}
                    className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-2"
                  >
                    <Terminal className="h-3.5 w-3.5 text-blue-500" />
                    Ver logs ao vivo
                  </button>
                </div>
                {scans.length === 0 ? (
                  <div className="apple-card rounded-2xl py-14 text-center">
                    <Play className="h-7 w-7 mx-auto text-blue-500 mb-2" />
                    <p className="text-[13px] text-neutral-500">
                      Nenhum scan executado ainda. Vá em <strong>Assets</strong> e clique em <strong>Rodar Scan Nativo</strong>.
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
                            Perfil: <span className="font-mono">{s.profile}</span> • Módulos: {s.modules.join(", ")}
                          </div>
                        </div>
                        <div className="flex items-center gap-3">
                          <span className="text-[12px] font-medium px-2.5 py-1 rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-400 capitalize">
                            {s.status}
                          </span>
                          <span className="text-[13px] font-semibold">
                            {s.findings_count} achado(s)
                          </span>
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {routes.length > 0 && (
                  <div className="space-y-2.5 pt-2">
                    <h2 className="apple-title text-base font-semibold">
                      Rotas &amp; Endpoints Descobertos ({routes.length})
                    </h2>
                    <div className="apple-card rounded-2xl overflow-hidden">
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-[12px]">
                          <thead>
                            <tr className="border-b border-black/7 dark:border-white/8 text-neutral-500 dark:text-neutral-400">
                              <th className="py-2.5 px-4 font-medium">URL / Rota</th>
                              <th className="py-2.5 px-4 font-medium">Origem</th>
                              <th className="py-2.5 px-4 font-medium">Status</th>
                              <th className="py-2.5 px-4 font-medium">Retorno</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-black/6 dark:divide-white/6">
                            {routes.map((r) => (
                              <tr key={r.id}>
                                <td className="py-2.5 px-4 font-mono text-blue-600 dark:text-blue-400 break-all">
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
                  <h1 className="apple-display text-2xl font-bold">Notifications</h1>
                  <p className="text-[13px] text-neutral-500 dark:text-neutral-400">
                    Histórico de alertas críticos e conclusão de scans
                  </p>
                </div>
                {notifications.length === 0 ? (
                  <div className="apple-card rounded-2xl py-14 text-center">
                    <Bell className="h-7 w-7 mx-auto text-neutral-400 mb-2" />
                    <p className="text-[13px] text-neutral-500">Sem notificações ainda.</p>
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
                              await api.markNotificationRead(n.id);
                              refreshAll();
                            }}
                            className="apple-pressable px-3 py-1.5 rounded-xl bg-black/5 dark:bg-white/10 text-[12px] flex items-center gap-1"
                          >
                            <Check className="h-3.5 w-3.5" />
                            Lida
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
        </main>
      </div>
    </div>
  );
}

export default function App() {
  return (
    <AppleToastProvider>
      <TroiaActivityProvider>
        <TroiaShell />
      </TroiaActivityProvider>
    </AppleToastProvider>
  );
}
