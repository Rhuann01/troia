import { motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Cpu,
  Crosshair,
  FileText,
  Globe,
  Layers,
  Radar,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { useTroiaActivity } from "../components/apple/ActivityContext";
import type {
  Asset,
  DashboardStats,
  Finding,
  RouteRecord,
  ScanRecord,
  ToolStatus,
} from "../types";

interface DashboardViewProps {
  stats: DashboardStats;
  assets: Asset[];
  findings: Finding[];
  scans: ScanRecord[];
  routes: RouteRecord[];
  tools: ToolStatus[];
  onNavigate: (tab: "findings" | "assets" | "pentest" | "reports" | "tools") => void;
}

export function DashboardView({
  stats,
  assets,
  findings,
  scans,
  routes,
  tools,
  onNavigate,
}: DashboardViewProps) {
  const { scanningAssetIds, openLogs } = useTroiaActivity();
  const isScanning = scanningAssetIds.size > 0;

  const penalty =
    stats.critical * 18 + stats.high * 9 + stats.medium * 4 + stats.low * 1;
  const score =
    stats.assets_count === 0 ? 100 : Math.max(12, Math.min(100, 100 - penalty));

  const scoreColor =
    score >= 85
      ? "text-emerald-500"
      : score >= 60
      ? "text-amber-500"
      : "text-rose-500";

  const totalSev = Math.max(
    1,
    stats.critical + stats.high + stats.medium + stats.low
  );

  const uniqueStacks = Array.from(
    new Set(assets.flatMap((a) => a.tech_stack ?? []))
  ).slice(0, 14);

  const installedTools = tools.filter((t) => t.installed).length;
  const functionalRoutes = routes.filter(
    (r) =>
      r.response_shape.startsWith("[api]") ||
      r.response_shape.startsWith("[auth]") ||
      r.response_shape.startsWith("[admin]") ||
      r.response_shape.startsWith("[data]")
  ).length;

  const topFindings = findings.slice(0, 5);
  const recentScans = scans.slice(0, 4);

  return (
    <div className="space-y-5">
      {/* Hero Command Center */}
      <div className="apple-card rounded-3xl p-6 relative overflow-hidden">
        <div className="absolute -right-12 -top-12 h-52 w-52 rounded-full bg-blue-500/10 blur-3xl pointer-events-none" />
        <div className="absolute -left-12 -bottom-12 h-44 w-44 rounded-full bg-indigo-500/10 blur-3xl pointer-events-none" />

        <div className="relative flex flex-wrap items-center justify-between gap-6">
          <div className="space-y-2 max-w-xl">
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-black/[0.04] dark:bg-white/[0.06] text-[11px] font-medium">
              <span
                className={`h-2 w-2 rounded-full ${
                  isScanning
                    ? "bg-blue-500 animate-ping"
                    : "bg-emerald-500"
                }`}
              />
              <span className="text-neutral-700 dark:text-neutral-200">
                {isScanning
                  ? `Auditoria ativa em ${scanningAssetIds.size} alvo(s)...`
                  : "Troia AppSec Engine • Pronto para combate"}
              </span>
            </div>
            <h1 className="apple-display text-3xl font-bold tracking-tight text-neutral-900 dark:text-neutral-50">
              Centro de Comando AppSec
            </h1>
            <p className="text-[13px] text-neutral-500 dark:text-neutral-400 leading-relaxed">
              Monitoramento contínuo, reconhecimento de rotas/stack, verificação ativa autorizada e relatórios executivos em tempo real.
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => onNavigate("pentest")}
                className="apple-pressable px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5 shadow-sm"
              >
                <Crosshair className="h-3.5 w-3.5" />
                Abrir Pentest Lab
              </button>
              <button
                type="button"
                onClick={() => onNavigate("assets")}
                className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-1.5"
              >
                <Globe className="h-3.5 w-3.5 text-indigo-500" />
                Gerenciar Assets
              </button>
              <button
                type="button"
                onClick={() => onNavigate("reports")}
                className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-1.5"
              >
                <FileText className="h-3.5 w-3.5 text-emerald-500" />
                Relatórios
              </button>
              <button
                type="button"
                onClick={openLogs}
                className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-1.5"
              >
                <Terminal className="h-3.5 w-3.5 text-neutral-500" />
                Logs
              </button>
            </div>
          </div>

          {/* Security Score Ring Card */}
          <div className="apple-card rounded-2xl px-6 py-4 flex items-center gap-4 min-w-[220px]">
            <div className="relative h-16 w-16 flex items-center justify-center">
              <svg className="h-16 w-16 -rotate-90" viewBox="0 0 64 64">
                <circle
                  cx="32"
                  cy="32"
                  r="26"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="6"
                  className="text-black/8 dark:text-white/10"
                />
                <motion.circle
                  cx="32"
                  cy="32"
                  r="26"
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="6"
                  strokeLinecap="round"
                  strokeDasharray={163.36}
                  initial={{ strokeDashoffset: 163.36 }}
                  animate={{
                    strokeDashoffset: 163.36 * (1 - score / 100),
                  }}
                  transition={{ type: "spring", bounce: 0, duration: 0.8 }}
                  className={scoreColor}
                />
              </svg>
              <span className={`absolute text-lg font-bold ${scoreColor}`}>
                {score}
              </span>
            </div>
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
                Security Score
              </div>
              <div className="text-[14px] font-semibold text-neutral-900 dark:text-neutral-100 mt-0.5">
                {score >= 85
                  ? "Postura Sólida"
                  : score >= 60
                  ? "Atenção Requerida"
                  : "Risco Elevado"}
              </div>
              <div className="text-[11px] text-neutral-500 mt-0.5">
                {stats.pending} pendente(s)
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 4 KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="apple-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>Assets Monitorados</span>
            <ShieldCheck className="h-4 w-4 text-blue-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2">
            {stats.assets_count}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            Escopo com whitelist ativa
          </div>
        </div>

        <div className="apple-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>Críticos + Altos</span>
            <AlertTriangle className="h-4 w-4 text-rose-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2 text-rose-500">
            {stats.critical + stats.high}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            {stats.critical} critical • {stats.high} high
          </div>
        </div>

        <div className="apple-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>Rotas Mapeadas</span>
            <Radar className="h-4 w-4 text-indigo-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2 text-indigo-500">
            {routes.length}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            {functionalRoutes} endpoint(s) funcionais
          </div>
        </div>

        <div className="apple-card rounded-2xl p-4">
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>Arsenal de Scanners</span>
            <Cpu className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2 text-emerald-500">
            {installedTools}/{tools.length}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            Auditores + CLI Linux
          </div>
        </div>
      </div>

      {/* Severity Bar + Stack Radar */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="apple-card rounded-2xl p-5 lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="apple-title text-sm font-semibold">
                Distribuição de Severidade
              </h3>
              <p className="text-[12px] text-neutral-500">
                {stats.total_findings} achado(s) consolidados no banco
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("findings")}
              className="apple-pressable text-[12px] text-blue-500 font-medium flex items-center gap-1"
            >
              Ver Findings <ArrowUpRight className="h-3.5 w-3.5" />
            </button>
          </div>

          <div className="h-3 w-full rounded-full bg-black/5 dark:bg-white/8 overflow-hidden flex">
            {stats.critical > 0 && (
              <div
                style={{ width: `${(stats.critical / totalSev) * 100}%` }}
                className="bg-rose-600 h-full"
              />
            )}
            {stats.high > 0 && (
              <div
                style={{ width: `${(stats.high / totalSev) * 100}%` }}
                className="bg-rose-400 h-full"
              />
            )}
            {stats.medium > 0 && (
              <div
                style={{ width: `${(stats.medium / totalSev) * 100}%` }}
                className="bg-amber-500 h-full"
              />
            )}
            {stats.low > 0 && (
              <div
                style={{ width: `${(stats.low / totalSev) * 100}%` }}
                className="bg-blue-500 h-full"
              />
            )}
          </div>

          <div className="grid grid-cols-4 gap-2 text-center text-[12px]">
            <div className="p-2.5 rounded-xl bg-rose-500/10">
              <div className="font-bold text-rose-600 dark:text-rose-400">
                {stats.critical}
              </div>
              <div className="text-neutral-500 text-[11px]">Critical</div>
            </div>
            <div className="p-2.5 rounded-xl bg-rose-400/10">
              <div className="font-bold text-rose-500">{stats.high}</div>
              <div className="text-neutral-500 text-[11px]">High</div>
            </div>
            <div className="p-2.5 rounded-xl bg-amber-500/10">
              <div className="font-bold text-amber-600 dark:text-amber-400">
                {stats.medium}
              </div>
              <div className="text-neutral-500 text-[11px]">Medium</div>
            </div>
            <div className="p-2.5 rounded-xl bg-blue-500/10">
              <div className="font-bold text-blue-600 dark:text-blue-400">
                {stats.low}
              </div>
              <div className="text-neutral-500 text-[11px]">Low</div>
            </div>
          </div>
        </div>

        <div className="apple-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Layers className="h-4 w-4 text-indigo-500" />
            <h3 className="apple-title text-sm font-semibold">
              Radar de Stack & OS
            </h3>
          </div>
          {uniqueStacks.length === 0 ? (
            <p className="text-[12px] text-neutral-500 leading-relaxed">
              Rode um scan em <strong>Assets</strong> para identificar automaticamente OS, servidor, backend e frontend.
            </p>
          ) : (
            <div className="flex flex-wrap gap-1.5">
              {uniqueStacks.map((s) => (
                <span
                  key={s}
                  className="px-2.5 py-1 rounded-lg bg-black/[0.04] dark:bg-white/[0.06] text-[11px] font-medium text-neutral-700 dark:text-neutral-200"
                >
                  {s}
                </span>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Live Feed: Top Findings & Recent Scans */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="apple-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-rose-500" />
              <h3 className="apple-title text-sm font-semibold">
                Últimos Achados Detectados
              </h3>
            </div>
            <span className="text-[11px] text-neutral-400">
              Top {topFindings.length}
            </span>
          </div>
          {topFindings.length === 0 ? (
            <p className="text-[12px] text-neutral-500 py-4 text-center">
              Nenhuma vulnerabilidade registrada ainda.
            </p>
          ) : (
            <div className="space-y-2">
              {topFindings.map((f) => (
                <div
                  key={f.id}
                  onClick={() => onNavigate("findings")}
                  className="apple-pressable cursor-pointer p-3 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] hover:bg-black/[0.045] dark:hover:bg-white/[0.06] flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-[12px] font-semibold truncate text-neutral-900 dark:text-neutral-100">
                      {f.title}
                    </div>
                    <div className="text-[11px] text-neutral-500 font-mono truncate">
                      {f.asset_name} • {f.tool}
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase shrink-0 ${
                      f.severity === "critical"
                        ? "bg-rose-500/15 text-rose-600 dark:text-rose-400"
                        : f.severity === "high"
                        ? "bg-rose-400/15 text-rose-500"
                        : f.severity === "medium"
                        ? "bg-amber-500/15 text-amber-600 dark:text-amber-400"
                        : "bg-blue-500/15 text-blue-600 dark:text-blue-400"
                    }`}
                  >
                    {f.severity}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="apple-card rounded-2xl p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Activity className="h-4 w-4 text-blue-500" />
              <h3 className="apple-title text-sm font-semibold">
                Telemetria de Scans Recentes
              </h3>
            </div>
            <span className="text-[11px] text-neutral-400">
              {scans.length} execução(ões)
            </span>
          </div>
          {recentScans.length === 0 ? (
            <p className="text-[12px] text-neutral-500 py-4 text-center">
              Nenhuma auditoria executada ainda.
            </p>
          ) : (
            <div className="space-y-2">
              {recentScans.map((s) => (
                <div
                  key={s.id}
                  className="p-3 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="text-[12px] font-semibold truncate text-neutral-900 dark:text-neutral-100">
                      {s.asset_name}
                    </div>
                    <div className="text-[11px] text-neutral-500 truncate">
                      Perfil: {s.profile} • {s.modules.join(", ")}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 capitalize">
                      {s.status}
                    </div>
                    <div className="text-[11px] text-neutral-500">
                      {s.findings_count} achado(s)
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
