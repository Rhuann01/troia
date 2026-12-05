import { useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Activity,
  AlertTriangle,
  ArrowUpRight,
  Award,
  Cpu,
  Crosshair,
  Download,
  Eye,
  EyeOff,
  Layers,
  Radar,
  Shield,
  ShieldCheck,
  Sparkles,
  Terminal,
  TrendingDown,
  TrendingUp,
  X,
} from "lucide-react";
import { useTroiaActivity } from "../components/apple/ActivityContext";
import { useAppleToast } from "../components/apple/AppleToast";
import { useI18n } from "../lib/i18n";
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
  mediaMode: boolean;
  onToggleMediaMode: () => void;
  onNavigate: (tab: "findings" | "assets" | "pentest" | "reports" | "tasks" | "tools") => void;
}

export function DashboardView({
  stats,
  assets,
  findings,
  scans,
  routes,
  tools,
  mediaMode,
  onToggleMediaMode,
  onNavigate,
}: DashboardViewProps) {
  const { scanningAssetIds, openLogs } = useTroiaActivity();
  const { notify } = useAppleToast();
  const { t } = useI18n();
  const [cardModalOpen, setCardModalOpen] = useState(false);
  const isScanning = scanningAssetIds.size > 0;

  useEffect(() => {
    if (!cardModalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setCardModalOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [cardModalOpen]);

  const penalty =
    stats.critical * 18 + stats.high * 9 + stats.medium * 4 + stats.low * 1;
  const score =
    stats.assets_count === 0 ? 100 : Math.max(12, Math.min(100, 100 - penalty));

  const grade =
    score >= 95
      ? "A+"
      : score >= 85
      ? "A"
      : score >= 75
      ? "B"
      : score >= 60
      ? "C"
      : score >= 40
      ? "D"
      : "F";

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

  // Delta between latest 2 scans
  const scanDelta =
    scans.length >= 2
      ? scans[0].findings_count - scans[1].findings_count
      : null;

  // Fun technical badges for Boletim do Dev
  const badges: string[] = [];
  const titlesJoined = findings.map((f) => f.title.toLowerCase()).join(" ");
  if (stats.critical === 0 && stats.high === 0 && stats.assets_count > 0) {
    badges.push("Fortaleza Nota A+");
  }
  if (titlesJoined.includes("header") || titlesJoined.includes("csp")) {
    badges.push("Esqueceu Headers");
  }
  if (titlesJoined.includes("cors")) {
    badges.push("CORS Aberto pro Mundo");
  }
  if (titlesJoined.includes("sourcemap") || titlesJoined.includes(".env")) {
    badges.push("Esqueceu em Dev");
  }
  if (titlesJoined.includes("unauthenticated")) {
    badges.push("API Sem Cadeado");
  }
  if (functionalRoutes > 0) {
    badges.push(`${functionalRoutes} Endpoints Mapeados`);
  }
  if (badges.length === 0) {
    badges.push("Troia Engine Ativo");
  }

  const downloadShareCardPng = () => {
    const canvas = document.createElement("canvas");
    canvas.width = 1080;
    canvas.height = 1080;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    // Dark premium gradient background
    const grad = ctx.createLinearGradient(0, 0, 1080, 1080);
    grad.addColorStop(0, "#0b1020");
    grad.addColorStop(0.5, "#111827");
    grad.addColorStop(1, "#1e1b4b");
    ctx.fillStyle = grad;
    ctx.fillRect(0, 0, 1080, 1080);

    // Subtle glow circles
    ctx.fillStyle = "rgba(59, 130, 246, 0.16)";
    ctx.beginPath();
    ctx.arc(880, 180, 260, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "rgba(99, 102, 241, 0.14)";
    ctx.beginPath();
    ctx.arc(180, 900, 240, 0, Math.PI * 2);
    ctx.fill();

    // Header
    ctx.fillStyle = "#ffffff";
    ctx.font = "700 44px system-ui, -apple-system, sans-serif";
    ctx.fillText("TROIA AppSec Studio", 84, 130);
    ctx.fillStyle = "#94a3b8";
    ctx.font = "500 24px system-ui, -apple-system, sans-serif";
    ctx.fillText("Boletim de Segurança • Auditoria Automatizada", 84, 174);

    // Big Grade Box
    ctx.fillStyle = "rgba(255,255,255,0.06)";
    ctx.beginPath();
    ctx.roundRect(84, 230, 912, 320, 36);
    ctx.fill();
    ctx.strokeStyle = "rgba(255,255,255,0.12)";
    ctx.lineWidth = 2;
    ctx.stroke();

    ctx.fillStyle = score >= 85 ? "#10b981" : score >= 60 ? "#f59e0b" : "#f43f5e";
    ctx.font = "800 170px system-ui, -apple-system, sans-serif";
    ctx.fillText(grade, 140, 445);

    ctx.fillStyle = "#f8fafc";
    ctx.font = "700 54px system-ui, -apple-system, sans-serif";
    ctx.fillText(`Score ${score}/100`, 420, 360);

    ctx.fillStyle = "#cbd5e1";
    ctx.font = "500 28px system-ui, -apple-system, sans-serif";
    ctx.fillText(
      `${stats.assets_count} asset(s) • ${routes.length} rota(s) • ${stats.total_findings} achado(s)`,
      420,
      415
    );
    ctx.fillStyle = "#94a3b8";
    ctx.font = "500 24px system-ui, -apple-system, sans-serif";
    ctx.fillText(
      `Critical: ${stats.critical}   High: ${stats.high}   Medium: ${stats.medium}   Low: ${stats.low}`,
      420,
      465
    );

    // Badges
    ctx.fillStyle = "#94a3b8";
    ctx.font = "600 22px system-ui, -apple-system, sans-serif";
    ctx.fillText("SELOS DA AUDITORIA", 84, 625);

    let bx = 84;
    let by = 660;
    ctx.font = "600 26px system-ui, -apple-system, sans-serif";
    for (const b of badges.slice(0, 6)) {
      const w = ctx.measureText(b).width + 52;
      if (bx + w > 996) {
        bx = 84;
        by += 72;
      }
      ctx.fillStyle = "rgba(99, 102, 241, 0.25)";
      ctx.beginPath();
      ctx.roundRect(bx, by, w, 54, 27);
      ctx.fill();
      ctx.fillStyle = "#e0e7ff";
      ctx.fillText(b, bx + 26, by + 36);
      bx += w + 18;
    }

    // Footer
    ctx.fillStyle = "#64748b";
    ctx.font = "500 22px system-ui, -apple-system, sans-serif";
    ctx.fillText("Gerado localmente pelo Troia AppSec Studio (Linux Native)", 84, 1000);

    const url = canvas.toDataURL("image/png");
    const a = document.createElement("a");
    a.href = url;
    a.download = `troia-boletim-${grade.toLowerCase()}-${Date.now()}.png`;
    a.click();
    notify({
      kind: "success",
      title: "Card PNG exportado",
      description: "Pronto para postar nos Stories ou mandar pro time.",
    });
  };

  return (
    <div className="space-y-5">
      {/* Hero Command Center */}
      <div className="apple-card rounded-3xl p-6 relative overflow-hidden">
        <div className="absolute -right-12 -top-12 h-52 w-52 rounded-full bg-blue-500/10 blur-3xl pointer-events-none" />
        <div className="absolute -left-12 -bottom-12 h-44 w-44 rounded-full bg-indigo-500/10 blur-3xl pointer-events-none" />

        <div className="relative flex flex-wrap items-center justify-between gap-6">
          <div className="space-y-2 max-w-xl">
            <div className="flex flex-wrap items-center gap-2">
              <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-black/[0.04] dark:bg-white/[0.06] text-[11px] font-medium">
                <span
                  className={`h-2 w-2 rounded-full ${
                    isScanning ? "bg-blue-500 animate-ping" : "bg-emerald-500"
                  }`}
                />
                <span className="text-neutral-700 dark:text-neutral-200">
                  {isScanning
                    ? `${t("dashboard.status.scanningPrefix")} ${scanningAssetIds.size} ${t("dashboard.status.scanningSuffix")}`
                    : t("dashboard.status.ready")}
                </span>
              </div>

              {scanDelta !== null && (
                <span
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold ${
                    scanDelta <= 0
                      ? "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400"
                      : "bg-rose-500/12 text-rose-600 dark:text-rose-400"
                  }`}
                >
                  {scanDelta <= 0 ? (
                    <TrendingDown className="h-3 w-3" />
                  ) : (
                    <TrendingUp className="h-3 w-3" />
                  )}
                  {scanDelta === 0
                    ? t("dashboard.delta.stable")
                    : scanDelta < 0
                    ? `${Math.abs(scanDelta)} ${t("dashboard.delta.lessSuffix")}`
                    : `+${scanDelta} ${t("dashboard.delta.moreSuffix")}`}
                </span>
              )}
            </div>

            <h1 className="apple-display text-3xl font-bold tracking-tight text-neutral-900 dark:text-neutral-50">
              {t("dashboard.title")}
            </h1>
            <p className="text-[13px] text-neutral-500 dark:text-neutral-400 leading-relaxed">
              {t("dashboard.subtitle")}
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                onClick={() => onNavigate("pentest")}
                className="apple-pressable px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5 shadow-sm"
              >
                <Crosshair className="h-3.5 w-3.5" />
                Pentest Lab
              </button>
              <button
                type="button"
                onClick={() => setCardModalOpen(true)}
                className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-1.5"
              >
                <Award className="h-3.5 w-3.5 text-amber-500" />
                {t("dashboard.boletim")}
              </button>
              <button
                type="button"
                onClick={onToggleMediaMode}
                className={`apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium flex items-center gap-1.5 ${
                  mediaMode
                    ? "bg-purple-500 text-white"
                    : "apple-card"
                }`}
                title={t("dashboard.privacy.tooltip")}
              >
                {mediaMode ? (
                  <EyeOff className="h-3.5 w-3.5" />
                ) : (
                  <Eye className="h-3.5 w-3.5 text-purple-500" />
                )}
                {mediaMode ? t("dashboard.privacy.on") : t("dashboard.privacy.off")}
              </button>
              <button
                type="button"
                onClick={openLogs}
                className="apple-card apple-pressable px-3 py-2 rounded-xl text-[12px] font-medium flex items-center gap-1.5"
              >
                <Terminal className="h-3.5 w-3.5 text-neutral-500" />
                Logs
              </button>
            </div>
          </div>

          {/* Security Score Ring Card */}
          <div className="apple-card rounded-2xl px-6 py-4 flex items-center gap-4 min-w-[230px]">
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
                {grade}
              </span>
            </div>
            <div>
              <div className="text-[11px] font-semibold uppercase tracking-wider text-neutral-400">
                Score {score}/100
              </div>
              <div className="text-[14px] font-semibold text-neutral-900 dark:text-neutral-100 mt-0.5">
                {score >= 85
                  ? t("dashboard.posture.solid")
                  : score >= 60
                  ? t("dashboard.posture.attention")
                  : t("dashboard.posture.elevated")}
              </div>
              <div className="text-[11px] text-neutral-500 mt-0.5">
                {stats.pending} {t("dashboard.score.pendingSuffix")}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 4 KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div
          onClick={() => onNavigate("assets")}
          className="apple-card apple-pressable cursor-pointer rounded-2xl p-4"
        >
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>{t("dashboard.kpi.assets")}</span>
            <ShieldCheck className="h-4 w-4 text-blue-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2">
            {stats.assets_count}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            {t("dashboard.kpi.assetsSub")}
          </div>
        </div>

        <div
          onClick={() => onNavigate("findings")}
          className="apple-card apple-pressable cursor-pointer rounded-2xl p-4"
        >
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>{t("dashboard.kpi.critHigh")}</span>
            <AlertTriangle className="h-4 w-4 text-rose-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2 text-rose-500">
            {stats.critical + stats.high}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            {stats.critical} critical • {stats.high} high
          </div>
        </div>

        <div
          onClick={() => onNavigate("tasks")}
          className="apple-card apple-pressable cursor-pointer rounded-2xl p-4"
        >
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>{t("dashboard.kpi.routes")}</span>
            <Radar className="h-4 w-4 text-indigo-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2 text-indigo-500">
            {routes.length}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            {functionalRoutes} {t("dashboard.kpi.routesSuffix")}
          </div>
        </div>

        <div
          onClick={() => onNavigate("tools")}
          className="apple-card apple-pressable cursor-pointer rounded-2xl p-4"
        >
          <div className="flex items-center justify-between text-[12px] text-neutral-500">
            <span>{t("dashboard.kpi.arsenal")}</span>
            <Cpu className="h-4 w-4 text-emerald-500" />
          </div>
          <div className="apple-display text-2xl font-bold mt-2 text-emerald-500">
            {installedTools}/{tools.length}
          </div>
          <div className="text-[11px] text-neutral-400 mt-1">
            {t("dashboard.kpi.arsenalSub")}
          </div>
        </div>
      </div>

      {/* Severity Bar + Stack Radar */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="apple-card rounded-2xl p-5 lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="apple-title text-sm font-semibold">
                {t("dashboard.severity.title")}
              </h3>
              <p className="text-[12px] text-neutral-500">
                {stats.total_findings} {t("dashboard.severity.consolidatedSuffix")}
              </p>
            </div>
            <button
              type="button"
              onClick={() => onNavigate("findings")}
              className="apple-pressable text-[12px] text-blue-500 font-medium flex items-center gap-1"
            >
              {t("dashboard.severity.viewFindings")} <ArrowUpRight className="h-3.5 w-3.5" />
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
              {t("dashboard.radar.title")}
            </h3>
          </div>
          {uniqueStacks.length === 0 ? (
            <p className="text-[12px] text-neutral-500 leading-relaxed">
              {t("dashboard.radar.empty")}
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
                {t("dashboard.recentFindings.title")}
              </h3>
            </div>
            <span className="text-[11px] text-neutral-400">
              Top {topFindings.length}
            </span>
          </div>
          {topFindings.length === 0 ? (
            <p className="text-[12px] text-neutral-500 py-4 text-center">
              {t("dashboard.recentFindings.empty")}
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
                    <div className="media-sensitive text-[11px] text-neutral-500 font-mono truncate">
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
                {t("dashboard.recentScans.title")}
              </h3>
            </div>
            <span className="text-[11px] text-neutral-400">
              {scans.length} {t("dashboard.recentScans.runsSuffix")}
            </span>
          </div>
          {recentScans.length === 0 ? (
            <p className="text-[12px] text-neutral-500 py-4 text-center">
              {t("dashboard.recentScans.empty")}
            </p>
          ) : (
            <div className="space-y-2">
              {recentScans.map((s) => (
                <div
                  key={s.id}
                  className="p-3 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] flex items-center justify-between gap-3"
                >
                  <div className="min-w-0">
                    <div className="media-sensitive text-[12px] font-semibold truncate text-neutral-900 dark:text-neutral-100">
                      {s.asset_name}
                    </div>
                    <div className="text-[11px] text-neutral-500 truncate">
                      {t("dashboard.recentScans.profile")} {s.profile} • {s.modules.join(", ")}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <div className="text-[11px] font-semibold text-emerald-600 dark:text-emerald-400 capitalize">
                      {s.status}
                    </div>
                    <div className="text-[11px] text-neutral-500">
                      {s.findings_count} {t("dashboard.recentScans.findingsSuffix")}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Boletim do Dev Shareable Card Modal */}
      <AnimatePresence>
        {cardModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              onClick={() => setCardModalOpen(false)}
              className="absolute inset-0 bg-black/50 backdrop-blur-sm"
            />
            <motion.div
              role="dialog"
              aria-modal="true"
              aria-label={t("dashboard.card.ariaLabel")}
              initial={{ opacity: 0, scale: 0.95, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.95, y: 8 }}
              transition={{ type: "spring", bounce: 0, duration: 0.28 }}
              className="apple-glass-modal relative z-10 w-full max-w-md rounded-3xl p-5 space-y-4 shadow-2xl"
            >
              <div className="flex items-center justify-between">
                <h3 className="apple-title text-base font-semibold">
                  {t("dashboard.card.modalTitle")}
                </h3>
                <button
                  type="button"
                  onClick={() => setCardModalOpen(false)}
                  className="apple-pressable p-1.5 rounded-xl hover:bg-black/6 dark:hover:bg-white/10"
                >
                  <X className="h-4 w-4" />
                </button>
              </div>

              {/* Preview Card */}
              <div className="rounded-2xl p-6 bg-gradient-to-br from-slate-950 via-slate-900 to-indigo-950 text-white space-y-5 border border-white/10">
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-2.5">
                    <div className="h-9 w-9 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 flex items-center justify-center">
                      <Shield className="h-4 w-4 text-white" />
                    </div>
                    <div>
                      <div className="font-bold text-sm tracking-tight">
                        TROIA AppSec Studio
                      </div>
                      <div className="text-[11px] text-slate-400">
                        {t("dashboard.card.subtitle")}
                      </div>
                    </div>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    {stats.assets_count} {t("dashboard.card.targetsSuffix")}
                  </span>
                </div>

                <div className="flex items-center gap-5 p-4 rounded-2xl bg-white/[0.06] border border-white/10">
                  <div className={`text-5xl font-extrabold ${scoreColor}`}>
                    {grade}
                  </div>
                  <div>
                    <div className="text-lg font-bold">Score {score}/100</div>
                    <div className="text-[12px] text-slate-300">
                      {stats.total_findings} {t("dashboard.card.findingsWord")} • {routes.length} {t("dashboard.card.routesWord")}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap gap-1.5">
                  {badges.map((b) => (
                    <span
                      key={b}
                      className="px-2.5 py-1 rounded-full bg-indigo-500/25 text-indigo-200 text-[11px] font-semibold"
                    >
                      {b}
                    </span>
                  ))}
                </div>
              </div>

              <div className="flex justify-end gap-2">
                <button
                  type="button"
                  onClick={() => setCardModalOpen(false)}
                  className="apple-card apple-pressable px-3.5 py-2 rounded-xl text-[12px] font-medium"
                >
                  {t("dashboard.card.close")}
                </button>
                <button
                  type="button"
                  onClick={downloadShareCardPng}
                  className="apple-pressable px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5"
                >
                  <Download className="h-3.5 w-3.5" />
                  {t("dashboard.card.downloadPng")}
                </button>
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>
    </div>
  );
}
