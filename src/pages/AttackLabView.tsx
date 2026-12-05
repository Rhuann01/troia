import { useState } from "react";
import {
  CheckCircle2,
  Cookie,
  Crosshair,
  Database,
  ExternalLink,
  FolderGit2,
  Frame,
  Ghost,
  GlobeLock,
  HardDrive,
  Loader2,
  Paintbrush,
  Play,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { useAppleToast } from "../components/apple/AppleToast";
import { useI18n } from "../lib/i18n";
import { AppleSelect } from "../components/apple/AppleSelect";
import { api } from "../lib/api";
import type { Asset, PentestCheckResult } from "../types";

interface AttackLabViewProps {
  assets: Asset[];
}

const VECTORS = [
  {
    id: "clickjacking",
    labelKey: "pentest.vec.clickjacking.label" as const,
    descKey: "pentest.vec.clickjacking.desc" as const,
    icon: <Frame className="h-4 w-4 text-purple-500" />,
  },
  {
    id: "dev_leftovers",
    labelKey: "pentest.vec.devLeftovers.label" as const,
    descKey: "pentest.vec.devLeftovers.desc" as const,
    icon: <Ghost className="h-4 w-4 text-pink-500" />,
  },
  {
    id: "cookie_xray",
    labelKey: "pentest.vec.cookieXray.label" as const,
    descKey: "pentest.vec.cookieXray.desc" as const,
    icon: <Cookie className="h-4 w-4 text-amber-500" />,
  },
  {
    id: "open_redirect",
    labelKey: "pentest.vec.openRedirect.label" as const,
    descKey: "pentest.vec.openRedirect.desc" as const,
    icon: <ExternalLink className="h-4 w-4 text-cyan-500" />,
  },
  {
    id: "auth_bypass",
    labelKey: "pentest.vec.authBypass.label" as const,
    descKey: "pentest.vec.authBypass.desc" as const,
    icon: <GlobeLock className="h-4 w-4 text-rose-500" />,
  },
  {
    id: "storage_cors",
    labelKey: "pentest.vec.storageCors.label" as const,
    descKey: "pentest.vec.storageCors.desc" as const,
    icon: <HardDrive className="h-4 w-4 text-orange-500" />,
  },
  {
    id: "db_graphql",
    labelKey: "pentest.vec.dbGraphql.label" as const,
    descKey: "pentest.vec.dbGraphql.desc" as const,
    icon: <Database className="h-4 w-4 text-indigo-500" />,
  },
  {
    id: "headers_ratelimit",
    labelKey: "pentest.vec.headersRatelimit.label" as const,
    descKey: "pentest.vec.headersRatelimit.desc" as const,
    icon: <Zap className="h-4 w-4 text-blue-500" />,
  },
  {
    id: "defacement_risk",
    labelKey: "pentest.vec.defacement.label" as const,
    descKey: "pentest.vec.defacement.desc" as const,
    icon: <Paintbrush className="h-4 w-4 text-fuchsia-500" />,
    hidden: true,
  },
];

export function AttackLabView({ assets }: AttackLabViewProps) {
  const { notify } = useAppleToast();
  const { t } = useI18n();
  const [selectedAssetId, setSelectedAssetId] = useState<string>(
    assets[0]?.id ?? ""
  );
  const [customPath, setCustomPath] = useState("");
  const [runningVector, setRunningVector] = useState<string | null>(null);
  const [results, setResults] = useState<PentestCheckResult[]>([]);
  const [showIframeUrl, setShowIframeUrl] = useState<string | null>(null);

  const activeAssetId =
    assets.find((a) => a.id === selectedAssetId)?.id ?? assets[0]?.id ?? "";

  const handleSelectAsset = (nextId: string) => {
    setSelectedAssetId(nextId);
    setResults([]);
    setShowIframeUrl(null);
  };

  const runVector = async (vectorId: string) => {
    if (!activeAssetId) {
      notify({
        kind: "error",
        title: t("pentest.toast.noAsset"),
        description: t("pentest.toast.noAssetDesc"),
      });
      return;
    }
    setRunningVector(vectorId);
    setShowIframeUrl(null);
    try {
      const res = await api.runPentestCheck(
        activeAssetId,
        vectorId,
        customPath.trim() || undefined
      );
      setResults(res);
      const vulns = res.filter((r) => r.vulnerable).length;
      notify({
        kind: vulns > 0 ? "warning" : "success",
        title: t("pentest.toast.doneTitle"),
        description:
          vulns > 0
            ? `${vulns} ${t("pentest.toast.doneVulnsSuffix")}`
            : t("pentest.toast.doneClean"),
      });
    } catch (err) {
      notify({
        kind: "error",
        title: t("pentest.toast.errorTitle"),
        description: String(err),
      });
    } finally {
      setRunningVector(null);
    }
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
            {t("pentest.title")}
          </h1>
          <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
            {t("pentest.subtitle")}
          </p>
        </div>

        <span
          title={t("pentest.scopeTooltip")}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 text-[11px] font-semibold cursor-help"
        >
          <ShieldCheck className="h-3.5 w-3.5" />
          {t("pentest.scope")}
        </span>
      </div>

      {/* Target & Custom Path Bar */}
      <div className="apple-card rounded-2xl p-4 flex flex-wrap items-end gap-3">
        <div className="flex-1 min-w-[240px]">
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-neutral-400 mb-1.5">
            {t("pentest.targetLabel")}
          </label>
          <AppleSelect
            value={activeAssetId}
            onChange={handleSelectAsset}
            disabled={runningVector !== null}
            className="w-full"
            placeholder="Selecione um asset..."
            options={assets.map((a) => ({
              value: a.id,
              label: `${a.name} (${a.prod_url || a.local_url || "sem URL"})`,
              icon: <FolderGit2 className="h-3.5 w-3.5 text-blue-500" />,
            }))}
          />
        </div>

        <div className="flex-1 min-w-[220px]">
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-neutral-400 mb-1.5">
            {t("pentest.customPathLabel")}
          </label>
          <input
            value={customPath}
            onChange={(e) => setCustomPath(e.target.value)}
            placeholder={t("pentest.customPathPlaceholder")}
            className="apple-card w-full px-3 py-2 rounded-xl text-[12.5px] font-mono outline-none focus:ring-2 focus:ring-blue-500/40"
          />
        </div>
      </div>

      {/* Vector Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        {VECTORS.filter((v) => !("hidden" in v && v.hidden)).map((v) => {
          const busy = runningVector === v.id;
          return (
            <div
              key={v.id}
              className="apple-card rounded-2xl p-4 flex items-center justify-between gap-4"
            >
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2">
                  {v.icon}
                  <h3 className="apple-title text-sm font-semibold">
                    {t(v.labelKey)}
                  </h3>
                </div>
                <p className="text-[12px] text-neutral-500 dark:text-neutral-400 leading-relaxed">
                  {t(v.descKey)}
                </p>
              </div>
              <button
                type="button"
                disabled={!!runningVector || !activeAssetId}
                onClick={() => runVector(v.id)}
                className="apple-pressable shrink-0 px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5 disabled:opacity-50"
              >
                {busy ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Play className="h-3.5 w-3.5" />
                )}
                {busy ? t("pentest.action.testing") : t("pentest.action.test")}
              </button>
            </div>
          );
        })}
      </div>

      {/* Live Reaction Results */}
      {results.length > 0 && (
        <div className="space-y-3">
          <h2 className="apple-title text-base font-semibold flex items-center gap-2">
            <Crosshair className="h-4 w-4 text-blue-500" />
            {t("pentest.results.title")} ({results.length})
          </h2>
          <div className="space-y-3">
            {results.map((r, idx) => {
              const maxLat = Math.max(1, ...(r.latencies_ms ?? [r.latency_ms]));
              return (
                <div
                  key={`${r.target_url}-${idx}`}
                  className="apple-card rounded-2xl p-4 space-y-2.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      {r.vulnerable ? (
                        <ShieldAlert className="h-4 w-4 text-rose-500 shrink-0" />
                      ) : (
                        <CheckCircle2 className="h-4 w-4 text-emerald-500 shrink-0" />
                      )}
                      <span className="font-semibold text-[13px]">{r.title}</span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px] font-mono">
                      <span className="px-2 py-0.5 rounded-full bg-black/[0.05] dark:bg-white/[0.08]">
                        HTTP {r.status_code}
                      </span>
                      <span className="text-neutral-500">{r.latency_ms}ms</span>
                    </div>
                  </div>

                  <div className="media-sensitive text-[12px] font-mono text-blue-600 dark:text-blue-400 break-all">
                    {r.target_url}
                  </div>

                  <div className="text-[12px] text-neutral-700 dark:text-neutral-200">
                    <strong>{t("pentest.results.reaction")}</strong> {r.reaction_summary}
                  </div>

                  {/* Mini Latency Bar Chart for Burst */}
                  {r.latencies_ms && r.latencies_ms.length > 1 && (
                    <div className="p-3 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] space-y-1.5">
                      <div className="text-[11px] font-semibold text-neutral-500">
                        {t("pentest.results.latencyBurst")} ({r.latencies_ms.length}x burst)
                      </div>
                      <div className="flex items-end gap-1.5 h-12">
                        {r.latencies_ms.map((ms, i) => (
                          <div key={i} className="flex-1 flex flex-col items-center gap-1">
                            <div
                              style={{ height: `${Math.max(12, (ms / maxLat) * 34)}px` }}
                              className="w-full rounded-t-md bg-blue-500/80"
                              title={`Req #${i + 1}: ${ms}ms`}
                            />
                            <span className="text-[9px] font-mono text-neutral-400">
                              {ms}ms
                            </span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Visual Clickjacking Iframe PoC Preview */}
                  {r.vector === "clickjacking" && r.vulnerable && (
                    <div className="space-y-2">
                      <button
                        type="button"
                        onClick={() =>
                          setShowIframeUrl(
                            showIframeUrl === r.target_url ? null : r.target_url
                          )
                        }
                        className="apple-pressable px-3 py-1.5 rounded-xl bg-purple-500/15 text-purple-600 dark:text-purple-400 text-[12px] font-medium flex items-center gap-1.5"
                      >
                        <Frame className="h-3.5 w-3.5" />
                        {showIframeUrl === r.target_url
                          ? t("pentest.results.closeIframe")
                          : t("pentest.results.openIframe")}
                      </button>

                      {showIframeUrl === r.target_url &&
                        (() => {
                          try {
                            const parsed = new URL(r.target_url);
                            return parsed.protocol === "http:" || parsed.protocol === "https:";
                          } catch {
                            return false;
                          }
                        })() && (
                        <div className="rounded-2xl border-2 border-dashed border-rose-500/50 overflow-hidden bg-white">
                          <div className="px-3 py-1.5 bg-rose-500 text-white text-[11px] font-semibold flex items-center justify-between">
                            <span>
                              PoC Clickjacking Local: o site aceitou ser embutido neste iframe
                            </span>
                            <span>100% local, sem alterar o servidor</span>
                          </div>
                          <iframe
                            title="Clickjacking Preview"
                            src={r.target_url}
                            sandbox=""
                            referrerPolicy="no-referrer"
                            className="w-full h-72 bg-white"
                          />
                        </div>
                      )}
                    </div>
                  )}

                  <div className="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] text-[12px] space-y-1">
                    <div>
                      <strong>{t("pentest.results.whatAllows")}</strong>{" "}
                      {r.impact_explanation}
                    </div>
                    <div className="text-emerald-700 dark:text-emerald-300">
                      <strong>{t("pentest.results.recommendation")}</strong> {r.recommendation}
                    </div>
                  </div>

                  {r.headers_preview.length > 0 && (
                    <pre className="p-2.5 rounded-xl bg-neutral-950 text-neutral-300 font-mono text-[11px] overflow-x-auto">
                      {r.headers_preview.join("\n")}
                    </pre>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
