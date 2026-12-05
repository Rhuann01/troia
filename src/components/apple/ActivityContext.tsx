import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { AnimatePresence, motion } from "motion/react";
import { Check, Copy, Loader2, Terminal, Trash2 } from "lucide-react";
import { AppleDrawer } from "./AppleDrawer";
import { useAppleToast } from "./AppleToast";
import { api } from "../../lib/api";
import { useI18n } from "../../lib/i18n";
import type { Asset, Finding, ToolStatus } from "../../types";

interface LogEntry {
  id: string;
  time: string;
  message: string;
}

interface ActivityContextValue {
  scanningAssetIds: Set<string>;
  installingToolIds: Set<string>;
  retestingFindingIds: Set<string>;
  startScan: (
    asset: Asset,
    profileOverride?: string,
    includeExternal?: boolean,
    onDone?: () => void
  ) => Promise<void>;
  startInstallTool: (tool: ToolStatus, onDone?: () => void) => Promise<void>;
  startRetestFinding: (finding: Finding, onDone?: () => void) => Promise<void>;
  openLogs: () => void;
}

const ActivityContext = createContext<ActivityContextValue | null>(null);

export function useTroiaActivity() {
  const ctx = useContext(ActivityContext);
  if (!ctx) throw new Error("useTroiaActivity must be used inside TroiaActivityProvider");
  return ctx;
}

const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export function TroiaActivityProvider({ children }: { children: React.ReactNode }) {
  const { notify } = useAppleToast();
  const { lang, t } = useI18n();
  const [scanningAssetIds, setScanningAssetIds] = useState<Set<string>>(new Set());
  const [installingToolIds, setInstallingToolIds] = useState<Set<string>>(new Set());
  const [retestingFindingIds, setRetestingFindingIds] = useState<Set<string>>(new Set());
  const [progress, setProgress] = useState<number>(0);
  const [statusLabel, setStatusLabel] = useState<string>("");
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [copiedLogs, setCopiedLogs] = useState(false);
  const copiedTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
      }
    };
  }, []);

  const appendLog = useCallback((message: string) => {
    const time = new Date().toLocaleTimeString(lang, {
      hour: "2-digit",
      minute: "2-digit",
      second: "2-digit",
    });
    setLogs((prev) => [
      ...prev.slice(-149),
      { id: `${Date.now()}-${Math.random().toString(36).slice(2, 6)}`, time, message },
    ]);
  }, [lang]);

  useEffect(() => {
    if (!isTauri()) return;
    let disposed = false;
    let unlisten: (() => void) | undefined;
    listen<{ asset_name: string; percent: number; message: string }>(
      "troia://scan-progress",
      (ev) => {
        setProgress(ev.payload.percent);
        setStatusLabel(`${ev.payload.asset_name}: ${ev.payload.message}`);
        appendLog(`[${ev.payload.asset_name}] ${ev.payload.message}`);
      }
    ).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, [appendLog]);

  const isBusy =
    scanningAssetIds.size > 0 ||
    installingToolIds.size > 0 ||
    retestingFindingIds.size > 0;

  const startScan = useCallback(
    async (
      asset: Asset,
      profileOverride?: string,
      includeExternal = false,
      onDone?: () => void
    ) => {
      setScanningAssetIds((prev) => new Set(prev).add(asset.id));
      setProgress(5);
      setStatusLabel(`${t("activity.scanStartPrefix")} ${asset.name}...`);
      appendLog(`[${asset.name}] Scan started`);
      try {
        const summary = await api.runScan(asset.id, profileOverride, includeExternal);
        notify({
          kind:
            summary.critical_count > 0
              ? "error"
              : summary.findings_count > 0
              ? "warning"
              : "success",
          title: `${t("activity.scanDoneTitle")} ${summary.asset_name}`,
          description: `${summary.findings_count} ${t("activity.scanDoneFindings")} (${summary.critical_count} ${t("activity.scanDoneCrit")}, ${summary.high_count} ${t("activity.scanDoneHigh")}).`,
        });
        onDone?.();
      } catch (err) {
        appendLog(`[${asset.name}] ERROR: ${String(err)}`);
        notify({
          kind: "error",
          title: t("activity.scanErrorTitle"),
          description: String(err),
        });
      } finally {
        setScanningAssetIds((prev) => {
          const next = new Set(prev);
          next.delete(asset.id);
          return next;
        });
      }
    },
    [appendLog, notify, t]
  );

  const startInstallTool = useCallback(
    async (tool: ToolStatus, onDone?: () => void) => {
      setInstallingToolIds((prev) => new Set(prev).add(tool.id));
      setProgress(35);
      setStatusLabel(`${t("activity.installStatusPrefix")} ${tool.name}...`);
      appendLog(`[Tools] Installing ${tool.name}...`);
      try {
        const msg = await api.installTool(tool.id);
        setProgress(100);
        appendLog(`[Tools] ${tool.name}: ${msg}`);
        notify({
          kind: "success",
          title: `${tool.name} ${t("activity.installReadySuffix")}`,
          description: msg,
        });
        onDone?.();
      } catch (err) {
        appendLog(`[Tools] ERROR ${tool.name}: ${String(err)}`);
        notify({
          kind: "error",
          title: `${t("activity.installErrorPrefix")} ${tool.name}`,
          description: String(err),
        });
      } finally {
        setInstallingToolIds((prev) => {
          const next = new Set(prev);
          next.delete(tool.id);
          return next;
        });
      }
    },
    [appendLog, notify, t]
  );

  const startRetestFinding = useCallback(
    async (finding: Finding, onDone?: () => void) => {
      setRetestingFindingIds((prev) => new Set(prev).add(finding.id));
      setProgress(40);
      setStatusLabel(`${t("activity.retestStatusPrefix")} ${finding.title}...`);
      appendLog(`[Retest] Re-testing "${finding.title}"`);
      try {
        const fixed = await api.retestFinding(finding.id);
        setProgress(100);
        appendLog(
          `[Retest] "${finding.title}" -> ${fixed ? "FIXED" : "still reproducible"}`
        );
        notify({
          kind: fixed ? "success" : "warning",
          title: fixed ? t("activity.retestFixedTitle") : t("activity.retestStillTitle"),
          description: fixed
            ? `"${finding.title}" ${t("activity.retestFixedSuffix")}`
            : `"${finding.title}" ${t("activity.retestStillSuffix")}`,
        });
        onDone?.();
      } catch (err) {
        appendLog(`[Retest] ERROR: ${String(err)}`);
        notify({
          kind: "error",
          title: t("activity.retestErrorTitle"),
          description: String(err),
        });
      } finally {
        setRetestingFindingIds((prev) => {
          const next = new Set(prev);
          next.delete(finding.id);
          return next;
        });
      }
    },
    [appendLog, notify]
  );

  const openLogs = useCallback(() => setDrawerOpen(true), []);

  const ctxValue = useMemo(
    () => ({
      scanningAssetIds,
      installingToolIds,
      retestingFindingIds,
      startScan,
      startInstallTool,
      startRetestFinding,
      openLogs,
    }),
    [
      scanningAssetIds,
      installingToolIds,
      retestingFindingIds,
      startScan,
      startInstallTool,
      startRetestFinding,
      openLogs,
    ]
  );

  return (
    <ActivityContext.Provider value={ctxValue}>
      {children}

      {/* Minimalist floating Apple Glass progress pill (persists across all tabs) */}
      <AnimatePresence>
        {(isBusy || logs.length > 0) && (
          <motion.div
            initial={{ opacity: 0, y: 16, scale: 0.96, filter: "blur(6px)" }}
            animate={{ opacity: 1, y: 0, scale: 1, filter: "blur(0px)" }}
            exit={{ opacity: 0, y: 14, scale: 0.96, filter: "blur(4px)" }}
            transition={{ type: "spring", bounce: 0, duration: 0.3 }}
            className="apple-glass-popover fixed bottom-4 right-5 z-40 rounded-2xl px-3.5 py-2.5 w-80"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 min-w-0">
                {isBusy ? (
                  <Loader2 className="h-3.5 w-3.5 text-blue-500 animate-spin shrink-0" />
                ) : (
                  <Terminal className="h-3.5 w-3.5 text-neutral-500 shrink-0" />
                )}
                <span className="text-[12px] font-medium text-neutral-800 dark:text-neutral-100 truncate">
                  {isBusy ? statusLabel || t("activity.processing") : t("activity.lastDone")}
                </span>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {scanningAssetIds.size > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      for (const id of scanningAssetIds) {
                        api.cancelScan(id);
                      }
                      appendLog(t("activity.cancelLog"));
                    }}
                    className="apple-pressable text-[11px] font-semibold text-rose-600 dark:text-rose-400 hover:underline"
                  >
                    {t("activity.cancel")}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setDrawerOpen(true)}
                  className="apple-pressable text-[11px] font-semibold text-blue-600 dark:text-blue-400 hover:underline"
                >
                  {t("activity.viewLogs")}
                </button>
              </div>
            </div>

            {isBusy && (
              <div className="mt-2 h-1.5 w-full rounded-full bg-black/8 dark:bg-white/10 overflow-hidden">
                <motion.div
                  className="h-full rounded-full bg-blue-500"
                  initial={{ width: "5%" }}
                  animate={{ width: `${Math.max(8, progress)}%` }}
                  transition={{ type: "spring", bounce: 0, duration: 0.4 }}
                />
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>

      {/* Live Logs Drawer */}
      <AppleDrawer
        open={drawerOpen}
        onClose={() => setDrawerOpen(false)}
        title={t("activity.drawerTitle")}
        subtitle={t("activity.drawerSubtitle")}
      >
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-[12px] text-neutral-500">
              {logs.length} {t("activity.eventsRecorded")}
            </span>
            {logs.length > 0 && (
              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={async () => {
                    const text = logs
                      .map((l) => `[${l.time}] ${l.message}`)
                      .join("\n");
                    try {
                      await navigator.clipboard.writeText(text);
                      setCopiedLogs(true);
                      notify({
                        kind: "success",
                        title: t("activity.copiedTitle"),
                        description: `${logs.length} ${t("activity.copiedDesc")}`,
                      });
                      if (copiedTimerRef.current !== null) {
                        window.clearTimeout(copiedTimerRef.current);
                      }
                      copiedTimerRef.current = window.setTimeout(() => setCopiedLogs(false), 1800);
                    } catch {
                      notify({
                        kind: "error",
                        title: t("activity.copyErrorTitle"),
                        description: t("activity.copyErrorDesc"),
                      });
                    }
                  }}
                  className="apple-pressable text-[12px] text-neutral-500 hover:text-blue-500 flex items-center gap-1"
                >
                  {copiedLogs ? (
                    <>
                      <Check className="h-3.5 w-3.5 text-emerald-500" />
                      <span className="text-emerald-600 dark:text-emerald-400">{t("activity.copied")}</span>
                    </>
                  ) : (
                    <>
                      <Copy className="h-3.5 w-3.5" />
                      {t("activity.copyAll")}
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => setLogs([])}
                  className="apple-pressable text-[12px] text-neutral-500 hover:text-rose-500 flex items-center gap-1"
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  {t("activity.clear")}
                </button>
              </div>
            )}
          </div>

          <div className="rounded-2xl bg-neutral-950 text-neutral-200 p-3.5 font-mono text-[11px] space-y-1.5 max-h-[70vh] overflow-y-auto select-text">
            {logs.length === 0 ? (
              <div className="text-neutral-500">{t("activity.noLogs")}</div>
            ) : (
              logs.map((l) => (
                <div key={l.id} className="leading-relaxed break-words">
                  <span className="text-neutral-500 mr-2">[{l.time}]</span>
                  <span>{l.message}</span>
                </div>
              ))
            )}
          </div>
        </div>
      </AppleDrawer>
    </ActivityContext.Provider>
  );
}
