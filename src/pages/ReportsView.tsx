import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  CheckSquare,
  Copy,
  Download,
  Eye,
  FileCode2,
  FileText,
  FolderGit2,
  Plus,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { useAppleToast } from "../components/apple/AppleToast";
import { useI18n } from "../lib/i18n";
import { AppleSelect } from "../components/apple/AppleSelect";
import { AppleContextMenu } from "../components/apple/AppleContextMenu";
import { api } from "../lib/api";
import type { Asset, SavedReport } from "../types";

interface ReportsViewProps {
  assets: Asset[];
  initialPreviewReport?: SavedReport | null;
  onClearInitialPreview?: () => void;
}

export function ReportsView({
  assets,
  initialPreviewReport,
  onClearInitialPreview,
}: ReportsViewProps) {
  const { notify } = useAppleToast();
  const { lang, t } = useI18n();
  const [reports, setReports] = useState<SavedReport[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [assetFilter, setAssetFilter] = useState<string>("all");
  const [genFormat, setGenFormat] = useState<"html" | "md" | "sarif">("html");
  const [generating, setGenerating] = useState(false);
  const [preview, setPreview] = useState<SavedReport | null>(
    initialPreviewReport ?? null
  );
  const [ctxMenu, setCtxMenu] = useState<{
    open: boolean;
    x: number;
    y: number;
    targetIds: string[];
    singleReport?: SavedReport;
  }>({ open: false, x: 0, y: 0, targetIds: [] });

  const loadReports = useCallback(async () => {
    try {
      const list = await api.listReports();
      setReports(list);
      const validIds = new Set(list.map((r) => r.id));
      setSelectedIds((prev) => new Set(Array.from(prev).filter((id) => validIds.has(id))));
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao carregar relatórios",
        description: String(err),
      });
    }
  }, [notify]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  useEffect(() => {
    if (initialPreviewReport) {
      setPreview(initialPreviewReport);
      onClearInitialPreview?.();
    }
  }, [initialPreviewReport, onClearInitialPreview]);

  useEffect(() => {
    if (!preview) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setPreview(null);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [preview]);

  const handleGenerate = async () => {
    setGenerating(true);
    try {
      const saved = await api.generateAndSaveReport(
        genFormat,
        assetFilter === "all" ? undefined : assetFilter
      );
      await loadReports();
      setPreview(saved);
      notify({
        kind: "success",
        title: "Relatório gerado",
        description: `${saved.title} salvo na área de Relatórios.`,
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao gerar relatório",
        description: String(err),
      });
    } finally {
      setGenerating(false);
    }
  };

  const handleDownload = async (report: SavedReport) => {
    try {
      const savedPath = await api.downloadReportAs(report.id);
      if (!savedPath) return;
      notify({
        kind: "success",
        title: "Relatório salvo!",
        description: savedPath,
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Falha ao salvar arquivo",
        description: String(err),
      });
    }
  };

  const toggleSelect = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleAll = () => {
    if (selectedIds.size === reports.length) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(reports.map((r) => r.id)));
    }
  };

  const handleDeleteSelected = async (idsOverride?: string[]) => {
    const ids = idsOverride ?? Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      const count = await api.deleteReports(ids);
      setSelectedIds(new Set());
      await loadReports();
      notify({
        kind: "info",
        title: "Relatórios removidos",
        description: `${count} relatório(s) excluído(s).`,
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao excluir",
        description: String(err),
      });
    }
  };

  const copyContent = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      notify({
        kind: "success",
        title: "Conteúdo copiado",
        description: "Relatório copiado para a área de transferência.",
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Falha ao copiar",
        description: String(err),
      });
    }
  };

  const formatBadge = (fmt: string) => {
    if (fmt === "html")
      return "bg-blue-500/15 text-blue-600 dark:text-blue-400";
    if (fmt === "sarif")
      return "bg-indigo-500/15 text-indigo-600 dark:text-indigo-400";
    return "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
            {t("reports.title")}
          </h1>
          <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
            {t("reports.subtitle")}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <AppleSelect
            value={assetFilter}
            onChange={setAssetFilter}
            options={[
              { value: "all", label: t("reports.filter.allAssets"), icon: <FolderGit2 className="h-3.5 w-3.5 text-neutral-400" /> },
              ...assets.map((a) => ({
                value: a.id,
                label: a.name,
                icon: <FolderGit2 className="h-3.5 w-3.5 text-blue-500" />,
              })),
            ]}
          />

          <AppleSelect
            value={genFormat}
            onChange={(v) => setGenFormat(v as "html" | "md" | "sarif")}
            options={[
              { value: "html", label: t("reports.format.htmlOption"), icon: <FileText className="h-3.5 w-3.5 text-blue-500" /> },
              { value: "md", label: "Markdown (.md)", icon: <FileText className="h-3.5 w-3.5 text-emerald-500" /> },
              { value: "sarif", label: "SARIF (.sarif.json)", icon: <FileCode2 className="h-3.5 w-3.5 text-indigo-500" /> },
            ]}
          />

          <button
            type="button"
            disabled={generating}
            onClick={handleGenerate}
            className="apple-pressable px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5 disabled:opacity-60"
          >
            <Plus className="h-3.5 w-3.5" />
            {generating ? t("reports.generating") : t("reports.generate")}
          </button>
        </div>
      </div>

      <div className="apple-card rounded-2xl overflow-hidden">
        {reports.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-2">
            <FileText className="h-9 w-9 mx-auto text-blue-500 opacity-80" />
            <p className="text-[14px] font-medium text-neutral-700 dark:text-neutral-200">
              {t("reports.emptyTitle")}
            </p>
            <p className="text-[12px] text-neutral-500">
              {t("reports.emptySubtitle")}
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-black/7 dark:border-white/8 text-[11px] font-semibold uppercase tracking-wider text-neutral-500 dark:text-neutral-400">
                  <th className="py-3 px-4 w-10">
                    <button
                      type="button"
                      onClick={toggleAll}
                      className="text-neutral-400 hover:text-blue-500 flex items-center"
                      title={t("reports.selectAll")}
                    >
                      {selectedIds.size === reports.length &&
                      reports.length > 0 ? (
                        <CheckSquare className="h-4 w-4 text-blue-500" />
                      ) : (
                        <Square className="h-4 w-4" />
                      )}
                    </button>
                  </th>
                  <th className="py-3 px-4">{t("reports.col.report")}</th>
                  <th className="py-3 px-4">{t("reports.col.asset")}</th>
                  <th className="py-3 px-4">{t("reports.col.format")}</th>
                  <th className="py-3 px-4">{t("reports.col.summary")}</th>
                  <th className="py-3 px-4 text-right">{t("reports.col.actions")}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-black/6 dark:divide-white/6 text-[13px]">
                {reports.map((r) => {
                  const checked = selectedIds.has(r.id);
                  return (
                    <tr
                      key={r.id}
                      onContextMenu={(e) => {
                        e.preventDefault();
                        const ids = selectedIds.has(r.id)
                          ? Array.from(selectedIds)
                          : [r.id];
                        setCtxMenu({
                          open: true,
                          x: e.clientX,
                          y: e.clientY,
                          targetIds: ids,
                          singleReport: ids.length === 1 ? r : undefined,
                        });
                      }}
                      className={`hover:bg-black/[0.02] dark:hover:bg-white/[0.02] ${
                        checked ? "bg-blue-500/[0.05]" : ""
                      }`}
                    >
                      <td className="py-3.5 px-4">
                        <button
                          type="button"
                          onClick={() => toggleSelect(r.id)}
                          className="text-neutral-400 hover:text-blue-500 flex items-center"
                        >
                          {checked ? (
                            <CheckSquare className="h-4 w-4 text-blue-500" />
                          ) : (
                            <Square className="h-4 w-4" />
                          )}
                        </button>
                      </td>
                      <td className="py-3.5 px-4 font-medium text-neutral-900 dark:text-neutral-100">
                        <div>{r.title}</div>
                        <div className="text-[11px] text-neutral-400 font-mono">
                          {new Date(r.created_at).toLocaleString(lang)}
                        </div>
                      </td>
                      <td className="py-3.5 px-4">
                        <span className="px-2 py-0.5 rounded-md bg-black/[0.04] dark:bg-white/[0.06] text-[12px] font-medium">
                          {r.asset_name}
                        </span>
                      </td>
                      <td className="py-3.5 px-4">
                        <span
                          className={`px-2.5 py-0.5 rounded-full text-[11px] font-bold uppercase ${formatBadge(
                            r.format
                          )}`}
                        >
                          {r.format}
                        </span>
                      </td>
                      <td className="py-3.5 px-4 text-[12px] text-neutral-500">
                        {r.findings_count} {t("reports.summary.findings")} • {r.routes_count} {t("reports.summary.routes")}
                      </td>
                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setPreview(r)}
                          className="apple-pressable inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium hover:bg-black/5 dark:hover:bg-white/8 mr-1"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          {t("reports.action.view")}
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownload(r)}
                          className="apple-pressable inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-500/10"
                        >
                          <Download className="h-3.5 w-3.5" />
                          {t("reports.action.download")}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Centered Report Modal Viewer */}
      <AnimatePresence>
        {preview && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.18 }}
              onClick={() => setPreview(null)}
              className="absolute inset-0 bg-black/45 backdrop-blur-sm"
            />

            <motion.div
              role="dialog"
              aria-modal="true"
              aria-label={preview.title}
              initial={{ opacity: 0, scale: 0.96, y: 10 }}
              animate={{ opacity: 1, scale: 1, y: 0 }}
              exit={{ opacity: 0, scale: 0.96, y: 8 }}
              transition={{ type: "spring", bounce: 0, duration: 0.3 }}
              className="apple-glass-modal relative z-10 w-[92vw] max-w-5xl h-[85vh] rounded-3xl flex flex-col overflow-hidden shadow-2xl"
            >
              <div className="px-6 py-4 border-b border-black/8 dark:border-white/10 flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5 min-w-0">
                  <FileCode2 className="h-5 w-5 text-blue-500 shrink-0" />
                  <div className="min-w-0">
                    <h3 className="apple-title text-base font-semibold truncate">
                      {preview.title}
                    </h3>
                    <p className="text-[11px] text-neutral-500">
                      {preview.asset_name} • {preview.findings_count} {t("reports.summary.findings")} •{" "}
                      {preview.routes_count} {t("reports.summary.routes")}
                    </p>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => copyContent(preview.content)}
                    className="apple-card apple-pressable px-3 py-1.5 rounded-xl text-[12px] font-medium flex items-center gap-1.5"
                  >
                    <Copy className="h-3.5 w-3.5" />
                    {t("reports.action.copy")}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownload(preview)}
                    className="apple-pressable px-3 py-1.5 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5"
                  >
                    <Download className="h-3.5 w-3.5" />
                    {t("reports.action.saveFile")}
                  </button>
                  <button
                    type="button"
                    onClick={() => setPreview(null)}
                    className="apple-pressable px-2.5 py-1.5 rounded-xl bg-black/5 dark:bg-white/10 hover:bg-black/10 dark:hover:bg-white/15 text-[12px] font-medium flex items-center gap-1"
                    title={t("reports.action.closeViewer")}
                  >
                    <X className="h-4 w-4" />
                    {t("reports.action.close")}
                  </button>
                </div>
              </div>

              <div className="flex-1 min-h-0 p-4 bg-black/[0.03] dark:bg-black/30">
                {preview.format === "html" ? (
                  <iframe
                    title={preview.title}
                    srcDoc={preview.content}
                    sandbox=""
                    referrerPolicy="no-referrer"
                    className="w-full h-full rounded-2xl bg-white border border-black/10"
                  />
                ) : (
                  <pre className="w-full h-full overflow-auto rounded-2xl bg-neutral-950 text-neutral-100 p-5 font-mono text-[12px] leading-relaxed whitespace-pre-wrap break-words select-text">
                    {preview.content}
                  </pre>
                )}
              </div>
            </motion.div>
          </div>
        )}
      </AnimatePresence>

      <AppleContextMenu
        open={ctxMenu.open}
        x={ctxMenu.x}
        y={ctxMenu.y}
        header={
          ctxMenu.targetIds.length > 1
            ? `${ctxMenu.targetIds.length} ${t("reports.ctx.selectedSuffix")}`
            : t("reports.ctx.header")
        }
        onClose={() => setCtxMenu((prev) => ({ ...prev, open: false }))}
        items={[
          ...(ctxMenu.singleReport
            ? [
                {
                  id: "view",
                  label: t("reports.action.view"),
                  icon: <Eye className="h-3.5 w-3.5 text-blue-500" />,
                  onSelect: () => setPreview(ctxMenu.singleReport!),
                },
                {
                  id: "download",
                  label: t("reports.ctx.save"),
                  icon: <Download className="h-3.5 w-3.5 text-emerald-500" />,
                  onSelect: () => handleDownload(ctxMenu.singleReport!),
                },
                {
                  id: "copy",
                  label: t("reports.ctx.copyContent"),
                  icon: <Copy className="h-3.5 w-3.5 text-indigo-500" />,
                  onSelect: () => copyContent(ctxMenu.singleReport!.content),
                },
              ]
            : []),
          {
            id: "delete",
            label: ctxMenu.targetIds.length > 1 ? t("reports.ctx.deleteSelected") : t("reports.ctx.delete"),
            icon: <Trash2 className="h-3.5 w-3.5" />,
            danger: true,
            onSelect: () => handleDeleteSelected(ctxMenu.targetIds),
          },
        ]}
      />
    </div>
  );
}
