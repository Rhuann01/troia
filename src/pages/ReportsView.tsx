import { useCallback, useEffect, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  CheckSquare,
  Copy,
  Download,
  Eye,
  FileCode2,
  FileText,
  Plus,
  Square,
  Trash2,
  X,
} from "lucide-react";
import { useAppleToast } from "../components/apple/AppleToast";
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
  const [reports, setReports] = useState<SavedReport[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [assetFilter, setAssetFilter] = useState<string>("all");
  const [genFormat, setGenFormat] = useState<"html" | "md" | "sarif">("html");
  const [generating, setGenerating] = useState(false);
  const [preview, setPreview] = useState<SavedReport | null>(
    initialPreviewReport ?? null
  );

  const loadReports = useCallback(async () => {
    try {
      const list = await api.listReports();
      setReports(list);
    } catch {
      // ignore outside Tauri
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  useEffect(() => {
    if (initialPreviewReport) {
      setPreview(initialPreviewReport);
      loadReports();
      onClearInitialPreview?.();
    }
  }, [initialPreviewReport, loadReports, onClearInitialPreview]);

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

  const handleDeleteSelected = async () => {
    if (selectedIds.size === 0) return;
    try {
      const count = await api.deleteReports(Array.from(selectedIds));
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
    await navigator.clipboard.writeText(text);
    notify({
      kind: "success",
      title: "Conteúdo copiado",
      description: "Relatório copiado para a área de transferência.",
    });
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
            Relatórios
          </h1>
          <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
            Visualize os 3 modelos (HTML, Markdown, SARIF) no app ou baixe escolhendo a pasta
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={assetFilter}
            onChange={(e) => setAssetFilter(e.target.value)}
            className="apple-card px-3 py-2 rounded-xl text-[12px] outline-none"
          >
            <option value="all">Todos os Assets (Geral)</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name}
              </option>
            ))}
          </select>

          <select
            value={genFormat}
            onChange={(e) =>
              setGenFormat(e.target.value as "html" | "md" | "sarif")
            }
            className="apple-card px-3 py-2 rounded-xl text-[12px] outline-none"
          >
            <option value="html">HTML (Visual + PDF)</option>
            <option value="md">Markdown (.md)</option>
            <option value="sarif">SARIF (.sarif.json)</option>
          </select>

          <button
            type="button"
            disabled={generating}
            onClick={handleGenerate}
            className="apple-pressable px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5 disabled:opacity-60"
          >
            <Plus className="h-3.5 w-3.5" />
            {generating ? "Gerando..." : "Gerar Relatório"}
          </button>
        </div>
      </div>

      {selectedIds.size > 0 && (
        <div className="apple-card rounded-2xl px-4 py-2.5 flex items-center justify-between gap-3 border border-blue-500/25">
          <span className="text-[12px] font-medium text-neutral-700 dark:text-neutral-200">
            {selectedIds.size} relatório(s) selecionado(s)
          </span>
          <button
            type="button"
            onClick={handleDeleteSelected}
            className="apple-pressable px-3 py-1.5 rounded-xl bg-rose-500/12 hover:bg-rose-500/20 text-rose-600 dark:text-rose-400 text-[12px] font-medium flex items-center gap-1.5"
          >
            <Trash2 className="h-3.5 w-3.5" />
            Apagar selecionados
          </button>
        </div>
      )}

      <div className="apple-card rounded-2xl overflow-hidden">
        {reports.length === 0 ? (
          <div className="py-16 px-6 text-center space-y-2">
            <FileText className="h-9 w-9 mx-auto text-blue-500 opacity-80" />
            <p className="text-[14px] font-medium text-neutral-700 dark:text-neutral-200">
              Nenhum relatório gerado ainda.
            </p>
            <p className="text-[12px] text-neutral-500">
              Clique em <strong>Gerar Relatório</strong> acima ou exporte direto pelo menu de um card em <strong>Assets</strong>.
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
                      title="Selecionar todos"
                    >
                      {selectedIds.size === reports.length &&
                      reports.length > 0 ? (
                        <CheckSquare className="h-4 w-4 text-blue-500" />
                      ) : (
                        <Square className="h-4 w-4" />
                      )}
                    </button>
                  </th>
                  <th className="py-3 px-4">Relatório</th>
                  <th className="py-3 px-4">Asset / App</th>
                  <th className="py-3 px-4">Formato</th>
                  <th className="py-3 px-4">Resumo</th>
                  <th className="py-3 px-4 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-black/6 dark:divide-white/6 text-[13px]">
                {reports.map((r) => {
                  const checked = selectedIds.has(r.id);
                  return (
                    <tr
                      key={r.id}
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
                          {new Date(r.created_at).toLocaleString("pt-BR")}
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
                        {r.findings_count} achado(s) • {r.routes_count} rota(s)
                      </td>
                      <td className="py-3.5 px-4 text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => setPreview(r)}
                          className="apple-pressable inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium hover:bg-black/5 dark:hover:bg-white/8 mr-1"
                        >
                          <Eye className="h-3.5 w-3.5" />
                          Visualizar
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDownload(r)}
                          className="apple-pressable inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium text-blue-600 dark:text-blue-400 hover:bg-blue-500/10"
                        >
                          <Download className="h-3.5 w-3.5" />
                          Baixar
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
                      {preview.asset_name} • {preview.findings_count} achado(s) •{" "}
                      {preview.routes_count} rota(s)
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
                    Copiar
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownload(preview)}
                    className="apple-pressable px-3 py-1.5 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Salvar arquivo...
                  </button>
                  <button
                    type="button"
                    onClick={() => setPreview(null)}
                    className="apple-pressable px-2.5 py-1.5 rounded-xl bg-black/5 dark:bg-white/10 hover:bg-black/10 dark:hover:bg-white/15 text-[12px] font-medium flex items-center gap-1"
                    title="Fechar visualizador"
                  >
                    <X className="h-4 w-4" />
                    Fechar
                  </button>
                </div>
              </div>

              <div className="flex-1 min-h-0 p-4 bg-black/[0.03] dark:bg-black/30">
                {preview.format === "html" ? (
                  <iframe
                    title={preview.title}
                    srcDoc={preview.content}
                    sandbox="allow-same-origin"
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
    </div>
  );
}
