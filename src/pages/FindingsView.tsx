import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  Ban,
  Bug,
  CheckCircle2,
  CheckSquare,
  ChevronDown,
  Clock,
  Download,
  Eye,
  FileCode2,
  FolderGit2,
  Info,
  RotateCw,
  Search,
  ShieldAlert,
  Square,
  Trash2,
} from "lucide-react";
import type { Asset, DashboardStats, Evidence, Finding, Severity } from "../types";
import { AppleDropdown } from "../components/apple/AppleDropdown";
import { AppleDrawer } from "../components/apple/AppleDrawer";
import { AppleSelect } from "../components/apple/AppleSelect";
import { AppleContextMenu } from "../components/apple/AppleContextMenu";
import { useAppleToast } from "../components/apple/AppleToast";
import { useI18n } from "../lib/i18n";
import { useTroiaActivity } from "../components/apple/ActivityContext";
import { api } from "../lib/api";

interface FindingsViewProps {
  stats: DashboardStats;
  assets: Asset[];
  findings: Finding[];
  onRefresh: () => void;
  onGoAssets: () => void;
}

const SEV_BADGE: Record<Severity, string> = {
  critical: "bg-rose-500 text-white",
  high: "bg-rose-500/15 text-rose-600 dark:text-rose-400 border border-rose-500/25",
  medium: "bg-amber-500/15 text-amber-700 dark:text-amber-400 border border-amber-500/25",
  low: "bg-blue-500/15 text-blue-600 dark:text-blue-400 border border-blue-500/25",
  info: "bg-neutral-500/15 text-neutral-600 dark:text-neutral-400",
};

const STATUS_BADGE: Record<string, string> = {
  pending: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  confirmed: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
  fixed: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
  false_positive: "bg-neutral-500/15 text-neutral-500",
  accepted_risk: "bg-indigo-500/15 text-indigo-600 dark:text-indigo-400",
};

export function FindingsView({
  stats,
  assets,
  findings,
  onRefresh,
  onGoAssets,
}: FindingsViewProps) {
  const { notify } = useAppleToast();
  const { t } = useI18n();
  const { retestingFindingIds, startRetestFinding } = useTroiaActivity();
  const [sevFilter, setSevFilter] = useState<string>("all");
  const [assetFilter, setAssetFilter] = useState<string>("all");
  const [search, setSearch] = useState("");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const selected = useMemo(
    () => findings.find((f) => f.id === selectedId) ?? null,
    [findings, selectedId]
  );
  const [evidences, setEvidences] = useState<Evidence[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [ctxMenu, setCtxMenu] = useState<{
    open: boolean;
    x: number;
    y: number;
    targetIds: string[];
    singleFinding?: Finding;
  }>({ open: false, x: 0, y: 0, targetIds: [] });

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (sevFilter !== "all" && f.severity !== sevFilter) return false;
      if (assetFilter !== "all" && f.asset_id !== assetFilter) return false;
      if (search.trim()) {
        const q = search.toLowerCase();
        return (
          f.title.toLowerCase().includes(q) ||
          f.description.toLowerCase().includes(q) ||
          f.target.toLowerCase().includes(q) ||
          f.asset_name.toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [findings, sevFilter, assetFilter, search]);

  useEffect(() => {
    const visible = new Set(filtered.map((f) => f.id));
    setSelectedIds((prev) => {
      if (prev.size === 0) return prev;
      const next = new Set(Array.from(prev).filter((id) => visible.has(id)));
      return next.size === prev.size ? prev : next;
    });
  }, [filtered]);

  useEffect(() => {
    if (!selectedId) {
      setEvidences([]);
      return;
    }
    let cancelled = false;
    setEvidences([]);
    api
      .listEvidence(selectedId)
      .then((ev) => {
        if (!cancelled) setEvidences(ev);
      })
      .catch((err) => {
        if (!cancelled) {
          setEvidences([]);
          notify({
            kind: "error",
            title: "Erro ao carregar evidências",
            description: String(err),
          });
        }
      });
    return () => {
      cancelled = true;
    };
  }, [selectedId, notify]);

  const formattedEvidences = useMemo(
    () =>
      evidences.map((ev) => {
        let formatted = ev.payload_json;
        try {
          formatted = JSON.stringify(JSON.parse(ev.payload_json), null, 2);
        } catch {
          // keep raw
        }
        return { ...ev, formatted };
      }),
    [evidences]
  );

  const openDetail = (f: Finding) => {
    setSelectedId(f.id);
  };

  const changeStatus = async (id: string, status: string) => {
    try {
      await api.updateFindingStatus(id, status);
      notify({
        kind: "success",
        title: "Status atualizado",
        description: `Achado marcado como "${status}".`,
      });
      onRefresh();
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao atualizar status",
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

  const allFilteredSelected =
    filtered.length > 0 && filtered.every((f) => selectedIds.has(f.id));

  const toggleAllFiltered = () => {
    if (allFilteredSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(filtered.map((f) => f.id)));
    }
  };

  const batchUpdateStatus = async (status: string, idsOverride?: string[]) => {
    const ids = idsOverride ?? Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      await Promise.all(ids.map((id) => api.updateFindingStatus(id, status)));
      notify({
        kind: "success",
        title: "Status atualizado",
        description: `${ids.length} achado(s) marcado(s) como "${status}".`,
      });
      setSelectedIds(new Set());
      onRefresh();
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro na atualização em lote",
        description: String(err),
      });
    }
  };

  const batchDelete = async (idsOverride?: string[]) => {
    const ids = idsOverride ?? Array.from(selectedIds);
    if (ids.length === 0) return;
    try {
      const count = await api.deleteFindings(ids);
      notify({
        kind: "info",
        title: "Achados removidos",
        description: `${count} achado(s) excluído(s).`,
      });
      setSelectedIds(new Set());
      onRefresh();
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao excluir achados",
        description: String(err),
      });
    }
  };

  const explainImpact = (f: Finding): { impact: string; verify: string } => {
    const t = f.title.toLowerCase();
    const c = f.category.toLowerCase();
    if (t.includes("supabase") || t.includes("rls") || t.includes("firebase") || c.includes("database")) {
      return {
        impact: "Qualquer pessoa com a chave pública do frontend pode consultar, listar ou até modificar registros diretamente via API do banco sem passar pelo login.",
        verify: "Vá em Pentest Lab -> 'Banco, RLS & GraphQL' ou clique em Retest após ativar RLS / Security Rules.",
      };
    }
    if (t.includes("idor") || t.includes("bola")) {
      return {
        impact: "Um usuário logado consegue acessar dados privados de outros usuários apenas trocando o identificador na URL/requisição.",
        verify: "Use Importar .HAR com Usuário B ou Pentest Lab -> 'Auth Bypass & Rotas' para confirmar HTTP 403/404.",
      };
    }
    if (t.includes("unauthenticated") || t.includes("server action") || t.includes("graphql")) {
      return {
        impact: "Visitantes sem login podem chamar este endpoint diretamente e extrair dados internos ou disparar ações do servidor.",
        verify: "Teste em Pentest Lab -> 'Auth Bypass & Rotas' para confirmar bloqueio HTTP 401/403.",
      };
    }
    if (t.includes("secret") || t.includes("key") || t.includes("env") || t.includes("sourcemap") || c.includes("secret")) {
      return {
        impact: "Chaves de API, credenciais ou código-fonte completo podem ser extraídos do navegador/repositório e usados para acessar serviços internos.",
        verify: "Rotacione/revogue a chave, remova a exposição pública e clique em Retest.",
      };
    }
    if (t.includes("cors") || t.includes("x-frame-options") || t.includes("csp") || t.includes("hsts")) {
      return {
        impact: "Sem essas defesas, origens externas podem tentar ler respostas autenticadas (CORS) ou embutir seu site em iframes ocultos (Clickjacking).",
        verify: "Use Pentest Lab -> 'Storage, Upload & CORS' ou 'Headers & Rate Limit' para validar os cabeçalhos.",
      };
    }
    return {
      impact: "Esta exposição facilita o mapeamento da superfície de ataque, enumeração de rotas/serviços ou encadeamento de falhas.",
      verify: "Aplique a correção acima e rode o Retest ou o Pentest Lab para confirmar a defesa.",
    };
  };

  const handleExport = async (format: "markdown" | "html" | "sarif") => {
    try {
      const savedPath = await api.exportReportFile(format);
      notify({
        kind: "success",
        title: "Relatório exportado!",
        description: `Salvo em: ${savedPath}`,
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao exportar",
        description: String(err),
      });
    }
  };

  const cards = [
    { label: "Total findings", value: stats.total_findings, icon: <Bug className="h-4 w-4 text-neutral-600 dark:text-neutral-300" /> },
    { label: "Pending", value: stats.pending, icon: <Clock className="h-4 w-4 text-amber-500" /> },
    { label: "Critical", value: stats.critical, icon: <ShieldAlert className="h-4 w-4 text-rose-500" /> },
    { label: "High", value: stats.high, icon: <AlertTriangle className="h-4 w-4 text-rose-400" /> },
    { label: "Medium", value: stats.medium, icon: <AlertTriangle className="h-4 w-4 text-amber-500" /> },
    { label: "Low", value: stats.low, icon: <Info className="h-4 w-4 text-blue-500" /> },
  ];

  return (
    <div className="space-y-5">
      <div>
        <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
          {t("findings.title")}
        </h1>
        <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
          {t("findings.subtitle")}
        </p>
      </div>

      {/* 6 Summary Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
        {cards.map((c) => (
          <div key={c.label} className="apple-card rounded-2xl p-4">
            <div className="text-[12px] font-medium text-neutral-500 dark:text-neutral-400">
              {c.label}
            </div>
            <div className="mt-2 flex items-center gap-2">
              {c.icon}
              <span className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
                {c.value}
              </span>
            </div>
          </div>
        ))}
      </div>

      {/* Filter & Actions Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="h-3.5 w-3.5 text-neutral-400 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Buscar achados, URLs, tabelas..."
              className="apple-card pl-8 pr-3 py-1.5 rounded-xl text-[13px] w-64 outline-none focus:ring-2 focus:ring-blue-500/40"
            />
          </div>

          <div className="apple-card p-1 rounded-xl flex items-center gap-0.5">
            {["all", "critical", "high", "medium", "low", "info"].map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSevFilter(sev)}
                className={`apple-pressable px-2.5 py-1 rounded-lg text-[12px] font-medium capitalize transition-colors ${
                  sevFilter === sev
                    ? "bg-blue-500 text-white shadow-xs"
                    : "text-neutral-600 dark:text-neutral-300 hover:bg-black/5 dark:hover:bg-white/8"
                }`}
              >
                {sev}
              </button>
            ))}
          </div>
          <AppleSelect
            value={assetFilter}
            onChange={setAssetFilter}
            options={[
              { value: "all", label: "Todos os Assets", icon: <FolderGit2 className="h-3.5 w-3.5 text-neutral-400" /> },
              ...assets.map((a) => ({
                value: a.id,
                label: a.name,
                icon: <FolderGit2 className="h-3.5 w-3.5 text-blue-500" />,
              })),
            ]}
          />
        </div>

        <AppleDropdown
          align="right"
          trigger={
            <button
              type="button"
              className="apple-card apple-pressable px-3.5 py-1.5 rounded-xl text-[13px] font-medium flex items-center gap-2"
            >
              <Download className="h-3.5 w-3.5" />
              <span>Export</span>
              <ChevronDown className="h-3.5 w-3.5 opacity-60" />
            </button>
          }
          items={[
            {
              id: "md",
              label: "Exportar Markdown (.md)",
              onSelect: () => handleExport("markdown"),
            },
            {
              id: "pdf",
              label: "Exportar HTML / PDF",
              onSelect: () => handleExport("html"),
            },
            {
              id: "sarif",
              label: "Exportar SARIF (.sarif.json)",
              onSelect: () => handleExport("sarif"),
            },
          ]}
        />
      </div>

      {/* Findings Table */}
      <div className="apple-card rounded-2xl overflow-hidden min-h-[calc(100vh-20.5rem)] flex flex-col">
        {filtered.length === 0 ? (
          <div className="py-16 px-6 text-center">
            <div className="mx-auto h-12 w-12 rounded-2xl bg-blue-500/10 text-blue-500 flex items-center justify-center mb-3">
              <ShieldAlert className="h-6 w-6" />
            </div>
            {findings.length > 0 ? (
              <>
                <h3 className="apple-title text-base font-semibold text-neutral-900 dark:text-neutral-100">
                  Nenhum achado corresponde aos filtros
                </h3>
                <p className="text-[13px] text-neutral-500 dark:text-neutral-400 max-w-md mx-auto mt-1">
                  Ajuste a busca, severidade ou filtro de asset para visualizar outros registros.
                </p>
                <button
                  type="button"
                  onClick={() => {
                    setSevFilter("all");
                    setAssetFilter("all");
                    setSearch("");
                  }}
                  className="apple-pressable mt-4 px-4 py-2 rounded-xl bg-black/6 dark:bg-white/10 text-[13px] font-medium"
                >
                  Limpar filtros
                </button>
              </>
            ) : (
              <>
                <h3 className="apple-title text-base font-semibold text-neutral-900 dark:text-neutral-100">
                  Nenhum achado registrado ainda
                </h3>
                <p className="text-[13px] text-neutral-500 dark:text-neutral-400 max-w-md mx-auto mt-1">
                  Cadastre seu primeiro app ou site em <strong>Assets</strong> para rodar as auditorias de banco exposto, segredos e APIs.
                </p>
                <button
                  type="button"
                  onClick={onGoAssets}
                  className="apple-pressable mt-4 px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[13px] font-medium"
                >
                  Cadastrar primeiro Asset
                </button>
              </>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-black/7 dark:border-white/8 text-[12px] text-neutral-500 dark:text-neutral-400">
                  <th className="py-3 px-4 w-10">
                    <button
                      type="button"
                      onClick={toggleAllFiltered}
                      className="text-neutral-400 hover:text-blue-500 flex items-center"
                      title="Selecionar todos"
                    >
                      {allFilteredSelected ? (
                        <CheckSquare className="h-4 w-4 text-blue-500" />
                      ) : (
                        <Square className="h-4 w-4" />
                      )}
                    </button>
                  </th>
                  <th className="py-3 px-4 font-medium">Severity</th>
                  <th className="py-3 px-4 font-medium">Vulnerability</th>
                  <th className="py-3 px-4 font-medium">Asset</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium">Tool</th>
                  <th className="py-3 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-black/6 dark:divide-white/6 text-[13px]">
                {filtered.map((f) => (
                  <tr
                    key={f.id}
                    onContextMenu={(e) => {
                      e.preventDefault();
                      const ids = selectedIds.has(f.id)
                        ? Array.from(selectedIds)
                        : [f.id];
                      setCtxMenu({
                        open: true,
                        x: e.clientX,
                        y: e.clientY,
                        targetIds: ids,
                        singleFinding: ids.length === 1 ? f : undefined,
                      });
                    }}
                    className={`hover:bg-black/[0.02] dark:hover:bg-white/[0.02] transition-colors ${
                      selectedIds.has(f.id) ? "bg-blue-500/[0.05]" : ""
                    }`}
                  >
                    <td className="py-3.5 px-4 align-top">
                      <button
                        type="button"
                        onClick={() => toggleSelect(f.id)}
                        className="text-neutral-400 hover:text-blue-500 flex items-center mt-0.5"
                      >
                        {selectedIds.has(f.id) ? (
                          <CheckSquare className="h-4 w-4 text-blue-500" />
                        ) : (
                          <Square className="h-4 w-4" />
                        )}
                      </button>
                    </td>
                    <td className="py-3.5 px-4 align-top">
                      <span
                        className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-[11px] font-semibold capitalize ${
                          SEV_BADGE[f.severity] ?? SEV_BADGE.info
                        }`}
                      >
                        {f.severity}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 max-w-md">
                      <button
                        type="button"
                        onClick={() => openDetail(f)}
                        className="text-left font-semibold text-neutral-900 dark:text-neutral-100 hover:text-blue-600 dark:hover:text-blue-400"
                      >
                        {f.title}
                      </button>
                      <p className="text-[12px] text-neutral-500 dark:text-neutral-400 line-clamp-1 mt-0.5">
                        {f.description}
                      </p>
                      <span className="inline-block mt-1 text-[11px] px-2 py-0.5 rounded-md bg-black/5 dark:bg-white/8 text-neutral-600 dark:text-neutral-300">
                        Evidence: {f.evidence_count}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 align-top">
                      <span
                        title={f.target}
                        className="media-sensitive inline-block max-w-[260px] truncate text-[12px] px-2.5 py-1 rounded-lg bg-black/5 dark:bg-white/8 font-mono text-neutral-700 dark:text-neutral-300"
                      >
                        {f.target}
                      </span>
                    </td>
                    <td className="py-3.5 px-4 align-top whitespace-nowrap">
                      <AppleDropdown
                        align="left"
                        trigger={
                          <span
                            className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-full text-[11px] font-semibold capitalize whitespace-nowrap ${
                              STATUS_BADGE[f.status] ?? STATUS_BADGE.pending
                            }`}
                          >
                            {f.status.replace("_", " ")}
                            <ChevronDown className="h-3 w-3 opacity-70 shrink-0" />
                          </span>
                        }
                        items={[
                          { id: "confirmed", label: "Confirmar", onSelect: () => changeStatus(f.id, "confirmed") },
                          { id: "fixed", label: "Marcar como Corrigido", onSelect: () => changeStatus(f.id, "fixed") },
                          { id: "false_positive", label: "Falso Positivo", onSelect: () => changeStatus(f.id, "false_positive") },
                        ]}
                      />
                    </td>
                    <td className="py-3.5 px-4 align-top text-[12px] text-neutral-500 dark:text-neutral-400">
                      {f.tool}
                    </td>
                    <td className="py-3.5 px-4 align-top text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => openDetail(f)}
                        className="apple-pressable inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium hover:bg-black/5 dark:hover:bg-white/8 mr-1"
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Ver
                      </button>
                      <button
                        type="button"
                        disabled={retestingFindingIds.has(f.id)}
                        onClick={() => startRetestFinding(f, onRefresh)}
                        className="apple-pressable inline-flex items-center gap-1 px-2.5 py-1 rounded-lg text-[12px] font-medium hover:bg-black/5 dark:hover:bg-white/8 disabled:opacity-60"
                      >
                        <RotateCw
                          className={`h-3.5 w-3.5 ${
                            retestingFindingIds.has(f.id) ? "animate-spin" : ""
                          }`}
                        />
                        {retestingFindingIds.has(f.id) ? "Testando..." : "Retest"}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Evidence & Remediation Drawer */}
      <AppleDrawer
        open={!!selected}
        onClose={() => setSelectedId(null)}
        title={selected?.title ?? ""}
        subtitle={selected?.target}
      >
        {selected && (
          <div className="space-y-5 text-[13px]">
            <div>
              <h4 className="font-semibold text-neutral-900 dark:text-neutral-100 mb-1">
                Descrição & Impacto
              </h4>
              <p className="text-neutral-600 dark:text-neutral-300 leading-relaxed">
                {selected.description}
              </p>
            </div>

            {selected.file_location && (
              <div className="apple-card rounded-xl p-3 flex items-center gap-2 font-mono text-[12px]">
                <FileCode2 className="h-4 w-4 text-blue-500 shrink-0" />
                <span className="media-sensitive">{selected.file_location}</span>
              </div>
            )}

            {selected.remediation && (
              <div>
                <h4 className="font-semibold text-neutral-900 dark:text-neutral-100 mb-1.5">
                  Como Corrigir
                </h4>
                <pre className="p-3.5 rounded-xl bg-neutral-950 text-emerald-300 text-[12px] whitespace-pre-wrap break-words font-mono leading-relaxed">
                  {selected.remediation}
                </pre>
              </div>
            )}

            <div>
              <h4 className="font-semibold text-neutral-900 dark:text-neutral-100 mb-2">
                Evidências ({evidences.length})
              </h4>
              {formattedEvidences.length === 0 ? (
                <p className="text-neutral-500">Nenhuma evidência bruta anexada.</p>
              ) : (
                <div className="space-y-2.5">
                  {formattedEvidences.map((ev) => (
                    <div key={ev.id} className="apple-card rounded-xl p-3.5">
                      <div className="font-medium text-neutral-800 dark:text-neutral-200 mb-1.5">
                        {ev.summary}
                      </div>
                      <pre className="media-sensitive text-[11px] font-mono text-neutral-600 dark:text-neutral-300 whitespace-pre-wrap break-all leading-relaxed bg-black/[0.03] dark:bg-white/[0.04] p-2.5 rounded-lg">
                        {ev.formatted}
                      </pre>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {(() => {
              const exp = explainImpact(selected);
              return (
                <div className="apple-card rounded-xl p-3.5 space-y-2 border border-amber-500/20 bg-amber-500/[0.04]">
                  <h4 className="font-semibold text-neutral-900 dark:text-neutral-100">
                    O que essa exposição permite &amp; Como testar
                  </h4>
                  <p className="text-[12px] text-neutral-600 dark:text-neutral-300 leading-relaxed">
                    <strong>Cenário de Risco:</strong> {exp.impact}
                  </p>
                  <p className="text-[12px] text-blue-600 dark:text-blue-400 leading-relaxed">
                    <strong>Como validar no Troia:</strong> {exp.verify}
                  </p>
                </div>
              );
            })()}
          </div>
        )}
      </AppleDrawer>

      <AppleContextMenu
        open={ctxMenu.open}
        x={ctxMenu.x}
        y={ctxMenu.y}
        header={
          ctxMenu.targetIds.length > 1
            ? `${ctxMenu.targetIds.length} achados selecionados`
            : "Ações do achado"
        }
        onClose={() => setCtxMenu((prev) => ({ ...prev, open: false }))}
        items={[
          ...(ctxMenu.singleFinding
            ? [
                {
                  id: "view",
                  label: "Ver detalhes",
                  icon: <Eye className="h-3.5 w-3.5 text-blue-500" />,
                  onSelect: () => openDetail(ctxMenu.singleFinding!),
                },
                {
                  id: "retest",
                  label: "Re-testar agora",
                  icon: <RotateCw className="h-3.5 w-3.5 text-indigo-500" />,
                  onSelect: () => startRetestFinding(ctxMenu.singleFinding!, onRefresh),
                },
              ]
            : []),
          {
            id: "confirm",
            label: "Confirmar",
            icon: <ShieldAlert className="h-3.5 w-3.5 text-rose-500" />,
            onSelect: () => batchUpdateStatus("confirmed", ctxMenu.targetIds),
          },
          {
            id: "fixed",
            label: "Marcar corrigido",
            icon: <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" />,
            onSelect: () => batchUpdateStatus("fixed", ctxMenu.targetIds),
          },
          {
            id: "fp",
            label: "Falso positivo",
            icon: <Ban className="h-3.5 w-3.5 text-neutral-500" />,
            onSelect: () => batchUpdateStatus("false_positive", ctxMenu.targetIds),
          },
          {
            id: "delete",
            label: ctxMenu.targetIds.length > 1 ? "Apagar selecionados" : "Apagar",
            icon: <Trash2 className="h-3.5 w-3.5" />,
            danger: true,
            onSelect: () => batchDelete(ctxMenu.targetIds),
          },
        ]}
      />
    </div>
  );
}
