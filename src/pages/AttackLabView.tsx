import { useState } from "react";
import {
  CheckCircle2,
  Crosshair,
  Database,
  GlobeLock,
  HardDrive,
  Lightbulb,
  Loader2,
  Play,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { useAppleToast } from "../components/apple/AppleToast";
import { api } from "../lib/api";
import type { Asset, PentestCheckResult } from "../types";

interface AttackLabViewProps {
  assets: Asset[];
}

const VECTORS = [
  {
    id: "auth_bypass",
    label: "Auth Bypass & Rotas",
    desc: "Testa rotas /api e /admin descobertas sem cookie/token para ver se vazam JSON.",
    icon: <GlobeLock className="h-4 w-4 text-rose-500" />,
  },
  {
    id: "storage_cors",
    label: "Storage, Upload & CORS",
    desc: "Verifica métodos OPTIONS/PUT/DELETE e reflexão CORS sem alterar arquivos.",
    icon: <HardDrive className="h-4 w-4 text-amber-500" />,
  },
  {
    id: "db_graphql",
    label: "Banco, RLS & GraphQL",
    desc: "Checa Introspection GraphQL e schemas REST/OpenAPI expostos sem login.",
    icon: <Database className="h-4 w-4 text-indigo-500" />,
  },
  {
    id: "headers_ratelimit",
    label: "Headers & Rate Limit",
    desc: "Envia 5 reqs leves para testar reação de 429/Rate-Limit, CSP e HSTS.",
    icon: <Zap className="h-4 w-4 text-blue-500" />,
  },
];

const IDEAS = [
  {
    title: "IDOR / BOLA entre Usuários (HAR Replay)",
    desc: "Exporte um .har no DevTools logado como Usuário A, configure o Usuário B no Asset e use Importar .HAR para checar se o Usuário B lê dados do A.",
  },
  {
    title: "Auditoria de TLS/SSL & Cifras",
    desc: "Use testssl.sh na aba Tools para validar certificados, TLS 1.0/1.1 obsoletos e cifras fracas no servidor de produção.",
  },
  {
    title: "Red-Teaming de IA / Prompt Injection",
    desc: "Se o app possui chat ou agente LLM, use o Promptfoo integrado para testar vazamento de system prompt e RAG.",
  },
  {
    title: "Interceptação com mitmproxy",
    desc: "Capture fluxos completos de checkout, upload e reset de senha via mitmdump e importe no Troia para retestar autorização.",
  },
];

export function AttackLabView({ assets }: AttackLabViewProps) {
  const { notify } = useAppleToast();
  const [selectedAssetId, setSelectedAssetId] = useState<string>(
    assets[0]?.id ?? ""
  );
  const [customPath, setCustomPath] = useState("");
  const [runningVector, setRunningVector] = useState<string | null>(null);
  const [results, setResults] = useState<PentestCheckResult[]>([]);

  const activeAssetId =
    assets.find((a) => a.id === selectedAssetId)?.id ?? assets[0]?.id ?? "";

  const runVector = async (vectorId: string) => {
    if (!activeAssetId) {
      notify({
        kind: "error",
        title: "Nenhum Asset selecionado",
        description: "Cadastre um asset com URL autorizada primeiro.",
      });
      return;
    }
    setRunningVector(vectorId);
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
        title: "Verificação concluída",
        description:
          vulns > 0
            ? `${vulns} ponto(s) de exposição observado(s) na reação do alvo.`
            : "Alvo reagiu dentro do esperado nos endpoints testados.",
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro no Pentest Lab",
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
            Pentest Lab
          </h1>
          <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
            Verificação ativa autorizada e não-destrutiva para observar como seus sites reagem
          </p>
        </div>

        <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-full bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 text-[11px] font-semibold">
          <ShieldCheck className="h-3.5 w-3.5" />
          Escopo travado na Whitelist do Asset
        </span>
      </div>

      {/* Target & Custom Path Bar */}
      <div className="apple-card rounded-2xl p-4 flex flex-wrap items-center gap-3">
        <div className="flex-1 min-w-[220px]">
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-neutral-400 mb-1">
            Alvo Autorizado
          </label>
          <select
            value={activeAssetId}
            onChange={(e) => setSelectedAssetId(e.target.value)}
            className="apple-card w-full px-3 py-2 rounded-xl text-[13px] outline-none"
          >
            {assets.length === 0 ? (
              <option value="">Nenhum asset cadastrado</option>
            ) : (
              assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.prod_url || a.local_url || "sem URL"})
                </option>
              ))
            )}
          </select>
        </div>

        <div className="flex-1 min-w-[220px]">
          <label className="block text-[11px] font-semibold uppercase tracking-wider text-neutral-400 mb-1">
            Rota / Endpoint Específico (opcional)
          </label>
          <input
            value={customPath}
            onChange={(e) => setCustomPath(e.target.value)}
            placeholder="Ex: /api/upload ou /api/users"
            className="apple-card w-full px-3 py-2 rounded-xl text-[13px] font-mono outline-none focus:ring-2 focus:ring-blue-500/40"
          />
        </div>
      </div>

      {/* Vector Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        {VECTORS.map((v) => {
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
                    {v.label}
                  </h3>
                </div>
                <p className="text-[12px] text-neutral-500 dark:text-neutral-400 leading-relaxed">
                  {v.desc}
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
                {busy ? "Testando..." : "Testar"}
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
            Reação Observada no Alvo ({results.length})
          </h2>
          <div className="space-y-3">
            {results.map((r, idx) => (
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

                <div className="text-[12px] font-mono text-blue-600 dark:text-blue-400 break-all">
                  {r.target_url}
                </div>

                <div className="text-[12px] text-neutral-700 dark:text-neutral-200">
                  <strong>Reação:</strong> {r.reaction_summary}
                </div>

                <div className="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] text-[12px] space-y-1">
                  <div>
                    <strong>O que essa exposição permite:</strong>{" "}
                    {r.impact_explanation}
                  </div>
                  <div className="text-emerald-700 dark:text-emerald-300">
                    <strong>Recomendação:</strong> {r.recommendation}
                  </div>
                </div>

                {r.headers_preview.length > 0 && (
                  <pre className="p-2.5 rounded-xl bg-neutral-950 text-neutral-300 font-mono text-[11px] overflow-x-auto">
                    {r.headers_preview.join("\n")}
                  </pre>
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Recommended Pentest Ideas */}
      <div className="apple-card rounded-2xl p-5 space-y-3">
        <div className="flex items-center gap-2">
          <Lightbulb className="h-4 w-4 text-amber-500" />
          <h3 className="apple-title text-sm font-semibold">
            Ideias &amp; Próximos Testes Profissionais
          </h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {IDEAS.map((idea) => (
            <div
              key={idea.title}
              className="p-3 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] space-y-1"
            >
              <div className="text-[12px] font-semibold text-neutral-900 dark:text-neutral-100">
                {idea.title}
              </div>
              <div className="text-[12px] text-neutral-500 dark:text-neutral-400 leading-relaxed">
                {idea.desc}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
