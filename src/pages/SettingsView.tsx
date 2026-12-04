import { useEffect, useState } from "react";
import { Bell, Copy, Cpu, Database, Send, Webhook } from "lucide-react";
import { useAppleToast } from "../components/apple/AppleToast";
import { api } from "../lib/api";
import type { McpInfo } from "../types";

const MCP_TOOLS = [
  { name: "troia_list_assets", desc: "Lista apps/sites cadastrados, stack e whitelists" },
  { name: "troia_run_scan", desc: "Dispara auditoria nativa (banco, bundles, headers)" },
  { name: "troia_get_findings", desc: "Consulta achados filtrados por severidade/status" },
  { name: "troia_get_evidence", desc: "Puxa evidências técnicas e SQL/código de correção" },
  { name: "troia_update_finding", desc: "Marca achados como fixed, confirmed ou false_positive" },
  { name: "troia_retest_finding", desc: "Re-testa o achado e fecha como fixed se corrigido" },
  { name: "troia_export_report", desc: "Gera relatório padronizado (Markdown, HTML ou SARIF)" },
  { name: "troia_get_routes", desc: "Lista rotas descobertas com status HTTP e formato" },
  { name: "troia_clear_asset_results", desc: "Limpa achados/scans de um asset mantendo o cadastro" },
  { name: "troia_import_har", desc: "Faz replay de arquivo .har do DevTools (IDOR/unauth)" },
];

export function SettingsView() {
  const { notify } = useAppleToast();
  const [info, setInfo] = useState<McpInfo>({
    binary_path: "troia-mcp",
    db_path: "~/.local/share/troia/troia.db",
  });
  const [webhookUrl, setWebhookUrl] = useState("");
  const [webhookEnabled, setWebhookEnabled] = useState(true);

  useEffect(() => {
    api.getMcpInfo().then(setInfo).catch(() => {});
    api.getWebhookUrl().then(setWebhookUrl).catch(() => {});
    api.getWebhookEnabled().then(setWebhookEnabled).catch(() => {});
  }, []);

  const toggleWebhook = async () => {
    const next = !webhookEnabled;
    setWebhookEnabled(next);
    await api.setWebhookEnabled(next);
    notify({
      kind: "info",
      title: next ? "Webhook ativado" : "Webhook desativado",
      description: next
        ? "Alertas automáticos serão enviados após cada scan."
        : "Alertas pausados (sua URL continua salva).",
    });
  };

  const saveWebhook = async () => {
    await api.saveWebhookUrl(webhookUrl);
    notify({
      kind: "success",
      title: "Webhook salvo",
      description: webhookUrl.trim() ? "Alertas automáticos ativados." : "Webhook desativado.",
    });
  };

  const sendTestWebhook = async () => {
    if (!webhookUrl.trim()) return;
    try {
      await api.saveWebhookUrl(webhookUrl);
      await api.testWebhook(webhookUrl);
      notify({
        kind: "success",
        title: "Webhook salvo e testado!",
        description: "Mensagem de teste enviada com sucesso.",
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Falha no Webhook",
        description: String(err),
      });
    }
  };

  const mcpSnippet = `{
  "mcpServers": {
    "troia": {
      "command": "${info.binary_path}",
      "args": []
    }
  }
}`;

  const copyMcp = async () => {
    await navigator.clipboard.writeText(mcpSnippet);
    notify({
      kind: "success",
      title: "Configuração MCP copiada",
      description: "Pronta para colar no cliente MCP do seu agente pessoal.",
    });
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
          Settings & MCP
        </h1>
        <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
          Integração com seu agente pessoal via MCP e notificações
        </p>
      </div>

      <div className="apple-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="apple-title text-base font-semibold">Servidor MCP (troia-mcp)</h3>
            <p className="text-[12px] text-neutral-500 dark:text-neutral-400">
              Conecta seu agente diretamente ao SQLite e ao motor do Troia via stdio
            </p>
          </div>
          <button
            type="button"
            onClick={copyMcp}
            className="apple-pressable px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5"
          >
            <Copy className="h-3.5 w-3.5" />
            Copiar JSON
          </button>
        </div>

        <pre className="p-3.5 rounded-xl bg-neutral-950 text-neutral-200 text-[12px] font-mono overflow-x-auto">
          {mcpSnippet}
        </pre>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
          <div className="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] flex items-center gap-2.5">
            <Cpu className="h-4 w-4 text-blue-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-neutral-500">Binário MCP</div>
              <div className="font-mono truncate">{info.binary_path}</div>
            </div>
          </div>
          <div className="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] flex items-center gap-2.5">
            <Database className="h-4 w-4 text-indigo-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-neutral-500">Banco SQLite Compartilhado</div>
              <div className="font-mono truncate">{info.db_path}</div>
            </div>
          </div>
        </div>

        <div>
          <div className="text-[12px] font-semibold text-neutral-600 dark:text-neutral-300 mb-2">
            Tools MCP Disponíveis ({MCP_TOOLS.length})
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {MCP_TOOLS.map((t) => (
              <div
                key={t.name}
                className="p-2.5 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] text-[12px]"
              >
                <div className="font-mono font-semibold text-blue-600 dark:text-blue-400">
                  {t.name}
                </div>
                <div className="text-neutral-500 dark:text-neutral-400 mt-0.5">{t.desc}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="apple-card rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Webhook className="h-4 w-4 text-blue-500" />
            <h3 className="apple-title text-base font-semibold">Webhooks (Discord / Slack)</h3>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={webhookEnabled}
            onClick={toggleWebhook}
            className="apple-pressable flex items-center gap-2 text-[12px] font-medium"
            title={webhookEnabled ? "Desativar alertas automáticos" : "Ativar alertas automáticos"}
          >
            <span className={webhookEnabled ? "text-emerald-600 dark:text-emerald-400" : "text-neutral-400"}>
              {webhookEnabled ? "Ativado" : "Desativado"}
            </span>
            <span
              className={`relative inline-flex h-6 w-11 items-center rounded-full transition-colors ${
                webhookEnabled ? "bg-blue-500" : "bg-black/15 dark:bg-white/15"
              }`}
            >
              <span
                className={`inline-block h-4 w-4 transform rounded-full bg-white shadow transition-transform ${
                  webhookEnabled ? "translate-x-6" : "translate-x-1"
                }`}
              />
            </span>
          </button>
        </div>
        <p className="text-[12px] text-neutral-500 dark:text-neutral-400">
          Receba alertas no celular quando um scan terminar ou detectar uma falha crítica
        </p>
        <div className="flex flex-wrap gap-2">
          <input
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder="https://discord.com/api/webhooks/..."
            className="apple-card flex-1 min-w-64 px-3 py-2 rounded-xl font-mono text-[12px] outline-none focus:ring-2 focus:ring-blue-500/40"
          />
          <button
            type="button"
            onClick={saveWebhook}
            className="apple-pressable px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium"
          >
            Salvar
          </button>
          <button
            type="button"
            onClick={sendTestWebhook}
            disabled={!webhookUrl.trim()}
            className="apple-pressable px-3.5 py-2 rounded-xl bg-black/6 dark:bg-white/10 disabled:opacity-50 text-[12px] font-medium flex items-center gap-1.5"
          >
            <Send className="h-3.5 w-3.5" />
            Testar
          </button>
        </div>
      </div>

      <div className="apple-card rounded-2xl p-5 flex items-center justify-between gap-4">
        <div>
          <h3 className="apple-title text-base font-semibold">Testar Notificação Estilo Apple</h3>
          <p className="text-[12px] text-neutral-500 dark:text-neutral-400">
            Visualizar toast flutuante translúcido com física de mola
          </p>
        </div>
        <button
          type="button"
          onClick={() =>
            notify({
              kind: "warning",
              title: "CRITICAL: Tabela 'users' exposta",
              description: "Exemplo de alerta em tempo real quando um banco é detectado aberto.",
            })
          }
          className="apple-pressable px-3.5 py-2 rounded-xl bg-black/6 dark:bg-white/10 text-[13px] font-medium flex items-center gap-2 shrink-0"
        >
          <Bell className="h-4 w-4" />
          Testar Toast
        </button>
      </div>
    </div>
  );
}
