import { useEffect, useState } from "react";
import { Bell, Copy, Cpu, Database, Globe, Send, Webhook } from "lucide-react";
import { AppleSelect } from "../components/apple/AppleSelect";
import { useAppleToast } from "../components/apple/AppleToast";
import { api } from "../lib/api";
import { useI18n, type Language, type TranslationKey } from "../lib/i18n";
import type { McpInfo } from "../types";

const MCP_TOOL_KEYS: { name: string; descKey: TranslationKey }[] = [
  { name: "troia_list_assets", descKey: "mcp.troia_list_assets" },
  { name: "troia_run_scan", descKey: "mcp.troia_run_scan" },
  { name: "troia_get_findings", descKey: "mcp.troia_get_findings" },
  { name: "troia_get_evidence", descKey: "mcp.troia_get_evidence" },
  { name: "troia_update_finding", descKey: "mcp.troia_update_finding" },
  { name: "troia_retest_finding", descKey: "mcp.troia_retest_finding" },
  { name: "troia_export_report", descKey: "mcp.troia_export_report" },
  { name: "troia_get_routes", descKey: "mcp.troia_get_routes" },
  { name: "troia_clear_asset_results", descKey: "mcp.troia_clear_asset_results" },
  { name: "troia_import_har", descKey: "mcp.troia_import_har" },
];

export function SettingsView() {
  const { notify } = useAppleToast();
  const { lang, setLang, t } = useI18n();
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

  const handleLanguageChange = (next: string) => {
    if (next !== "pt-BR" && next !== "en") return;
    const nextLang: Language = next;
    setLang(nextLang);
    notify({
      kind: "success",
      title: nextLang === "pt-BR" ? "Idioma atualizado" : "Language updated",
      description:
        nextLang === "pt-BR"
          ? "A interface agora está em Português (Brasil)."
          : "Interface language is now set to English (US).",
    });
  };

  const toggleWebhook = async () => {
    const next = !webhookEnabled;
    setWebhookEnabled(next);
    try {
      await api.setWebhookEnabled(next);
      notify({
        kind: "info",
        title: next ? t("settings.webhook.toggledOn") : t("settings.webhook.toggledOff"),
        description: next
          ? t("settings.webhook.toggledOnDesc")
          : t("settings.webhook.toggledOffDesc"),
      });
    } catch (err) {
      setWebhookEnabled(!next);
      notify({
        kind: "error",
        title: t("settings.webhook.failedTitle"),
        description: String(err),
      });
    }
  };

  const saveWebhook = async () => {
    try {
      await api.saveWebhookUrl(webhookUrl);
      notify({
        kind: "success",
        title: t("settings.webhook.savedTitle"),
        description: webhookUrl.trim()
          ? t("settings.webhook.savedOnDesc")
          : t("settings.webhook.savedOffDesc"),
      });
    } catch (err) {
      notify({
        kind: "error",
        title: t("settings.webhook.failedTitle"),
        description: String(err),
      });
    }
  };

  const sendTestWebhook = async () => {
    if (!webhookUrl.trim()) return;
    try {
      await api.saveWebhookUrl(webhookUrl);
      await api.testWebhook(webhookUrl);
      notify({
        kind: "success",
        title: t("settings.webhook.testedTitle"),
        description: t("settings.webhook.testedDesc"),
      });
    } catch (err) {
      notify({
        kind: "error",
        title: t("settings.webhook.failedTitle"),
        description: String(err),
      });
    }
  };

  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        troia: {
          command: info.binary_path,
          args: [],
        },
      },
    },
    null,
    2
  );

  const copyMcp = async () => {
    try {
      await navigator.clipboard.writeText(mcpSnippet);
      notify({
        kind: "success",
        title: t("settings.mcp.copiedTitle"),
        description: t("settings.mcp.copiedDesc"),
      });
    } catch (err) {
      notify({
        kind: "error",
        title: "Erro ao copiar",
        description: String(err),
      });
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
          {t("settings.title")}
        </h1>
        <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
          {t("settings.subtitle")}
        </p>
      </div>

      <div className="apple-card rounded-2xl p-5 flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="h-9 w-9 rounded-xl bg-blue-500/12 text-blue-600 dark:text-blue-400 flex items-center justify-center shrink-0">
            <Globe className="h-4 w-4" />
          </div>
          <div>
            <h3 className="apple-title text-base font-semibold">{t("settings.language.title")}</h3>
            <p className="text-[12px] text-neutral-500 dark:text-neutral-400">
              {t("settings.language.subtitle")}
            </p>
          </div>
        </div>
        <AppleSelect
          align="right"
          value={lang}
          onChange={handleLanguageChange}
          options={[
            { value: "pt-BR", label: t("settings.language.ptBR") },
            { value: "en", label: t("settings.language.en") },
          ]}
          className="min-w-[190px]"
        />
      </div>

      <div className="apple-card rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="apple-title text-base font-semibold">{t("settings.mcp.title")}</h3>
            <p className="text-[12px] text-neutral-500 dark:text-neutral-400">
              {t("settings.mcp.subtitle")}
            </p>
          </div>
          <button
            type="button"
            onClick={copyMcp}
            className="apple-pressable px-3.5 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center gap-1.5"
          >
            <Copy className="h-3.5 w-3.5" />
            {t("settings.mcp.copyJson")}
          </button>
        </div>

        <pre className="p-3.5 rounded-xl bg-neutral-950 text-neutral-200 text-[12px] font-mono overflow-x-auto">
          {mcpSnippet}
        </pre>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-[12px]">
          <div className="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] flex items-center gap-2.5">
            <Cpu className="h-4 w-4 text-blue-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-neutral-500">{t("settings.mcp.binary")}</div>
              <div className="font-mono truncate">{info.binary_path}</div>
            </div>
          </div>
          <div className="p-3 rounded-xl bg-black/[0.03] dark:bg-white/[0.04] flex items-center gap-2.5">
            <Database className="h-4 w-4 text-indigo-500 shrink-0" />
            <div className="min-w-0">
              <div className="text-neutral-500">{t("settings.mcp.database")}</div>
              <div className="font-mono truncate">{info.db_path}</div>
            </div>
          </div>
        </div>

        <div>
          <div className="text-[12px] font-semibold text-neutral-600 dark:text-neutral-300 mb-2">
            {t("settings.mcp.availableTools")} ({MCP_TOOL_KEYS.length})
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {MCP_TOOL_KEYS.map((tool) => (
              <div
                key={tool.name}
                className="p-2.5 rounded-xl bg-black/[0.025] dark:bg-white/[0.035] text-[12px]"
              >
                <div className="font-mono font-semibold text-blue-600 dark:text-blue-400">
                  {tool.name}
                </div>
                <div className="text-neutral-500 dark:text-neutral-400 mt-0.5">
                  {t(tool.descKey)}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="apple-card rounded-2xl p-5 space-y-3">
        <div className="flex items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Webhook className="h-4 w-4 text-blue-500" />
            <h3 className="apple-title text-base font-semibold">{t("settings.webhook.title")}</h3>
          </div>
          <button
            type="button"
            role="switch"
            aria-checked={webhookEnabled}
            onClick={toggleWebhook}
            className="apple-pressable flex items-center gap-2 text-[12px] font-medium"
            title={
              webhookEnabled
                ? t("settings.webhook.disableHint")
                : t("settings.webhook.enableHint")
            }
          >
            <span
              className={
                webhookEnabled ? "text-emerald-600 dark:text-emerald-400" : "text-neutral-400"
              }
            >
              {webhookEnabled ? t("settings.webhook.enabled") : t("settings.webhook.disabled")}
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
          {t("settings.webhook.subtitle")}
        </p>
        <div className="flex flex-wrap gap-2">
          <input
            type="password"
            autoComplete="off"
            spellCheck={false}
            value={webhookUrl}
            onChange={(e) => setWebhookUrl(e.target.value)}
            placeholder="https://discord.com/api/webhooks/..."
            className="media-sensitive apple-card flex-1 min-w-64 px-3 py-2 rounded-xl font-mono text-[12px] outline-none focus:ring-2 focus:ring-blue-500/40"
          />
          <button
            type="button"
            onClick={saveWebhook}
            className="apple-pressable px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium"
          >
            {t("settings.webhook.save")}
          </button>
          <button
            type="button"
            onClick={sendTestWebhook}
            disabled={!webhookUrl.trim()}
            className="apple-pressable px-3.5 py-2 rounded-xl bg-black/6 dark:bg-white/10 disabled:opacity-50 text-[12px] font-medium flex items-center gap-1.5"
          >
            <Send className="h-3.5 w-3.5" />
            {t("settings.webhook.test")}
          </button>
        </div>
      </div>

      <div className="apple-card rounded-2xl p-5 flex items-center justify-between gap-4">
        <div>
          <h3 className="apple-title text-base font-semibold">{t("settings.toast.title")}</h3>
          <p className="text-[12px] text-neutral-500 dark:text-neutral-400">
            {t("settings.toast.subtitle")}
          </p>
        </div>
        <button
          type="button"
          onClick={() =>
            notify({
              kind: "warning",
              title: t("settings.toast.demoTitle"),
              description: t("settings.toast.demoDesc"),
            })
          }
          className="apple-pressable px-3.5 py-2 rounded-xl bg-black/6 dark:bg-white/10 text-[13px] font-medium flex items-center gap-2 shrink-0"
        >
          <Bell className="h-4 w-4" />
          {t("settings.toast.button")}
        </button>
      </div>
    </div>
  );
}
