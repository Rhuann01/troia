import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";

export type Language = "pt-BR" | "en";

const STORAGE_KEY = "troia:lang";

const translations = {
  "pt-BR": {
    // Sidebar & Chrome
    "nav.functions": "Funções",
    "nav.system": "Sistema",
    "nav.dashboard": "Painel",
    "nav.findings": "Achados",
    "nav.assets": "Ativos",
    "nav.pentest": "Pentest Lab",
    "nav.reports": "Relatórios",
    "nav.tasks": "Tarefas",
    "nav.tools": "Ferramentas",
    "nav.notifications": "Notificações",
    "nav.settings": "Ajustes & MCP",
    "sidebar.toggleTheme": "Alternar tema",
    "titlebar.close": "Fechar janela",
    "titlebar.minimize": "Minimizar janela",
    "titlebar.maximize": "Maximizar janela",

    // Command Palette
    "palette.placeholder": "Buscar páginas ou ações...",
    "palette.empty": "Nenhum comando encontrado.",
    "palette.dash.label": "Ir para Painel",
    "palette.dash.hint": "Centro de Comando",
    "palette.findings.label": "Ir para Achados",
    "palette.findings.hint": "Vulnerabilidades",
    "palette.assets.label": "Ir para Ativos",
    "palette.assets.hint": "Apps e Sites",
    "palette.pentest.label": "Abrir Pentest Lab",
    "palette.pentest.hint": "Verificação Ativa",
    "palette.reports.label": "Abrir Relatórios",
    "palette.reports.hint": "HTML, MD e SARIF",
    "palette.tasks.label": "Ir para Tarefas & Rotas",
    "palette.tasks.hint": "Scans e Endpoints",
    "palette.tools.label": "Abrir Ferramentas",
    "palette.tools.hint": "Scanners Linux",
    "palette.settings.label": "Abrir Ajustes & MCP",
    "palette.settings.hint": "Idioma, Webhook e MCP",
    "palette.logs.label": "Abrir Logs ao Vivo",
    "palette.logs.hint": "Telemetria",
    "palette.theme.light": "Ativar Modo Claro",
    "palette.theme.dark": "Ativar Modo Escuro",
    "palette.theme.hint": "Aparência",
    "palette.media.off": "Desativar Modo Privacidade",
    "palette.media.on": "Ativar Modo Privacidade (Ocultar Domínios)",
    "palette.media.hint": "Privacidade para Prints/Vídeos",

    // Tasks & Notifications in App.tsx
    "tasks.title": "Tarefas & Scans",
    "tasks.subtitle": "Histórico de execuções e auditorias realizadas nos seus ativos",
    "tasks.liveLogs": "Ver logs ao vivo",
    "tasks.emptyPrefix": "Nenhum scan executado ainda. Vá em",
    "tasks.emptyHighlight": "Ativos",
    "tasks.emptySuffix": "e execute um scan nativo.",
    "tasks.profile": "Perfil",
    "tasks.modules": "Módulos",
    "tasks.findingsCount": "achado(s)",
    "tasks.routesTitle": "Rotas & Endpoints Descobertos",
    "tasks.col.url": "URL / Rota",
    "tasks.col.source": "Origem",
    "tasks.col.status": "Status",
    "tasks.col.shape": "Retorno",

    "notifications.title": "Notificações",
    "notifications.subtitle": "Histórico de alertas críticos e conclusão de scans",
    "notifications.empty": "Sem notificações ainda.",
    "notifications.markRead": "Lida",

    // ToolsView
    "tools.title": "Ferramentas & Scanners",
    "tools.subtitle": "Auditores nativos embutidos no Troia + scanners Linux plugáveis detectados no sistema",
    "tools.badge.native": "Nativo",
    "tools.badge.installed": "Instalado",
    "tools.badge.notInstalled": "Não instalado",
    "tools.installing": "Instalando...",
    "tools.installLinux": "Instalar no Linux",

    // SettingsView
    "settings.title": "Ajustes & MCP",
    "settings.subtitle": "Idioma da interface, integração com seu agente pessoal via MCP e notificações",
    "settings.language.title": "Idioma da Interface",
    "settings.language.subtitle": "Escolha o idioma padrão exibido em menus, páginas e alertas do Troia",
    "settings.language.label": "Idioma",
    "settings.language.ptBR": "Português (Brasil)",
    "settings.language.en": "English (US)",
    "settings.language.changedTitle": "Idioma atualizado",
    "settings.language.changedDesc": "A interface agora está em Português (Brasil).",
    "settings.mcp.title": "Servidor MCP (troia-mcp)",
    "settings.mcp.subtitle": "Conecta seu agente diretamente ao SQLite e ao motor do Troia via stdio",
    "settings.mcp.copyJson": "Copiar JSON",
    "settings.mcp.copiedTitle": "Configuração MCP copiada",
    "settings.mcp.copiedDesc": "Pronta para colar no cliente MCP do seu agente pessoal.",
    "settings.mcp.binary": "Binário MCP",
    "settings.mcp.database": "Banco SQLite Compartilhado",
    "settings.mcp.availableTools": "Tools MCP Disponíveis",
    "settings.webhook.title": "Webhooks (Discord / Slack)",
    "settings.webhook.subtitle": "Receba alertas no celular quando um scan terminar ou detectar uma falha crítica",
    "settings.webhook.enabled": "Ativado",
    "settings.webhook.disabled": "Desativado",
    "settings.webhook.disableHint": "Desativar alertas automáticos",
    "settings.webhook.enableHint": "Ativar alertas automáticos",
    "settings.webhook.save": "Salvar",
    "settings.webhook.test": "Testar",
    "settings.webhook.toggledOn": "Webhook ativado",
    "settings.webhook.toggledOff": "Webhook desativado",
    "settings.webhook.toggledOnDesc": "Alertas automáticos serão enviados após cada scan.",
    "settings.webhook.toggledOffDesc": "Alertas pausados (sua URL continua salva).",
    "settings.webhook.savedTitle": "Webhook salvo",
    "settings.webhook.savedOnDesc": "Alertas automáticos ativados.",
    "settings.webhook.savedOffDesc": "Webhook desativado.",
    "settings.webhook.testedTitle": "Webhook salvo e testado!",
    "settings.webhook.testedDesc": "Mensagem de teste enviada com sucesso.",
    "settings.webhook.failedTitle": "Falha no Webhook",
    "settings.toast.title": "Testar Notificação Estilo Apple",
    "settings.toast.subtitle": "Visualizar toast flutuante translúcido com física de mola",
    "settings.toast.button": "Testar Toast",
    "settings.toast.demoTitle": "CRÍTICO: Tabela 'users' exposta",
    "settings.toast.demoDesc": "Exemplo de alerta em tempo real quando um banco é detectado aberto.",

    "mcp.troia_list_assets": "Lista apps/sites cadastrados, stack e whitelists",
    "mcp.troia_run_scan": "Dispara auditoria nativa (banco, bundles, headers)",
    "mcp.troia_get_findings": "Consulta achados filtrados por severidade/status",
    "mcp.troia_get_evidence": "Puxa evidências técnicas e SQL/código de correção",
    "mcp.troia_update_finding": "Marca achados como fixed, confirmed ou false_positive",
    "mcp.troia_retest_finding": "Re-testa o achado e fecha como fixed se corrigido",
    "mcp.troia_export_report": "Gera relatório padronizado (Markdown, HTML ou SARIF)",
    "mcp.troia_get_routes": "Lista rotas descobertas com status HTTP e formato",
    "mcp.troia_clear_asset_results": "Limpa achados/scans de um ativo mantendo o cadastro",
    "mcp.troia_import_har": "Faz replay de arquivo .har do DevTools (IDOR/unauth)",

    // Page Headers
    "dashboard.title": "Centro de Comando AppSec",
    "dashboard.subtitle": "Monitoramento contínuo, reconhecimento de rotas e stack, verificação ativa autorizada e relatórios executivos em tempo real.",
    "dashboard.boletim": "Boletim do Dev (PNG)",
    "findings.title": "Achados",
    "findings.subtitle": "Visão geral de vulnerabilidades, exposição de bancos e evidências dos seus apps",
    "assets.title": "Ativos",
    "assets.subtitle": "Seus apps locais e sites no ar autorizados para testes",
    "assets.new": "Novo Ativo",
    "pentest.title": "Pentest Lab",
    "pentest.subtitle": "Verificação ativa autorizada e não-destrutiva para observar como seus sites reagem",
    "pentest.scope": "Escopo travado na Whitelist do Ativo",
    "pentest.targetLabel": "Alvo Autorizado",
    "reports.title": "Relatórios",
    "reports.subtitle": "Visualize os 3 modelos (HTML, Markdown, SARIF) no app ou baixe escolhendo a pasta",
  },
  en: {
    // Sidebar & Chrome
    "nav.functions": "Functions",
    "nav.system": "System",
    "nav.dashboard": "Dashboard",
    "nav.findings": "Findings",
    "nav.assets": "Assets",
    "nav.pentest": "Pentest Lab",
    "nav.reports": "Reports",
    "nav.tasks": "Tasks",
    "nav.tools": "Tools",
    "nav.notifications": "Notifications",
    "nav.settings": "Settings & MCP",
    "sidebar.toggleTheme": "Toggle theme",
    "titlebar.close": "Close window",
    "titlebar.minimize": "Minimize window",
    "titlebar.maximize": "Maximize window",

    // Command Palette
    "palette.placeholder": "Search pages or actions...",
    "palette.empty": "No commands found.",
    "palette.dash.label": "Go to Dashboard",
    "palette.dash.hint": "Command Center",
    "palette.findings.label": "Go to Findings",
    "palette.findings.hint": "Vulnerabilities",
    "palette.assets.label": "Go to Assets",
    "palette.assets.hint": "Apps & Sites",
    "palette.pentest.label": "Open Pentest Lab",
    "palette.pentest.hint": "Active Verification",
    "palette.reports.label": "Open Reports",
    "palette.reports.hint": "HTML, MD & SARIF",
    "palette.tasks.label": "Go to Tasks & Routes",
    "palette.tasks.hint": "Scans & Endpoints",
    "palette.tools.label": "Open Tools",
    "palette.tools.hint": "Linux Scanners",
    "palette.settings.label": "Open Settings & MCP",
    "palette.settings.hint": "Language, Webhook & MCP",
    "palette.logs.label": "Open Live Logs",
    "palette.logs.hint": "Telemetry",
    "palette.theme.light": "Switch to Light Mode",
    "palette.theme.dark": "Switch to Dark Mode",
    "palette.theme.hint": "Appearance",
    "palette.media.off": "Disable Privacy Mode",
    "palette.media.on": "Enable Privacy Mode (Blur Domains)",
    "palette.media.hint": "Privacy for Screenshots/Demos",

    // Tasks & Notifications in App.tsx
    "tasks.title": "Tasks & Scans",
    "tasks.subtitle": "Execution history and security audits performed on your assets",
    "tasks.liveLogs": "View live logs",
    "tasks.emptyPrefix": "No scans executed yet. Go to",
    "tasks.emptyHighlight": "Assets",
    "tasks.emptySuffix": "and run a native scan.",
    "tasks.profile": "Profile",
    "tasks.modules": "Modules",
    "tasks.findingsCount": "finding(s)",
    "tasks.routesTitle": "Discovered Routes & Endpoints",
    "tasks.col.url": "URL / Route",
    "tasks.col.source": "Source",
    "tasks.col.status": "Status",
    "tasks.col.shape": "Response Shape",

    "notifications.title": "Notifications",
    "notifications.subtitle": "History of critical alerts and scan completions",
    "notifications.empty": "No notifications yet.",
    "notifications.markRead": "Mark read",

    // ToolsView
    "tools.title": "Tools & Scanners",
    "tools.subtitle": "Built-in Troia native auditors + pluggable Linux scanners detected on your system",
    "tools.badge.native": "Native",
    "tools.badge.installed": "Installed",
    "tools.badge.notInstalled": "Not installed",
    "tools.installing": "Installing...",
    "tools.installLinux": "Install on Linux",

    // SettingsView
    "settings.title": "Settings & MCP",
    "settings.subtitle": "Interface language, personal AI agent integration via MCP, and notifications",
    "settings.language.title": "Interface Language",
    "settings.language.subtitle": "Choose the default language used across Troia menus, pages, and alerts",
    "settings.language.label": "Language",
    "settings.language.ptBR": "Português (Brasil)",
    "settings.language.en": "English (US)",
    "settings.language.changedTitle": "Language updated",
    "settings.language.changedDesc": "Interface language is now set to English (US).",
    "settings.mcp.title": "MCP Server (troia-mcp)",
    "settings.mcp.subtitle": "Connects your AI agent directly to Troia's SQLite store and audit engine via stdio",
    "settings.mcp.copyJson": "Copy JSON",
    "settings.mcp.copiedTitle": "MCP configuration copied",
    "settings.mcp.copiedDesc": "Ready to paste into your AI agent's MCP client config.",
    "settings.mcp.binary": "MCP Binary",
    "settings.mcp.database": "Shared SQLite Database",
    "settings.mcp.availableTools": "Available MCP Tools",
    "settings.webhook.title": "Webhooks (Discord / Slack)",
    "settings.webhook.subtitle": "Receive instant alerts when a scan finishes or detects a critical finding",
    "settings.webhook.enabled": "Enabled",
    "settings.webhook.disabled": "Disabled",
    "settings.webhook.disableHint": "Disable automatic alerts",
    "settings.webhook.enableHint": "Enable automatic alerts",
    "settings.webhook.save": "Save",
    "settings.webhook.test": "Test",
    "settings.webhook.toggledOn": "Webhook enabled",
    "settings.webhook.toggledOff": "Webhook disabled",
    "settings.webhook.toggledOnDesc": "Automatic alerts will be sent after each scan.",
    "settings.webhook.toggledOffDesc": "Alerts paused (your URL remains saved).",
    "settings.webhook.savedTitle": "Webhook saved",
    "settings.webhook.savedOnDesc": "Automatic alerts enabled.",
    "settings.webhook.savedOffDesc": "Webhook disabled.",
    "settings.webhook.testedTitle": "Webhook saved & tested!",
    "settings.webhook.testedDesc": "Test message delivered successfully.",
    "settings.webhook.failedTitle": "Webhook Failed",
    "settings.toast.title": "Test Apple-Style Notification",
    "settings.toast.subtitle": "Preview translucent floating toast with spring physics",
    "settings.toast.button": "Test Toast",
    "settings.toast.demoTitle": "CRITICAL: Exposed 'users' table",
    "settings.toast.demoDesc": "Example real-time alert when an open database is detected.",

    "mcp.troia_list_assets": "Lists registered apps/sites, tech stack, and whitelists",
    "mcp.troia_run_scan": "Runs native audit (database, JS bundles, headers)",
    "mcp.troia_get_findings": "Queries findings filtered by severity or status",
    "mcp.troia_get_evidence": "Fetches technical evidence and SQL/code remediation",
    "mcp.troia_update_finding": "Updates finding status (fixed, confirmed, false_positive)",
    "mcp.troia_retest_finding": "Re-tests finding and marks fixed if no longer reproducible",
    "mcp.troia_export_report": "Generates standardized report (Markdown, HTML, or SARIF)",
    "mcp.troia_get_routes": "Lists discovered routes with HTTP status and shape",
    "mcp.troia_clear_asset_results": "Clears asset findings/scans while keeping registration",
    "mcp.troia_import_har": "Replays DevTools .har capture (IDOR / unauthenticated)",

    // Page Headers
    "dashboard.title": "AppSec Command Center",
    "dashboard.subtitle": "Continuous monitoring, route and tech-stack discovery, authorized active verification, and real-time executive reports.",
    "dashboard.boletim": "Dev Scorecard (PNG)",
    "findings.title": "Findings",
    "findings.subtitle": "Overview of vulnerabilities, database exposures, and technical evidence across your apps",
    "assets.title": "Assets",
    "assets.subtitle": "Your local apps and live websites authorized for security testing",
    "assets.new": "New Asset",
    "pentest.title": "Pentest Lab",
    "pentest.subtitle": "Authorized, non-destructive active verification to observe how your targets respond",
    "pentest.scope": "Scope locked to Asset Whitelist",
    "pentest.targetLabel": "Authorized Target",
    "reports.title": "Reports",
    "reports.subtitle": "Preview all 3 formats (HTML, Markdown, SARIF) in-app or export directly to a folder",
  },
} as const;

export type TranslationKey = keyof (typeof translations)["pt-BR"];

interface I18nContextValue {
  lang: Language;
  setLang: (next: Language) => void;
  t: (key: TranslationKey) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

function detectInitialLanguage(): Language {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "pt-BR" || saved === "en") return saved;
  } catch {
    // ignore storage errors
  }
  if (typeof navigator !== "undefined" && navigator.language.toLowerCase().startsWith("en")) {
    return "en";
  }
  return "pt-BR";
}

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [lang, setLangState] = useState<Language>(detectInitialLanguage);

  useEffect(() => {
    document.documentElement.lang = lang;
    try {
      localStorage.setItem(STORAGE_KEY, lang);
    } catch {
      // ignore storage errors
    }
  }, [lang]);

  const setLang = useCallback((next: Language) => {
    setLangState(next);
  }, []);

  const t = useCallback(
    (key: TranslationKey): string => translations[lang][key] ?? translations.en[key] ?? key,
    [lang]
  );

  const value = useMemo(() => ({ lang, setLang, t }), [lang, setLang, t]);

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within an I18nProvider");
  }
  return ctx;
}
