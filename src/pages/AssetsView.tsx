import React, { useState } from "react";
import {
  ChevronDown,
  Eraser,
  FileText,
  Folder,
  Globe,
  KeyRound,
  Loader2,
  Pencil,
  Play,
  Plus,
  ShieldCheck,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import type { Asset, SavedReport } from "../types";
import { AppleModal } from "../components/apple/AppleModal";
import { AppleDropdown } from "../components/apple/AppleDropdown";
import { useAppleToast } from "../components/apple/AppleToast";
import { useI18n } from "../lib/i18n";
import { useTroiaActivity } from "../components/apple/ActivityContext";
import { api } from "../lib/api";

interface AssetsViewProps {
  assets: Asset[];
  onRefresh: () => void;
  onScanComplete?: () => void;
  onReportGenerated?: (report: SavedReport) => void;
}

export function AssetsView({
  assets,
  onRefresh,
  onScanComplete,
  onReportGenerated,
}: AssetsViewProps) {
  const { notify } = useAppleToast();
  const { t } = useI18n();
  const { scanningAssetIds, startScan } = useTroiaActivity();
  const [modalOpen, setModalOpen] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [localPath, setLocalPath] = useState("");
  const [localUrl, setLocalUrl] = useState("");
  const [prodUrl, setProdUrl] = useState("");
  const [whitelistRaw, setWhitelistRaw] = useState("");
  const [profile, setProfile] = useState<"passive_prod" | "active_local">("passive_prod");
  const [showAuthFields, setShowAuthFields] = useState(false);
  const [authMode, setAuthMode] = useState<"token" | "password" | "cookie">("password");
  const [loginUrl, setLoginUrl] = useState("/api/login");
  const [userAEmail, setUserAEmail] = useState("");
  const [userAPassword, setUserAPassword] = useState("");
  const [userBEmail, setUserBEmail] = useState("");
  const [userBPassword, setUserBPassword] = useState("");
  const [userAToken, setUserAToken] = useState("");
  const [userBToken, setUserBToken] = useState("");
  const [userACookie, setUserACookie] = useState("");
  const [userBCookie, setUserBCookie] = useState("");
  const [adminToken, setAdminToken] = useState<string | null>(null);
  const [sampleResourceId, setSampleResourceId] = useState("");

  const resetForm = () => {
    setEditingId(null);
    setName("");
    setLocalPath("");
    setLocalUrl("");
    setProdUrl("");
    setWhitelistRaw("");
    setProfile("passive_prod");
    setAuthMode("password");
    setLoginUrl("/api/login");
    setUserAEmail("");
    setUserAPassword("");
    setUserBEmail("");
    setUserBPassword("");
    setUserAToken("");
    setUserBToken("");
    setUserACookie("");
    setUserBCookie("");
    setAdminToken(null);
    setSampleResourceId("");
    setShowAuthFields(false);
  };

  const openNewModal = () => {
    resetForm();
    setModalOpen(true);
  };

  const openEditModal = (a: Asset) => {
    setEditingId(a.id);
    setName(a.name);
    setLocalPath(a.local_path ?? "");
    setLocalUrl(a.local_url ?? "");
    setProdUrl(a.prod_url ?? "");
    setWhitelistRaw(a.whitelist.join(", "));
    setProfile(a.scan_profile === "active_local" ? "active_local" : "passive_prod");
    const cfg = a.auth_config ?? {};
    setAuthMode(
      cfg.auth_mode === "token" || cfg.auth_mode === "cookie" ? cfg.auth_mode : "password"
    );
    setLoginUrl(cfg.login_url ?? "/api/login");
    setUserAEmail(cfg.user_a_email ?? "");
    setUserAPassword(cfg.user_a_password ?? "");
    setUserBEmail(cfg.user_b_email ?? "");
    setUserBPassword(cfg.user_b_password ?? "");
    setUserAToken(cfg.user_a_token ?? "");
    setUserBToken(cfg.user_b_token ?? "");
    setUserACookie(cfg.user_a_cookie ?? "");
    setUserBCookie(cfg.user_b_cookie ?? "");
    setAdminToken(cfg.admin_token ?? null);
    setSampleResourceId(cfg.sample_resource_id ?? "");
    setShowAuthFields(
      Boolean(
        cfg.user_a_email ||
          cfg.user_b_email ||
          cfg.user_a_token ||
          cfg.user_b_token ||
          cfg.user_a_cookie
      )
    );
    setModalOpen(true);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    try {
      const whitelist = whitelistRaw
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean);

      const payload = {
        name: name.trim(),
        local_path: localPath.trim() || null,
        local_url: localUrl.trim() || null,
        prod_url: prodUrl.trim() || null,
        whitelist,
        scan_profile: profile,
        auth_config: {
          auth_mode: authMode,
          login_url: loginUrl.trim() || null,
          user_a_email: userAEmail.trim() || null,
          user_a_password: userAPassword || null,
          user_b_email: userBEmail.trim() || null,
          user_b_password: userBPassword || null,
          user_a_token: userAToken.trim() || null,
          user_b_token: userBToken.trim() || null,
          user_a_cookie: userACookie.trim() || null,
          user_b_cookie: userBCookie.trim() || null,
          admin_token: adminToken,
          sample_resource_id: sampleResourceId.trim() || null,
        },
      };

      if (editingId) {
        await api.updateAsset(editingId, payload);
        notify({
          kind: "success",
          title: t("assets.toast.updatedTitle"),
          description: `${name} ${t("assets.toast.updatedDesc")}`,
        });
      } else {
        await api.createAsset(payload);
        notify({
          kind: "success",
          title: t("assets.toast.createdTitle"),
          description: `${name} ${t("assets.toast.createdDesc")}`,
        });
      }

      setModalOpen(false);
      resetForm();
      onRefresh();
    } catch (err) {
      notify({
        kind: "error",
        title: t("assets.toast.saveError"),
        description: String(err),
      });
    }
  };

  const handleDelete = async (asset: Asset) => {
    await api.deleteAsset(asset.id);
    notify({
      kind: "info",
      title: t("assets.toast.deletedTitle"),
      description: `${asset.name} ${t("assets.toast.deletedDesc")}`,
    });
    onRefresh();
  };

  const handleClearResults = async (asset: Asset) => {
    await api.clearAssetResults(asset.id);
    notify({
      kind: "success",
      title: t("assets.toast.clearedTitle"),
      description: `${t("assets.toast.clearedPrefix")} "${asset.name}" ${t("assets.toast.clearedSuffix")}`,
    });
    onRefresh();
  };

  const handleImportHar = (asset: Asset) => {
    const input = document.createElement("input");
    input.type = "file";
    input.accept = ".har,.json";
    input.onchange = async () => {
      const file = input.files?.[0];
      if (!file) return;
      try {
        const text = await file.text();
        const summary = await api.importHar(asset.id, text);
        notify({
          kind: summary.critical_count > 0 ? "error" : "success",
          title: `${t("assets.toast.harDoneTitle")} (${asset.name})`,
          description: `${summary.routes_count ?? 0} ${t("assets.toast.harTested")} • ${summary.findings_count} ${t("assets.toast.harFindings")}`,
        });
        onRefresh();
        onScanComplete?.();
      } catch (err) {
        notify({
          kind: "error",
          title: t("assets.toast.harError"),
          description: String(err),
        });
      }
    };
    input.click();
  };

  const triggerScan = (asset: Asset, profileOverride?: string, includeExternal = false) => {
    startScan(asset, profileOverride, includeExternal, () => {
      onRefresh();
      onScanComplete?.();
    });
  };

  return (
    <div className="space-y-5">
      <div className="flex items-center justify-between gap-4">
        <div>
          <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
            {t("assets.title")}
          </h1>
          <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
            {t("assets.subtitle")}
          </p>
        </div>
        <button
          type="button"
          onClick={openNewModal}
          className="apple-pressable px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[13px] font-medium flex items-center gap-2 shadow-sm"
        >
          <Plus className="h-4 w-4" />
          {t("assets.new")}
        </button>
      </div>

      {assets.length === 0 ? (
        <div className="apple-card rounded-2xl py-14 px-6 text-center">
          <p className="text-[14px] font-medium text-neutral-700 dark:text-neutral-200">
            {t("assets.empty.title")}
          </p>
          <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-1">
            {t("assets.empty.desc")}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {assets.map((a) => {
            const isScanning = scanningAssetIds.has(a.id);
            return (
              <div key={a.id} className="apple-card rounded-2xl p-5 space-y-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <h3 className="apple-title text-base font-semibold text-neutral-900 dark:text-neutral-100">
                      {a.name}
                    </h3>
                    <span className="inline-flex items-center gap-1 mt-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-blue-500/12 text-blue-600 dark:text-blue-400">
                      <ShieldCheck className="h-3 w-3" />
                      {a.scan_profile === "passive_prod" ? t("assets.profile.passiveProd") : t("assets.profile.activeLocal")}
                    </span>
                    {(a.auth_config?.user_a_token ||
                      a.auth_config?.user_b_token ||
                      a.auth_config?.user_a_email ||
                      a.auth_config?.user_b_email ||
                      a.auth_config?.user_a_cookie) && (
                      <span className="inline-flex items-center gap-1 mt-1 ml-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium bg-indigo-500/12 text-indigo-600 dark:text-indigo-400">
                        <KeyRound className="h-3 w-3" />
                        IDOR / Auth
                      </span>
                    )}
                  </div>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      onClick={() => handleClearResults(a)}
                      className="apple-pressable p-2 rounded-xl text-neutral-400 hover:text-amber-500 hover:bg-amber-500/10"
                      title={t("assets.action.clearTitle")}
                    >
                      <Eraser className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => openEditModal(a)}
                      className="apple-pressable p-2 rounded-xl text-neutral-400 hover:text-blue-500 hover:bg-blue-500/10"
                      title={t("assets.action.editTitle")}
                    >
                      <Pencil className="h-4 w-4" />
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(a)}
                      className="apple-pressable p-2 rounded-xl text-neutral-400 hover:text-rose-500 hover:bg-rose-500/10"
                      title={t("assets.action.deleteTitle")}
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                </div>

                {a.tech_stack && a.tech_stack.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {a.tech_stack.map((tech) => (
                      <span
                        key={tech}
                        className="px-2 py-0.5 rounded-md bg-black/[0.04] dark:bg-white/[0.06] text-[11px] font-medium text-neutral-600 dark:text-neutral-300"
                      >
                        {tech}
                      </span>
                    ))}
                  </div>
                )}

                <div className="space-y-1.5 text-[12px] text-neutral-600 dark:text-neutral-300">
                  {a.local_path && (
                    <div className="media-sensitive flex items-center gap-2 font-mono truncate">
                      <Folder className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
                      <span className="truncate">{a.local_path}</span>
                    </div>
                  )}
                  {(a.prod_url || a.local_url) && (
                    <div className="media-sensitive flex items-center gap-2 font-mono truncate">
                      <Globe className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
                      <span className="truncate">{a.prod_url || a.local_url}</span>
                    </div>
                  )}
                </div>

                <div className="pt-2 border-t border-black/6 dark:border-white/8 flex items-center justify-between gap-2">
                  {isScanning ? (
                    <button
                      type="button"
                      onClick={() => api.cancelScan(a.id)}
                      className="apple-pressable flex-1 py-2 px-3 rounded-xl bg-rose-500 hover:bg-rose-600 text-white text-[12px] font-medium flex items-center justify-center gap-1.5"
                    >
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      <Square className="h-3 w-3 fill-current" />
                      Cancelar Scan
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => triggerScan(a)}
                      className="apple-pressable flex-1 py-2 px-3 rounded-xl bg-blue-500 hover:bg-blue-600 text-white text-[12px] font-medium flex items-center justify-center gap-1.5"
                    >
                      <Play className="h-3.5 w-3.5" />
                      Rodar Scan Nativo
                    </button>
                  )}

                  <AppleDropdown
                    align="right"
                    trigger={
                      <button
                        type="button"
                        disabled={isScanning}
                        className="apple-card apple-pressable py-2 px-2.5 rounded-xl text-[12px] flex items-center gap-1 disabled:opacity-50"
                        title="Escolher perfil de scan ou importar HAR"
                      >
                        <ChevronDown className="h-3.5 w-3.5" />
                      </button>
                    }
                    items={[
                      {
                        id: "prod",
                        label: t("assets.menu.prod"),
                        onSelect: () => triggerScan(a, "passive_prod", false),
                      },
                      {
                        id: "local",
                        label: t("assets.menu.local"),
                        onSelect: () => triggerScan(a, "active_local", false),
                      },
                      {
                        id: "full",
                        label: t("assets.menu.full"),
                        onSelect: () => triggerScan(a, undefined, true),
                      },
                      {
                        id: "har",
                        label: t("assets.menu.har"),
                        icon: <Upload className="h-3.5 w-3.5" />,
                        onSelect: () => handleImportHar(a),
                      },
                      {
                        id: "export-html",
                        label: t("assets.menu.exportHtml"),
                        icon: <FileText className="h-3.5 w-3.5" />,
                        onSelect: async () => {
                          const rep = await api.generateAndSaveReport("html", a.id);
                          notify({
                            kind: "success",
                            title: t("assets.toast.reportHtmlTitle"),
                            description: `${rep.title} ${t("assets.toast.reportSavedSuffix")}`,
                          });
                          onReportGenerated?.(rep);
                        },
                      },
                      {
                        id: "export-md",
                        label: t("assets.menu.exportMd"),
                        icon: <FileText className="h-3.5 w-3.5" />,
                        onSelect: async () => {
                          const rep = await api.generateAndSaveReport("md", a.id);
                          notify({
                            kind: "success",
                            title: t("assets.toast.reportMdTitle"),
                            description: `${rep.title} ${t("assets.toast.reportSavedSuffix")}`,
                          });
                          onReportGenerated?.(rep);
                        },
                      },
                      {
                        id: "export-sarif",
                        label: t("assets.menu.exportSarif"),
                        icon: <FileText className="h-3.5 w-3.5" />,
                        onSelect: async () => {
                          const rep = await api.generateAndSaveReport("sarif", a.id);
                          notify({
                            kind: "success",
                            title: t("assets.toast.reportSarifTitle"),
                            description: `${rep.title} ${t("assets.toast.reportSavedSuffix")}`,
                          });
                          onReportGenerated?.(rep);
                        },
                      },
                    ]}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}

      <AppleModal
        open={modalOpen}
        onClose={() => {
          setModalOpen(false);
          resetForm();
        }}
        title={editingId ? "Editar Asset" : "Novo Asset"}
        subtitle="Conecte a pasta do projeto e as URLs autorizadas para o Troia testar"
      >
        <form onSubmit={handleSave} className="space-y-3.5 text-[13px] max-h-[75vh] overflow-y-auto pr-1">
          <div>
            <label className="block font-medium mb-1">Nome do Projeto *</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Ex: Meu SaaS Next.js"
              className="apple-card w-full px-3 py-2 rounded-xl outline-none focus:ring-2 focus:ring-blue-500/40"
            />
          </div>
          <div>
            <label className="block font-medium mb-1">{t("assets.modal.localPath")}</label>
            <input
              value={localPath}
              onChange={(e) => setLocalPath(e.target.value)}
              placeholder="/home/rhuann/Documentos/Projetos/meu-app"
              className="apple-card w-full px-3 py-2 rounded-xl font-mono text-[12px] outline-none focus:ring-2 focus:ring-blue-500/40"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="block font-medium mb-1">{t("assets.modal.localUrl")}</label>
              <input
                value={localUrl}
                onChange={(e) => setLocalUrl(e.target.value)}
                placeholder="http://localhost:3000"
                className="apple-card w-full px-3 py-2 rounded-xl font-mono text-[12px] outline-none focus:ring-2 focus:ring-blue-500/40"
              />
            </div>
            <div>
              <label className="block font-medium mb-1">{t("assets.modal.prodUrl")}</label>
              <input
                value={prodUrl}
                onChange={(e) => setProdUrl(e.target.value)}
                placeholder="https://meuapp.com"
                className="apple-card w-full px-3 py-2 rounded-xl font-mono text-[12px] outline-none focus:ring-2 focus:ring-blue-500/40"
              />
            </div>
          </div>
          <div>
            <label className="block font-medium mb-1">{t("assets.modal.whitelist")}</label>
            <input
              value={whitelistRaw}
              onChange={(e) => setWhitelistRaw(e.target.value)}
              placeholder="localhost, meuapp.com, api.meuapp.com"
              className="apple-card w-full px-3 py-2 rounded-xl font-mono text-[12px] outline-none focus:ring-2 focus:ring-blue-500/40"
            />
          </div>
          <div>
            <label className="block font-medium mb-1">{t("assets.modal.defaultProfile")}</label>
            <div className="grid grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => setProfile("passive_prod")}
                className={`apple-pressable py-2 px-3 rounded-xl border text-left ${
                  profile === "passive_prod"
                    ? "border-blue-500 bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold"
                    : "border-black/10 dark:border-white/10"
                }`}
              >
                {t("assets.modal.profileProd")}
              </button>
              <button
                type="button"
                onClick={() => setProfile("active_local")}
                className={`apple-pressable py-2 px-3 rounded-xl border text-left ${
                  profile === "active_local"
                    ? "border-blue-500 bg-blue-500/10 text-blue-600 dark:text-blue-400 font-semibold"
                    : "border-black/10 dark:border-white/10"
                }`}
              >
                {t("assets.modal.profileLocal")}
              </button>
            </div>
          </div>

          <div className="pt-1">
            <button
              type="button"
              onClick={() => setShowAuthFields((v) => !v)}
              className="apple-pressable text-[12px] font-medium text-blue-600 dark:text-blue-400 flex items-center gap-1.5"
            >
              <KeyRound className="h-3.5 w-3.5" />
              {showAuthFields
                ? "Ocultar Contas de Teste (IDOR)"
                : "+ Adicionar Contas de Teste (IDOR & Auth)"}
            </button>
            {showAuthFields && (
              <div className="mt-2.5 p-3 rounded-2xl bg-black/[0.03] dark:bg-white/[0.04] space-y-2.5">
                <div className="apple-card p-1 rounded-xl grid grid-cols-3 gap-1 text-[11px] font-medium">
                  {(
                    [
                      ["password", "Email & Senha"],
                      ["token", "Bearer Token"],
                      ["cookie", "Cookie"],
                    ] as const
                  ).map(([mode, label]) => (
                    <button
                      key={mode}
                      type="button"
                      onClick={() => setAuthMode(mode)}
                      className={`apple-pressable py-1 rounded-lg transition-colors ${
                        authMode === mode
                          ? "bg-blue-500 text-white"
                          : "text-neutral-600 dark:text-neutral-300 hover:bg-black/5 dark:hover:bg-white/8"
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {authMode === "password" && (
                  <div className="space-y-2">
                    <input
                      value={loginUrl}
                      onChange={(e) => setLoginUrl(e.target.value)}
                      placeholder="Rota de login (ex.: /api/login ou URL Supabase /auth/v1/token?grant_type=password)"
                      className="apple-card w-full px-3 py-1.5 rounded-xl font-mono text-[11px] outline-none"
                    />
                    <div className="grid grid-cols-2 gap-2">
                      <input
                        value={userAEmail}
                        onChange={(e) => setUserAEmail(e.target.value)}
                        placeholder={t("assets.modal.userAEmail")}
                        className="apple-card w-full px-3 py-1.5 rounded-xl text-[11px] outline-none"
                      />
                      <input
                        type="password"
                        value={userAPassword}
                        onChange={(e) => setUserAPassword(e.target.value)}
                        placeholder={t("assets.modal.userAPass")}
                        className="apple-card w-full px-3 py-1.5 rounded-xl text-[11px] outline-none"
                      />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                      <input
                        value={userBEmail}
                        onChange={(e) => setUserBEmail(e.target.value)}
                        placeholder={t("assets.modal.userBEmail")}
                        className="apple-card w-full px-3 py-1.5 rounded-xl text-[11px] outline-none"
                      />
                      <input
                        type="password"
                        value={userBPassword}
                        onChange={(e) => setUserBPassword(e.target.value)}
                        placeholder={t("assets.modal.userBPass")}
                        className="apple-card w-full px-3 py-1.5 rounded-xl text-[11px] outline-none"
                      />
                    </div>
                  </div>
                )}

                {authMode === "token" && (
                  <div className="space-y-2">
                    <input
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      value={userAToken}
                      onChange={(e) => setUserAToken(e.target.value)}
                      placeholder={t("assets.modal.userAToken")}
                      className="media-sensitive apple-card w-full px-3 py-1.5 rounded-xl font-mono text-[11px] outline-none"
                    />
                    <input
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      value={userBToken}
                      onChange={(e) => setUserBToken(e.target.value)}
                      placeholder={t("assets.modal.userBToken")}
                      className="media-sensitive apple-card w-full px-3 py-1.5 rounded-xl font-mono text-[11px] outline-none"
                    />
                  </div>
                )}

                {authMode === "cookie" && (
                  <div className="space-y-2">
                    <input
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      value={userACookie}
                      onChange={(e) => setUserACookie(e.target.value)}
                      placeholder={t("assets.modal.userACookie")}
                      className="media-sensitive apple-card w-full px-3 py-1.5 rounded-xl font-mono text-[11px] outline-none"
                    />
                    <input
                      type="password"
                      autoComplete="off"
                      spellCheck={false}
                      value={userBCookie}
                      onChange={(e) => setUserBCookie(e.target.value)}
                      placeholder={t("assets.modal.userBCookie")}
                      className="media-sensitive apple-card w-full px-3 py-1.5 rounded-xl font-mono text-[11px] outline-none"
                    />
                  </div>
                )}

                <input
                  value={sampleResourceId}
                  onChange={(e) => setSampleResourceId(e.target.value)}
                  placeholder={t("assets.modal.sampleResourceId")}
                  className="apple-card w-full px-3 py-1.5 rounded-xl font-mono text-[11px] outline-none"
                />
              </div>
            )}
          </div>

          <div className="pt-2 flex justify-end gap-2">
            <button
              type="button"
              onClick={() => {
                setModalOpen(false);
                resetForm();
              }}
              className="apple-pressable px-4 py-2 rounded-xl bg-black/5 dark:bg-white/10 font-medium"
            >
              {t("assets.modal.cancel")}
            </button>
            <button
              type="submit"
              className="apple-pressable px-4 py-2 rounded-xl bg-blue-500 hover:bg-blue-600 text-white font-medium"
            >
              {editingId ? t("assets.modal.saveChanges") : t("assets.modal.saveAsset")}
            </button>
          </div>
        </form>
      </AppleModal>
    </div>
  );
}
