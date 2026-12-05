import React from "react";
import pkg from "../../../package.json";
import {
  Bell,
  Bug,
  Crosshair,
  FileText,
  FolderGit2,
  LayoutDashboard,
  Moon,
  Play,
  Settings,
  Shield,
  Sun,
  Wrench,
} from "lucide-react";
import { useI18n } from "../../lib/i18n";

export type NavTab =
  | "dashboard"
  | "findings"
  | "assets"
  | "pentest"
  | "reports"
  | "tasks"
  | "tools"
  | "notifications"
  | "settings";

interface SidebarProps {
  activeTab: NavTab;
  onSelect: (tab: NavTab) => void;
  unreadCount: number;
  dark: boolean;
  onToggleDark: () => void;
}

export function Sidebar({
  activeTab,
  onSelect,
  unreadCount,
  dark,
  onToggleDark,
}: SidebarProps) {
  const { t } = useI18n();

  const functions: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    { id: "dashboard", label: t("nav.dashboard"), icon: <LayoutDashboard className="h-4 w-4" /> },
    { id: "findings", label: t("nav.findings"), icon: <Bug className="h-4 w-4" /> },
    { id: "assets", label: t("nav.assets"), icon: <FolderGit2 className="h-4 w-4" /> },
    { id: "pentest", label: t("nav.pentest"), icon: <Crosshair className="h-4 w-4" /> },
    { id: "reports", label: t("nav.reports"), icon: <FileText className="h-4 w-4" /> },
    { id: "tasks", label: t("nav.tasks"), icon: <Play className="h-4 w-4" /> },
  ];

  const system: { id: NavTab; label: string; icon: React.ReactNode; badge?: number }[] = [
    { id: "tools", label: t("nav.tools"), icon: <Wrench className="h-4 w-4" /> },
    {
      id: "notifications",
      label: t("nav.notifications"),
      icon: <Bell className="h-4 w-4" />,
      badge: unreadCount,
    },
    { id: "settings", label: t("nav.settings"), icon: <Settings className="h-4 w-4" /> },
  ];

  const renderBtn = (item: {
    id: NavTab;
    label: string;
    icon: React.ReactNode;
    badge?: number;
  }) => {
    const active = activeTab === item.id;
    return (
      <button
        key={item.id}
        type="button"
        onClick={() => onSelect(item.id)}
        className={`apple-pressable w-full flex items-center justify-between px-3 py-2 rounded-xl text-[13px] font-medium transition-colors ${
          active
            ? "bg-blue-500/14 text-blue-600 dark:text-blue-400"
            : "text-neutral-600 dark:text-neutral-300 hover:bg-black/5 dark:hover:bg-white/6"
        }`}
      >
        <span className="flex items-center gap-2.5">
          {item.icon}
          <span>{item.label}</span>
        </span>
        {item.badge && item.badge > 0 ? (
          <span className="px-1.5 py-0.5 text-[11px] font-semibold rounded-full bg-amber-500 text-white leading-none">
            {item.badge}
          </span>
        ) : null}
      </button>
    );
  };

  return (
    <aside className="apple-glass-sidebar w-60 shrink-0 h-full flex flex-col justify-between p-3.5 select-none">
      <div>
        <div className="flex items-center gap-2.5 px-2.5 py-2 mb-4">
          <div className="h-8 w-8 rounded-xl bg-gradient-to-br from-blue-500 to-indigo-600 flex items-center justify-center text-white shadow-sm">
            <Shield className="h-4 w-4" />
          </div>
          <div>
            <div className="apple-title text-[15px] font-semibold tracking-tight text-neutral-900 dark:text-neutral-50">
              TROIA
            </div>
            <div className="text-[11px] text-neutral-500 dark:text-neutral-400 leading-none">
              AppSec Studio
            </div>
          </div>
        </div>

        <div className="mb-5">
          <p className="apple-caption px-3 mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-neutral-400 dark:text-neutral-500">
            {t("nav.functions")}
          </p>
          <div className="space-y-0.5">{functions.map(renderBtn)}</div>
        </div>

        <div>
          <p className="apple-caption px-3 mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-neutral-400 dark:text-neutral-500">
            {t("nav.system")}
          </p>
          <div className="space-y-0.5">{system.map(renderBtn)}</div>
        </div>
      </div>

      <div className="pt-3 border-t border-black/8 dark:border-white/10 flex items-center justify-between px-2">
        <span className="text-[12px] text-neutral-500 dark:text-neutral-400 font-medium">
          Linux Native • v{pkg.version}
        </span>
        <button
          type="button"
          onClick={onToggleDark}
          className="apple-pressable rounded-xl p-2 text-neutral-600 dark:text-neutral-300 hover:bg-black/6 dark:hover:bg-white/10"
          title={t("sidebar.toggleTheme")}
        >
          {dark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
      </div>
    </aside>
  );
}
