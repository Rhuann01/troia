import React, { useEffect, useMemo, useState } from "react";
import { AnimatePresence, motion } from "motion/react";
import {
  Bug,
  Crosshair,
  EyeOff,
  FileText,
  FolderGit2,
  LayoutDashboard,
  Moon,
  Play,
  Search,
  Settings,
  Sun,
  Terminal,
  Wrench,
} from "lucide-react";
import type { NavTab } from "../layout/Sidebar";
import { useI18n } from "../../lib/i18n";

interface CommandItem {
  id: string;
  label: string;
  hint: string;
  icon: React.ReactNode;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (tab: NavTab) => void;
  dark: boolean;
  onToggleDark: () => void;
  mediaMode: boolean;
  onToggleMediaMode: () => void;
  onOpenLogs: () => void;
}

export function CommandPalette({
  open,
  onClose,
  onNavigate,
  dark,
  onToggleDark,
  mediaMode,
  onToggleMediaMode,
  onOpenLogs,
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const { t } = useI18n();

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
    }
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const commands = useMemo<CommandItem[]>(
    () => [
      { id: "dash", label: t("palette.dash.label"), hint: t("palette.dash.hint"), icon: <LayoutDashboard className="h-4 w-4 text-blue-500" />, run: () => onNavigate("dashboard") },
      { id: "findings", label: t("palette.findings.label"), hint: t("palette.findings.hint"), icon: <Bug className="h-4 w-4 text-rose-500" />, run: () => onNavigate("findings") },
      { id: "assets", label: t("palette.assets.label"), hint: t("palette.assets.hint"), icon: <FolderGit2 className="h-4 w-4 text-indigo-500" />, run: () => onNavigate("assets") },
      { id: "pentest", label: t("palette.pentest.label"), hint: t("palette.pentest.hint"), icon: <Crosshair className="h-4 w-4 text-amber-500" />, run: () => onNavigate("pentest") },
      { id: "reports", label: t("palette.reports.label"), hint: t("palette.reports.hint"), icon: <FileText className="h-4 w-4 text-emerald-500" />, run: () => onNavigate("reports") },
      { id: "tasks", label: t("palette.tasks.label"), hint: t("palette.tasks.hint"), icon: <Play className="h-4 w-4 text-blue-500" />, run: () => onNavigate("tasks") },
      { id: "tools", label: t("palette.tools.label"), hint: t("palette.tools.hint"), icon: <Wrench className="h-4 w-4 text-neutral-500" />, run: () => onNavigate("tools") },
      { id: "settings", label: t("palette.settings.label"), hint: t("palette.settings.hint"), icon: <Settings className="h-4 w-4 text-neutral-500" />, run: () => onNavigate("settings") },
      { id: "logs", label: t("palette.logs.label"), hint: t("palette.logs.hint"), icon: <Terminal className="h-4 w-4 text-emerald-500" />, run: onOpenLogs },
      {
        id: "theme",
        label: dark ? t("palette.theme.light") : t("palette.theme.dark"),
        hint: t("palette.theme.hint"),
        icon: dark ? <Sun className="h-4 w-4 text-amber-400" /> : <Moon className="h-4 w-4 text-indigo-500" />,
        run: onToggleDark,
      },
      {
        id: "media",
        label: mediaMode ? t("palette.media.off") : t("palette.media.on"),
        hint: t("palette.media.hint"),
        icon: <EyeOff className="h-4 w-4 text-purple-500" />,
        run: onToggleMediaMode,
      },
    ],
    [dark, mediaMode, onNavigate, onOpenLogs, onToggleDark, onToggleMediaMode, t]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return commands;
    return commands.filter(
      (c) => c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q)
    );
  }, [commands, query]);

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex items-start justify-center pt-[16vh] px-4">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.14 }}
            onClick={onClose}
            className="absolute inset-0 bg-black/40 backdrop-blur-sm"
          />
          <motion.div
            initial={{ opacity: 0, scale: 0.96, y: -8 }}
            animate={{ opacity: 1, scale: 1, y: 0 }}
            exit={{ opacity: 0, scale: 0.96, y: -6 }}
            transition={{ type: "spring", bounce: 0, duration: 0.22 }}
            className="apple-glass-modal relative z-10 w-full max-w-lg rounded-2xl shadow-2xl overflow-hidden"
          >
            <div className="flex items-center gap-2.5 px-4 py-3 border-b border-black/8 dark:border-white/10">
              <Search className="h-4 w-4 text-neutral-400 shrink-0" />
              <input
                autoFocus
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Escape") onClose();
                  if (e.key === "ArrowDown" && filtered.length > 0) {
                    e.preventDefault();
                    setActiveIndex((i) => (i + 1) % filtered.length);
                  }
                  if (e.key === "ArrowUp" && filtered.length > 0) {
                    e.preventDefault();
                    setActiveIndex((i) => (i - 1 + filtered.length) % filtered.length);
                  }
                  if (e.key === "Enter" && filtered[activeIndex]) {
                    filtered[activeIndex].run();
                    onClose();
                  }
                }}
                placeholder={t("palette.placeholder")}
                className="w-full bg-transparent text-[13.5px] outline-none text-neutral-900 dark:text-neutral-100 placeholder:text-neutral-400"
              />
              <kbd className="px-1.5 py-0.5 rounded-md bg-black/6 dark:bg-white/10 text-[10px] font-mono text-neutral-500">
                ESC
              </kbd>
            </div>
            <div className="max-h-72 overflow-y-auto p-1.5 space-y-0.5">
              {filtered.length === 0 ? (
                <div className="py-6 text-center text-[12px] text-neutral-400">
                  {t("palette.empty")}
                </div>
              ) : (
                filtered.map((cmd, idx) => (
                  <button
                    key={cmd.id}
                    type="button"
                    onClick={() => {
                      cmd.run();
                      onClose();
                    }}
                    className={`apple-pressable w-full flex items-center justify-between gap-3 px-3 py-2 rounded-xl text-left transition-colors ${
                      idx === activeIndex
                        ? "bg-blue-500/15"
                        : "hover:bg-blue-500/12"
                    }`}
                  >
                    <span className="flex items-center gap-2.5 text-[13px] font-medium text-neutral-800 dark:text-neutral-100">
                      {cmd.icon}
                      <span>{cmd.label}</span>
                    </span>
                    <span className="text-[11px] text-neutral-400">{cmd.hint}</span>
                  </button>
                ))
              )}
            </div>
          </motion.div>
        </div>
      )}
    </AnimatePresence>
  );
}
