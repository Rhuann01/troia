import { getCurrentWindow } from "@tauri-apps/api/window";
import { Minus, Plus, X } from "lucide-react";
import { useI18n } from "../../lib/i18n";

const isTauri = () =>
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export function Titlebar() {
  const { t } = useI18n();
  const handleClose = () => {
    if (isTauri()) getCurrentWindow().close();
  };

  const handleMinimize = () => {
    if (isTauri()) getCurrentWindow().minimize();
  };

  const handleMaximize = () => {
    if (isTauri()) getCurrentWindow().toggleMaximize();
  };

  return (
    <header
      data-tauri-drag-region
      onDoubleClick={handleMaximize}
      className="apple-glass-chrome h-10 shrink-0 px-3.5 flex items-center justify-between select-none z-30"
    >
      {/* macOS-style traffic lights on top-left */}
      <div className="group flex items-center gap-2">
        <button
          type="button"
          onClick={handleClose}
          aria-label={t("titlebar.close")}
          className="apple-pressable h-3 w-3 rounded-full bg-[#ff5f57] border border-black/15 flex items-center justify-center text-black/70"
        >
          <X className="h-2 w-2 opacity-0 group-hover:opacity-100 transition-opacity stroke-[2.5]" />
        </button>
        <button
          type="button"
          onClick={handleMinimize}
          aria-label={t("titlebar.minimize")}
          className="apple-pressable h-3 w-3 rounded-full bg-[#febc2e] border border-black/15 flex items-center justify-center text-black/70"
        >
          <Minus className="h-2 w-2 opacity-0 group-hover:opacity-100 transition-opacity stroke-[2.5]" />
        </button>
        <button
          type="button"
          onClick={handleMaximize}
          aria-label={t("titlebar.maximize")}
          className="apple-pressable h-3 w-3 rounded-full bg-[#28c840] border border-black/15 flex items-center justify-center text-black/70"
        >
          <Plus className="h-2 w-2 opacity-0 group-hover:opacity-100 transition-opacity stroke-[2.5]" />
        </button>
      </div>

      {/* Centered draggable title */}
      <div
        data-tauri-drag-region
        className="text-[12px] font-medium text-neutral-600 dark:text-neutral-300 tracking-tight pointer-events-none"
      >
        Troia · AppSec Studio
      </div>

      {/* Spacer for visual centering */}
      <div className="w-14" />
    </header>
  );
}
