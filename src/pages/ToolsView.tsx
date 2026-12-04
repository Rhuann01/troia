import { CheckCircle2, CircleDashed, Cpu, Download, Loader2 } from "lucide-react";
import type { ToolStatus } from "../types";
import { useTroiaActivity } from "../components/apple/ActivityContext";
import { useI18n } from "../lib/i18n";

export function ToolsView({
  tools,
  onRefresh,
}: {
  tools: ToolStatus[];
  onRefresh: () => void;
}) {
  const { installingToolIds, startInstallTool } = useTroiaActivity();
  const { t: tr } = useI18n();

  return (
    <div className="space-y-5">
      <div>
        <h1 className="apple-display text-2xl font-bold text-neutral-900 dark:text-neutral-50">
          {tr("tools.title")}
        </h1>
        <p className="text-[13px] text-neutral-500 dark:text-neutral-400 mt-0.5">
          {tr("tools.subtitle")}
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3.5">
        {tools.map((t) => {
          const isInstalling = installingToolIds.has(t.id);
          return (
            <div key={t.id} className="apple-card rounded-2xl p-4 flex flex-col justify-between gap-3">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-blue-600 dark:text-blue-400">
                    {t.category}
                  </span>
                  {t.native_builtin ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-indigo-500/12 text-indigo-600 dark:text-indigo-400">
                      <Cpu className="h-3 w-3" />
                      {tr("tools.badge.native")}
                    </span>
                  ) : t.installed ? (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                      <CheckCircle2 className="h-3 w-3" />
                      {tr("tools.badge.installed")}
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium bg-neutral-500/12 text-neutral-500">
                      <CircleDashed className="h-3 w-3" />
                      {tr("tools.badge.notInstalled")}
                    </span>
                  )}
                </div>

                <h3 className="apple-title text-[15px] font-semibold text-neutral-900 dark:text-neutral-100 mt-1.5">
                  {t.name}
                </h3>
                <p className="text-[12px] text-neutral-500 dark:text-neutral-400 mt-1 leading-relaxed">
                  {t.description}
                </p>
              </div>

              {t.version ? (
                <div className="text-[11px] font-mono text-neutral-400 truncate pt-2 border-t border-black/5 dark:border-white/6">
                  {t.version}
                </div>
              ) : !t.native_builtin && !t.installed ? (
                <div className="pt-2 border-t border-black/5 dark:border-white/6">
                  <button
                    type="button"
                    disabled={isInstalling}
                    onClick={() => startInstallTool(t, onRefresh)}
                    className="apple-pressable w-full py-1.5 px-3 rounded-xl bg-black/5 dark:bg-white/8 hover:bg-blue-500/12 hover:text-blue-600 dark:hover:text-blue-400 disabled:opacity-60 text-[12px] font-medium flex items-center justify-center gap-1.5"
                  >
                    {isInstalling ? (
                      <>
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        {tr("tools.installing")}
                      </>
                    ) : (
                      <>
                        <Download className="h-3.5 w-3.5" />
                        {tr("tools.installLinux")}
                      </>
                    )}
                  </button>
                </div>
              ) : null}
            </div>
          );
        })}
      </div>
    </div>
  );
}
