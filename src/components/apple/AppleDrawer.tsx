import React, { useEffect } from "react";
import { AnimatePresence, motion } from "motion/react";
import { X } from "lucide-react";

interface AppleDrawerProps {
  open: boolean;
  onClose: () => void;
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}

export function AppleDrawer({
  open,
  onClose,
  title,
  subtitle,
  children,
}: AppleDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  return (
    <AnimatePresence>
      {open && (
        <div className="fixed inset-0 z-50 flex justify-end">
          <motion.div
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            exit={{ opacity: 0 }}
            transition={{ duration: 0.22 }}
            onClick={onClose}
            className="fixed inset-0 bg-black/24 dark:bg-black/50 backdrop-blur-[2px]"
          />

          {/* Symmetric right enter & exit path */}
          <motion.aside
            initial={{ x: "100%" }}
            animate={{ x: 0 }}
            exit={{ x: "100%" }}
            transition={{ type: "spring", bounce: 0, duration: 0.36 }}
            className="apple-glass-popover relative z-10 w-full max-w-xl h-full flex flex-col rounded-l-3xl overflow-hidden"
          >
            <div className="px-6 py-5 border-b border-black/8 dark:border-white/10 flex items-start justify-between gap-4">
              <div className="min-w-0">
                <h2 className="apple-title text-base font-semibold text-neutral-900 dark:text-neutral-50 truncate">
                  {title}
                </h2>
                {subtitle && (
                  <p className="text-[12px] text-neutral-500 dark:text-neutral-400 mt-0.5 truncate">
                    {subtitle}
                  </p>
                )}
              </div>
              <button
                type="button"
                onClick={onClose}
                className="apple-pressable rounded-full p-1.5 text-neutral-500 hover:text-neutral-800 dark:hover:text-neutral-100 bg-black/5 dark:bg-white/10 shrink-0"
                aria-label="Fechar painel"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto p-6">{children}</div>
          </motion.aside>
        </div>
      )}
    </AnimatePresence>
  );
}
