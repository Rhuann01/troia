import React, { useEffect, useRef } from "react";
import { createPortal } from "react-dom";
import { AnimatePresence, motion } from "motion/react";

export interface ContextMenuItem {
  id: string;
  label: string;
  icon?: React.ReactNode;
  danger?: boolean;
  onSelect: () => void;
}

interface AppleContextMenuProps {
  open: boolean;
  x: number;
  y: number;
  header?: string;
  items: ContextMenuItem[];
  onClose: () => void;
}

export function AppleContextMenu({
  open,
  x,
  y,
  header,
  items,
  onClose,
}: AppleContextMenuProps) {
  const menuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    window.addEventListener("scroll", onClose, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", onClose, true);
    };
  }, [open, onClose]);

  const menuWidth = 220;
  const menuHeight = items.length * 34 + (header ? 32 : 12);
  const clampedX = Math.min(x, Math.max(12, window.innerWidth - menuWidth - 12));
  const clampedY = Math.min(y, Math.max(12, window.innerHeight - menuHeight - 12));

  if (typeof document === "undefined") return null;

  return createPortal(
    <AnimatePresence>
      {open && (
        <div
          ref={menuRef}
          style={{
            position: "fixed",
            left: clampedX,
            top: clampedY,
            zIndex: 9999,
          }}
        >
          <motion.div
            initial={{ opacity: 0, scale: 0.94 }}
            animate={{ opacity: 1, scale: 1 }}
            exit={{ opacity: 0, scale: 0.95 }}
            transition={{ type: "spring", bounce: 0, duration: 0.18 }}
            style={{ transformOrigin: "top left" }}
            className="apple-glass-popover min-w-[215px] rounded-2xl p-1.5 shadow-2xl"
          >
            {header && (
              <div className="px-2.5 py-1 text-[11px] font-semibold text-neutral-400 dark:text-neutral-500 border-b border-black/6 dark:border-white/8 mb-1">
                {header}
              </div>
            )}
            {items.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onClose();
                  item.onSelect();
                }}
                className={`apple-pressable w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-xl text-[12.5px] font-medium text-left transition-colors ${
                  item.danger
                    ? "text-rose-600 dark:text-rose-400 hover:bg-rose-500/12"
                    : "text-neutral-800 dark:text-neutral-100 hover:bg-blue-500/12 hover:text-blue-600 dark:hover:text-blue-400"
                }`}
              >
                {item.icon && <span className="shrink-0 opacity-85">{item.icon}</span>}
                <span className="truncate">{item.label}</span>
              </button>
            ))}
          </motion.div>
        </div>
      )}
    </AnimatePresence>,
    document.body
  );
}
