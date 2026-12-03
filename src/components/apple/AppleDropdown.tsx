import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { AnimatePresence, motion } from "motion/react";

export interface DropdownItem {
  id: string;
  label: string;
  icon?: React.ReactNode;
  danger?: boolean;
  onSelect: () => void;
}

interface AppleDropdownProps {
  trigger: React.ReactNode;
  items: DropdownItem[];
  align?: "left" | "right";
}

export function AppleDropdown({
  trigger,
  items,
  align = "right",
}: AppleDropdownProps) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLDivElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const [coords, setCoords] = useState<{
    top?: number;
    bottom?: number;
    left?: number;
    right?: number;
    openUp: boolean;
  }>({ top: 0, left: 0, openUp: false });

  useLayoutEffect(() => {
    if (!open || !triggerRef.current) return;
    const rect = triggerRef.current.getBoundingClientRect();
    const estimatedHeight = items.length * 36 + 16;
    const openUp = rect.bottom + estimatedHeight + 12 > window.innerHeight;

    setCoords({
      top: openUp ? undefined : rect.bottom + 6,
      bottom: openUp ? window.innerHeight - rect.top + 6 : undefined,
      left: align === "left" ? Math.max(8, rect.left) : undefined,
      right: align === "right" ? Math.max(8, window.innerWidth - rect.right) : undefined,
      openUp,
    });
  }, [open, align, items.length]);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: PointerEvent) => {
      const t = e.target as Node;
      if (
        triggerRef.current &&
        !triggerRef.current.contains(t) &&
        (!menuRef.current || !menuRef.current.contains(t))
      ) {
        setOpen(false);
      }
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    const onScroll = () => setOpen(false);
    window.addEventListener("pointerdown", onPointerDown);
    window.addEventListener("keydown", onKey);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      window.removeEventListener("pointerdown", onPointerDown);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [open]);

  return (
    <div ref={triggerRef} className="relative inline-block">
      <div
        onClick={() => setOpen((v) => !v)}
        className="apple-pressable inline-flex cursor-pointer"
      >
        {trigger}
      </div>

      {typeof document !== "undefined" &&
        createPortal(
          <AnimatePresence>
            {open && (
              <div
                ref={menuRef}
                style={{
                  position: "fixed",
                  top: coords.top,
                  bottom: coords.bottom,
                  left: coords.left,
                  right: coords.right,
                  zIndex: 100,
                }}
              >
                <motion.div
                  initial={{
                    opacity: 0,
                    scale: 0.93,
                    y: coords.openUp ? 4 : -4,
                    filter: "blur(6px)",
                  }}
                  animate={{ opacity: 1, scale: 1, y: 0, filter: "blur(0px)" }}
                  exit={{
                    opacity: 0,
                    scale: 0.94,
                    y: coords.openUp ? 4 : -4,
                    filter: "blur(4px)",
                  }}
                  transition={{ type: "spring", bounce: 0, duration: 0.24 }}
                  style={{
                    transformOrigin: `${coords.openUp ? "bottom" : "top"} ${
                      align === "right" ? "right" : "left"
                    }`,
                  }}
                  className="apple-glass-popover w-max min-w-48 rounded-2xl p-1.5"
                >
                  {items.map((item) => (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => {
                        setOpen(false);
                        item.onSelect();
                      }}
                      className={`apple-pressable w-full flex items-center gap-2.5 px-3 py-1.5 rounded-xl text-[13px] font-medium text-left whitespace-nowrap transition-colors ${
                        item.danger
                          ? "text-rose-600 dark:text-rose-400 hover:bg-rose-500/12"
                          : "text-neutral-800 dark:text-neutral-100 hover:bg-blue-500/14 hover:text-blue-600 dark:hover:text-blue-400"
                      }`}
                    >
                      {item.icon && <span className="shrink-0 opacity-80">{item.icon}</span>}
                      <span>{item.label}</span>
                    </button>
                  ))}
                </motion.div>
              </div>
            )}
          </AnimatePresence>,
          document.body
        )}
    </div>
  );
}
