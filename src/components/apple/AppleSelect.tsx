import React from "react";
import { Check, ChevronDown } from "lucide-react";
import { AppleDropdown } from "./AppleDropdown";

export interface AppleSelectOption {
  value: string;
  label: string;
  icon?: React.ReactNode;
}

interface AppleSelectProps {
  value: string;
  onChange: (value: string) => void;
  options: AppleSelectOption[];
  placeholder?: string;
  className?: string;
  align?: "left" | "right";
  disabled?: boolean;
}

export function AppleSelect({
  value,
  onChange,
  options,
  placeholder = "Selecionar...",
  className = "",
  align = "left",
  disabled = false,
}: AppleSelectProps) {
  const current = options.find((o) => o.value === value);

  if (disabled) {
    return (
      <button
        type="button"
        disabled
        className={`apple-card px-3 py-2 rounded-xl text-[12px] font-medium flex items-center justify-between gap-2 min-w-[160px] text-neutral-800 dark:text-neutral-100 opacity-50 cursor-not-allowed ${className}`}
      >
        <span className="flex items-center gap-1.5 truncate">
          {current?.icon}
          <span className="truncate">{current?.label ?? placeholder}</span>
        </span>
        <ChevronDown className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
      </button>
    );
  }

  return (
    <AppleDropdown
      align={align}
      trigger={
        <button
          type="button"
          className={`apple-card apple-pressable px-3 py-2 rounded-xl text-[12px] font-medium flex items-center justify-between gap-2 min-w-[160px] text-neutral-800 dark:text-neutral-100 ${className}`}
        >
          <span className="flex items-center gap-1.5 truncate">
            {current?.icon}
            <span className="truncate">{current?.label ?? placeholder}</span>
          </span>
          <ChevronDown className="h-3.5 w-3.5 text-neutral-400 shrink-0" />
        </button>
      }
      items={options.map((opt) => ({
        id: opt.value,
        label: opt.label,
        icon:
          opt.value === value ? (
            <Check className="h-3.5 w-3.5 text-blue-500" />
          ) : (
            opt.icon ?? <span className="w-3.5 h-3.5 inline-block" />
          ),
        onSelect: () => onChange(opt.value),
      }))}
    />
  );
}
