import { CheckIcon, ChevronDownIcon, XIcon } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/overlays";
import { cn } from "@/lib/utils";

export function SelectFilterChip({
  label,
  value,
  options,
  onChange,
}: {
  label: string;
  value: string;
  options: Array<{ value: string; label: string; count?: number }>;
  onChange: (next: string) => void;
}) {
  const active = value !== "";
  const selectedLabel = options.find((o) => o.value === value)?.label;

  return (
    <Popover>
      <div className="console-filter-chip" data-active={active || undefined}>
        <PopoverTrigger asChild>
          <button
            type="button"
            className="console-filter-chip-trigger inline-flex items-center cursor-pointer"
          >
            <span className="font-medium">{label}</span>
            {selectedLabel && (
              <>
                <span className="text-fg-subtle">:</span>
                <span className="console-filter-chip-value" title={selectedLabel}>
                  {selectedLabel}
                </span>
              </>
            )}
            {!active && <ChevronDownIcon className="size-3.5 opacity-60" />}
          </button>
        </PopoverTrigger>
        {active && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onChange("");
            }}
            className="console-filter-chip-clear inline-flex items-center justify-center cursor-pointer"
            aria-label={`Clear ${label} filter`}
          >
            <XIcon className="size-3" />
          </button>
        )}
      </div>
      <PopoverContent align="start" className="w-48 p-1">
        <button
          type="button"
          onClick={() => onChange("")}
          className={cn(
            "flex w-full items-center justify-between rounded-md px-2 py-1.5 text-sm hover:bg-[var(--pill-hover-bg)] cursor-pointer",
            value === "" ? "text-fg font-medium" : "text-fg-muted",
          )}
        >
          <span>All</span>
          {value === "" && <CheckIcon className="size-3.5 text-fg" />}
        </button>
        {options.map((opt) => (
          <button
            key={opt.value}
            type="button"
            onClick={() => onChange(opt.value)}
            className={cn(
              "flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-sm hover:bg-[var(--pill-hover-bg)] cursor-pointer",
              value === opt.value ? "text-fg font-medium" : "text-fg-muted",
            )}
          >
            <span className="truncate">{opt.label}</span>
            <span className="inline-flex items-center gap-1.5">
              {opt.count !== undefined && (
                <span className="font-mono text-[11px] text-fg-subtle">{opt.count}</span>
              )}
              {value === opt.value && <CheckIcon className="size-3.5 text-fg" />}
            </span>
          </button>
        ))}
      </PopoverContent>
    </Popover>
  );
}
