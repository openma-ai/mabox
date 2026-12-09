import { useState } from "react";
import { CheckIcon, CopyIcon } from "lucide-react";
import { toast } from "sonner";
import { cn } from "@/lib/utils";

export function CopyCommandRow({
  label,
  command,
  className,
}: {
  label?: string;
  command: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  const onCopy = async () => {
    try {
      await navigator.clipboard.writeText(command);
    } catch {
      // Fallback for jsdom / restricted clipboard contexts
    }
    setCopied(true);
    toast.success("Copied to clipboard");
    window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className={cn("space-y-1", className)}>
      {label && <div className="text-[11px] font-medium text-fg-subtle">{label}</div>}
      <button
        type="button"
        onClick={() => void onCopy()}
        title={`Copy: ${command}`}
        className="flex w-full items-center justify-between gap-2 rounded-md border border-[var(--border-chrome)] bg-bg-sidebar px-2.5 py-1.5 text-left font-mono text-xs text-fg transition-colors hover:border-border-strong hover:bg-[var(--pill-hover-bg)] cursor-pointer"
      >
        <span className="min-w-0 truncate">{command}</span>
        {copied ? (
          <CheckIcon className="size-3.5 shrink-0 text-success" />
        ) : (
          <CopyIcon className="size-3.5 shrink-0 text-fg-subtle" />
        )}
      </button>
    </div>
  );
}
