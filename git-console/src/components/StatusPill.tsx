import { cn } from "@/lib/utils";

type Tone = "success" | "warning" | "danger" | "info" | "neutral";

const TONE_STYLES: Record<Tone, { pill: string; dot: string }> = {
  success: {
    pill: "bg-success-subtle text-success border border-success/20",
    dot: "bg-success",
  },
  warning: {
    pill: "bg-warning-subtle text-warning border border-warning/20",
    dot: "bg-warning",
  },
  danger: {
    pill: "bg-danger-subtle text-danger border border-danger/20",
    dot: "bg-danger",
  },
  info: {
    pill: "bg-info-subtle text-info border border-info/20",
    dot: "bg-info",
  },
  neutral: {
    pill: "bg-bg-surface text-fg-muted border border-border",
    dot: "bg-fg-subtle",
  },
};

function resolveTone(status: string): { tone: Tone; pulse: boolean } {
  const s = status.toLowerCase();
  if (
    ["ready", "merged", "clean", "verified", "selected", "passed", "bidirectional", "ok", "opt-in"].includes(s)
  ) {
    return { tone: "success", pulse: false };
  }
  if (["verifying", "queued", "running", "pending", "suspect_failed"].includes(s)) {
    return { tone: "warning", pulse: s === "running" || s === "verifying" };
  }
  if (["pull_only", "virtual", "l0 isolate", "l2 gvisor", "l3 microvm", "isolate"].includes(s)) {
    return { tone: "info", pulse: false };
  }
  if (["conflicted", "failed", "evicted", "opt-out", "error", "cancelled"].includes(s)) {
    return { tone: "danger", pulse: false };
  }
  return { tone: "neutral", pulse: false };
}

export function StatusPill({
  status,
  label,
  tone: explicitTone,
  className,
}: {
  status: string;
  label?: string;
  tone?: Tone;
  className?: string;
}) {
  const resolved = resolveTone(status);
  const style = TONE_STYLES[explicitTone ?? resolved.tone];
  const display = label ?? status.replace(/_/g, " ");
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-medium leading-4 whitespace-nowrap",
        style.pill,
        className,
      )}
    >
      <span
        className={cn(
          "size-1.5 rounded-full shrink-0",
          style.dot,
          resolved.pulse && "animate-pulse",
        )}
      />
      {display}
    </span>
  );
}

export function TagPill({
  children,
  mono = false,
  className,
}: {
  children: React.ReactNode;
  mono?: boolean;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded border border-[var(--border-chrome)] bg-bg-sidebar px-1.5 py-0.5 text-[11px] text-fg-muted whitespace-nowrap",
        mono && "font-mono",
        className,
      )}
    >
      {children}
    </span>
  );
}
