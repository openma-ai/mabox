import { cn } from "@/lib/utils";

type Tone = "success" | "warning" | "danger" | "info" | "purple" | "neutral";

const TONE_TEXT: Record<Tone, { text: string; dot: string }> = {
  success: { text: "text-success", dot: "bg-success" },
  warning: { text: "text-warning", dot: "bg-warning" },
  danger: { text: "text-danger", dot: "bg-danger" },
  info: { text: "text-info", dot: "bg-info" },
  purple: { text: "text-purple", dot: "bg-purple" },
  neutral: { text: "text-fg-muted", dot: "bg-fg-subtle" },
};

function resolveTone(status: string): { tone: Tone; pulse: boolean } {
  const s = status.toLowerCase();
  if (["merged"].includes(s)) return { tone: "purple", pulse: false };
  if (
    ["ready", "clean", "verified", "selected", "passed", "bidirectional", "ok", "opt-in", "warm"].includes(
      s,
    )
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

/**
 * Restrained Linear-style inline status indicator: dot + clean text (no heavy pill border!).
 */
export function StatusDot({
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
  const style = TONE_TEXT[explicitTone ?? resolved.tone];
  const display = label ?? status.replace(/_/g, " ");
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 text-[12px] leading-4 whitespace-nowrap",
        style.text,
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

/** Backwards-compatible subtle indicator (replaces old noisy bordered StatusPill) */
export function StatusPill(props: {
  status: string;
  label?: string;
  tone?: Tone;
  className?: string;
}) {
  return <StatusDot {...props} />;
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
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] text-fg-muted bg-bg-surface whitespace-nowrap",
        mono && "font-mono",
        className,
      )}
    >
      {children}
    </span>
  );
}
