import { useState, type ReactNode } from "react";
import { CheckIcon, CopyIcon } from "lucide-react";
import { toast } from "sonner";

import { cn } from "@/lib/utils";
import { MaboxLogo } from "./MaboxLogo";

export function DashboardLayout({
  intro,
  kpis,
  secondary,
  children,
  className,
}: {
  intro: ReactNode;
  kpis: ReactNode;
  secondary?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("console-dashboard-layout", className)} data-testid="dashboard-layout">
      <div className="console-dashboard-intro">{intro}</div>
      <div className="console-kpi-row">{kpis}</div>
      {secondary && <div className="console-dashboard-secondary">{secondary}</div>}
      <div className="console-activity-grid">{children}</div>
    </div>
  );
}

export function ConsolePanel({
  title,
  description,
  action,
  children,
  className,
  contentClassName,
}: {
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
  contentClassName?: string;
}) {
  return (
    <section className={cn("console-panel", className)}>
      <header className="console-panel-header">
        <div className="min-w-0">
          <h2 className="console-panel-title">{title}</h2>
          {description && <p className="console-panel-description">{description}</p>}
        </div>
        {action && <div className="console-panel-action">{action}</div>}
      </header>
      <div className={cn("console-panel-content", contentClassName)}>{children}</div>
    </section>
  );
}

export function KpiCard({
  label,
  value,
  sub,
  onClick,
}: {
  label: string;
  value: number | string | undefined;
  sub?: ReactNode;
  onClick?: () => void;
}) {
  const displayValue = value ?? "–";
  const Tag = onClick ? "button" : "div";
  return (
    <Tag
      type={onClick ? "button" : undefined}
      className={cn("console-kpi-card", onClick && "cursor-pointer")}
      onClick={onClick}
    >
      <div className="flex items-baseline justify-between gap-2">
        <span className="console-kpi-value">{displayValue}</span>
        {sub && <span className="font-mono text-xs text-fg-subtle">{sub}</span>}
      </div>
      <span className="console-kpi-label">{label}</span>
    </Tag>
  );
}

export function Page({
  header,
  children,
  className = "",
  layout = "single",
  rail,
}: {
  children: ReactNode;
  header?: ReactNode;
  className?: string;
  layout?: "single" | "rail";
  rail?: ReactNode;
}) {
  return (
    <>
      {header}
      <div className={cn(`console-detail-layout console-detail-layout--${layout}`, className)}>
        <div className="console-detail-body">{children}</div>
        {layout === "rail" && <aside className="console-detail-rail">{rail}</aside>}
      </div>
    </>
  );
}

export function EmptyState({
  title,
  body,
  action,
  icon,
  size = "md",
  className,
}: {
  title: string;
  body?: ReactNode;
  action?: ReactNode;
  icon?: ReactNode;
  size?: "sm" | "md" | "lg";
  className?: string;
}) {
  const pad = size === "sm" ? "py-6 px-4" : size === "lg" ? "py-14 px-8" : "py-10 px-6";
  return (
    <div
      className={cn(
        "rounded-[var(--console-radius-row)] border border-[var(--border-chrome)] bg-bg-sidebar/50 text-center",
        pad,
        className,
      )}
    >
      <div className="mb-3 flex justify-center text-fg-subtle">
        {icon ?? <MaboxLogo size={size === "lg" ? 32 : 24} variant="badge" />}
      </div>
      <p className="text-sm font-medium text-fg">{title}</p>
      {body && <div className="mt-1.5 text-xs text-fg-muted">{body}</div>}
      {action && <div className="mt-4 inline-flex">{action}</div>}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn("skeleton-pulse rounded bg-fg/10", className)} />;
}

export function Field({
  label,
  hint,
  required,
  children,
  className,
}: {
  label: string;
  hint?: string;
  required?: boolean;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={cn("block space-y-1.5", className)}>
      <span className="flex items-center gap-1 text-xs font-medium text-fg-muted">
        {label}
        {required && <span className="text-danger">*</span>}
      </span>
      {children}
      {hint && <span className="block text-[11px] text-fg-subtle">{hint}</span>}
    </label>
  );
}

export function CopyChip({
  value,
  display,
  className,
}: {
  value: string;
  display?: string;
  className?: string;
}) {
  const [copied, setCopied] = useState(false);

  const onCopy = async (e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      toast.success("Copied to clipboard");
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      toast.error("Copy failed");
    }
  };

  return (
    <button
      type="button"
      onClick={(e) => void onCopy(e)}
      title={`Copy ${value}`}
      className={cn(
        "inline-flex max-w-full items-center gap-1.5 rounded border border-transparent px-1 py-0.5 font-mono text-xs text-fg-muted transition-colors hover:border-[var(--border-chrome)] hover:bg-bg-surface hover:text-fg cursor-pointer",
        className,
      )}
    >
      <span className="truncate">{display ?? value}</span>
      {copied ? (
        <CheckIcon className="size-3 shrink-0 text-success" />
      ) : (
        <CopyIcon className="size-3 shrink-0 opacity-60" />
      )}
    </button>
  );
}

export function MeterBar({
  pct,
  tone = "default",
  className,
}: {
  pct: number;
  tone?: "default" | "success" | "warning" | "danger" | "info";
  className?: string;
}) {
  const clamped = Math.max(0, Math.min(100, Number.isFinite(pct) ? pct : 0));
  const color =
    tone === "danger"
      ? "bg-danger"
      : tone === "warning"
        ? "bg-warning"
        : tone === "success"
          ? "bg-success"
          : tone === "info"
            ? "bg-info"
            : clamped >= 90
              ? "bg-danger"
              : clamped >= 75
                ? "bg-warning"
                : "bg-fg/80";

  return (
    <div className={cn("console-meter-track", className)}>
      <div className={cn("console-meter-fill", color)} style={{ width: `${clamped}%` }} />
    </div>
  );
}
