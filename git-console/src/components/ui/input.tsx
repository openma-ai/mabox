import * as React from "react";
import { cn } from "@/lib/utils";

export function Input({ className, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      className={cn(
        "h-[var(--control-h)] w-full rounded-md border border-border-strong bg-bg-sidebar px-2.5 text-sm text-fg placeholder:text-fg-subtle focus:border-fg/50 focus:outline-none disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}

export function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return (
    <textarea
      className={cn(
        "w-full rounded-md border border-border-strong bg-bg-sidebar p-2.5 text-sm text-fg placeholder:text-fg-subtle focus:border-fg/50 focus:outline-none disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}

export function SelectInput({ className, ...props }: React.ComponentProps<"select">) {
  return (
    <select
      className={cn(
        "h-[var(--control-h)] w-full rounded-md border border-border-strong bg-bg-sidebar px-2.5 text-sm text-fg focus:border-fg/50 focus:outline-none disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}

export function Field({
  label,
  hint,
  children,
  className,
}: {
  label: string;
  hint?: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("space-y-1.5", className)}>
      <label className="block text-xs font-medium text-fg">{label}</label>
      {children}
      {hint && <p className="text-[11px] text-fg-subtle">{hint}</p>}
    </div>
  );
}
