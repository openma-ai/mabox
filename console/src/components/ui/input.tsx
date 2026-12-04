import * as React from "react";
import { cn } from "@/lib/utils";

export function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  return (
    <input
      type={type}
      data-slot="input"
      className={cn(
        "flex h-[var(--control-h)] w-full min-w-0 rounded-md border border-[var(--pill-border)] bg-bg-sidebar px-2.5 text-sm text-fg placeholder:text-fg-subtle transition-colors outline-none focus:border-border-strong focus:bg-bg disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}

export function Textarea({ className, ...props }: React.ComponentProps<"textarea">) {
  return (
    <textarea
      data-slot="textarea"
      className={cn(
        "flex min-h-20 w-full min-w-0 rounded-md border border-[var(--pill-border)] bg-bg-sidebar px-2.5 py-2 text-sm text-fg placeholder:text-fg-subtle transition-colors outline-none focus:border-border-strong focus:bg-bg disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    />
  );
}

export function SelectInput({ className, children, ...props }: React.ComponentProps<"select">) {
  return (
    <select
      data-slot="select"
      className={cn(
        "flex h-[var(--control-h)] w-full min-w-0 rounded-md border border-[var(--pill-border)] bg-bg-sidebar px-2 text-sm text-fg transition-colors outline-none focus:border-border-strong focus:bg-bg disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      {...props}
    >
      {children}
    </select>
  );
}
