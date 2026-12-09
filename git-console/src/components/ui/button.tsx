import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { Loader2Icon } from "lucide-react";

import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center rounded-md border border-transparent bg-clip-padding text-sm font-medium whitespace-nowrap transition-all outline-none select-none cursor-pointer focus-visible:border-border-strong focus-visible:ring-1 focus-visible:ring-fg/15 active:translate-y-px disabled:pointer-events-none disabled:opacity-45 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-3.5",
  {
    variants: {
      variant: {
        default: "bg-brand text-brand-fg hover:bg-brand-hover",
        outline:
          "border-[var(--pill-border)] bg-[var(--pill-bg)] text-fg hover:border-[var(--pill-hover-border)] hover:bg-[var(--pill-hover-bg)]",
        secondary:
          "bg-bg-surface text-fg border border-border hover:bg-[var(--pill-hover-bg)] hover:border-border-strong",
        ghost: "text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg",
        destructive:
          "bg-danger-subtle text-danger border border-danger/25 hover:bg-danger/20",
        success:
          "bg-success-subtle text-success border border-success/25 hover:bg-success/20",
      },
      size: {
        default: "h-[var(--control-h)] gap-1.5 px-2.5",
        xs: "h-6 gap-1 rounded px-2 text-xs [&_svg:not([class*='size-'])]:size-3",
        sm: "h-7 gap-1.5 rounded-md px-2.5 text-sm",
        lg: "h-9 gap-2 px-3.5 text-sm",
        icon: "size-[var(--control-h)]",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

export interface ButtonProps
  extends React.ComponentProps<"button">,
    VariantProps<typeof buttonVariants> {
  loading?: boolean;
  loadingLabel?: React.ReactNode;
}

export function Button({
  className,
  variant = "default",
  size = "default",
  loading = false,
  loadingLabel,
  disabled,
  children,
  ...props
}: ButtonProps) {
  return (
    <button
      data-slot="button"
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      className={cn(buttonVariants({ variant, size, className }))}
      {...props}
    >
      {loading ? (
        <>
          <Loader2Icon className="size-3.5 animate-spin" />
          {loadingLabel ?? children}
        </>
      ) : (
        children
      )}
    </button>
  );
}
