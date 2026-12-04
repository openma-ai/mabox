import type { ReactElement, ReactNode } from "react";
import { ContextMenu as ContextMenuPrimitive } from "radix-ui";
import { cn } from "@/lib/utils";

export interface RowAction {
  label: ReactNode;
  icon?: ReactNode;
  onSelect: () => void;
  destructive?: boolean;
  disabled?: boolean;
}

export function RowContextMenu({
  actions,
  children,
}: {
  actions: RowAction[];
  children: ReactElement;
}) {
  if (actions.length === 0) return children;

  const items: Array<RowAction | "separator"> = [];
  let sawSafe = false;
  let sawSep = false;
  for (const action of actions) {
    if (action.destructive && sawSafe && !sawSep) {
      items.push("separator");
      sawSep = true;
    }
    items.push(action);
    if (!action.destructive) sawSafe = true;
  }

  return (
    <ContextMenuPrimitive.Root>
      <ContextMenuPrimitive.Trigger asChild>{children}</ContextMenuPrimitive.Trigger>
      <ContextMenuPrimitive.Portal>
        <ContextMenuPrimitive.Content
          className="z-50 min-w-44 overflow-hidden rounded-[var(--console-radius-popover)] border border-[var(--border-chrome)] bg-popover p-1 text-popover-foreground shadow-[var(--shadow-popover)]"
          collisionPadding={8}
        >
          {items.map((item, idx) =>
            item === "separator" ? (
              <ContextMenuPrimitive.Separator
                key={`sep-${idx}`}
                className="-mx-1 my-1 h-px bg-[var(--border-chrome)]"
              />
            ) : (
              <ContextMenuPrimitive.Item
                key={idx}
                disabled={item.disabled}
                onSelect={item.onSelect}
                className={cn(
                  "relative flex h-[var(--menu-action-row-h)] cursor-pointer select-none items-center gap-2 rounded-[var(--console-radius-md)] px-2 text-sm outline-none data-[highlighted]:bg-[var(--pill-hover-bg)] data-[highlighted]:text-fg data-[disabled]:pointer-events-none data-[disabled]:opacity-45 [&_svg]:size-3.5 [&_svg]:shrink-0",
                  item.destructive &&
                    "text-danger data-[highlighted]:bg-danger-subtle data-[highlighted]:text-danger",
                )}
              >
                {item.icon}
                {item.label}
              </ContextMenuPrimitive.Item>
            ),
          )}
        </ContextMenuPrimitive.Content>
      </ContextMenuPrimitive.Portal>
    </ContextMenuPrimitive.Root>
  );
}
