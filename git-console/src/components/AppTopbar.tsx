import { Link, useLocation } from "react-router";
import { ChevronRightIcon, SparklesIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";
import { openCommandPalette } from "./CommandPalette";

export function AppTopbar() {
  const { pathname } = useLocation();
  const { t } = useI18n();
  const { settings, updateSettings, setConfigOpen } = useConnection();

  const segments = pathname.split("/").filter(Boolean);
  const labelMap: Record<string, string> = {
    changes: t.nav.changes,
    issues: t.nav.issues,
    queue: t.nav.queue,
    trajectories: t.nav.trajectories,
    refs: t.nav.refs,
  };

  return (
    <div className="flex min-w-0 flex-1 items-center justify-between gap-3">
      <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-xs">
        <Link to="/" className="font-mono font-medium text-fg-muted hover:text-fg">
          mabox git
        </Link>
        {segments.length === 0 ? (
          <>
            <ChevronRightIcon className="size-3 text-fg-subtle" />
            <span className="truncate font-medium text-fg">{t.nav.repos}</span>
          </>
        ) : (
          segments.map((seg, idx) => {
            const href = `/${segments.slice(0, idx + 1).join("/")}`;
            const label = labelMap[seg] ?? decodeURIComponent(seg);
            const isLast = idx === segments.length - 1;
            return (
              <span key={href} className="flex min-w-0 items-center gap-1.5">
                <ChevronRightIcon className="size-3 shrink-0 text-fg-subtle" />
                {isLast ? (
                  <span className="truncate font-medium text-fg">{label}</span>
                ) : (
                  <Link to={href} className="truncate text-fg-muted hover:text-fg">
                    {label}
                  </Link>
                )}
              </span>
            );
          })
        )}
      </nav>

      <div className="flex shrink-0 items-center gap-2">
        {settings.demoMode && (
          <Button
            size="xs"
            variant="outline"
            onClick={() => updateSettings({ demoMode: false })}
            className="border-info/30 bg-info-subtle text-info"
          >
            <SparklesIcon className="size-3" />
            {t.common.demoMode}
          </Button>
        )}
        <button
          type="button"
          onClick={openCommandPalette}
          className="hidden sm:inline-flex h-6 items-center gap-1.5 rounded border border-[var(--border-chrome)] bg-bg-sidebar px-2 font-mono text-[11px] text-fg-subtle hover:border-border-strong hover:text-fg cursor-pointer"
        >
          <span>⌘K</span>
        </button>
        <Button size="xs" variant="outline" onClick={() => setConfigOpen(true)}>
          {t.common.connection}
        </Button>
      </div>
    </div>
  );
}
