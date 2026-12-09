import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import {
  ChevronRightIcon,
  MoonIcon,
  SearchIcon,
  Settings2Icon,
  SunIcon,
} from "lucide-react";
import { Link, useLocation } from "react-router";

import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import { getTheme, toggleTheme, type Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { openCommandPalette } from "./CommandPalette";

export function AppTopbar() {
  const { pathname } = useLocation();
  const { t, locale, setLocale } = useI18n();
  const { settings, setConfigOpen } = useConnection();
  const { activeRepo, setActiveRepo } = useRepoScope();
  const [theme, setTheme] = useState<Theme>(getTheme);

  const healthQuery = useQuery({
    queryKey: ["healthz", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getHealthz(signal),
    refetchInterval:
      !settings.demoMode && settings.pollIntervalMs > 0
        ? Math.max(settings.pollIntervalMs * 2, 10_000)
        : false,
  });

  const mirrorsQuery = useQuery({
    queryKey: ["mirrors", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listMirrors(signal),
  });

  const mirrors = mirrorsQuery.data?.mirrors ?? [];
  const isHealthy = settings.demoMode || healthQuery.data?.status === "ok";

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
      {/* Left: Repo switcher + crisp breadcrumb */}
      <div className="flex min-w-0 items-center gap-2">
        <select
          aria-label="Workspace repository switcher"
          value={activeRepo}
          onChange={(e) => setActiveRepo(e.target.value)}
          className="h-6 max-w-[176px] truncate rounded border border-transparent bg-transparent px-1.5 font-mono text-[12px] font-medium text-fg hover:border-[var(--border)] hover:bg-bg-surface focus:border-[var(--border-strong)] focus:outline-none cursor-pointer"
        >
          <option value="">All repos</option>
          {mirrors.map((m) => (
            <option key={m.repo_id} value={m.repo_id}>
              {m.owner} / {m.repo}
            </option>
          ))}
        </select>

        <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1 text-[12px]">
          {segments.length === 0 ? (
            <>
              <ChevronRightIcon className="size-3 shrink-0 text-fg-subtle" />
              <span className="truncate font-medium text-fg-muted">{t.nav.repos}</span>
            </>
          ) : (
            segments.map((seg, idx) => {
              const href = `/${segments.slice(0, idx + 1).join("/")}`;
              const label =
                labelMap[seg] ??
                (seg.startsWith("chg-") ? seg.slice(0, 12) : decodeURIComponent(seg));
              const isLast = idx === segments.length - 1;
              return (
                <span key={href} className="flex min-w-0 items-center gap-1">
                  <ChevronRightIcon className="size-3 shrink-0 text-fg-subtle" />
                  {isLast ? (
                    <span className="truncate font-medium text-fg">{label}</span>
                  ) : (
                    <Link
                      to={href}
                      className="truncate text-fg-muted no-underline hover:text-fg"
                    >
                      {label}
                    </Link>
                  )}
                </span>
              );
            })
          )}
        </nav>
      </div>

      {/* Right: compact ⌘K trigger, single status indicator, theme, language, connection */}
      <div className="flex shrink-0 items-center gap-1.5">
        <button
          type="button"
          onClick={openCommandPalette}
          className="hidden sm:inline-flex h-6 items-center gap-2 rounded-md border border-[var(--border)] bg-bg-surface px-2 text-[11.5px] text-fg-subtle hover:border-[var(--border-strong)] hover:text-fg cursor-pointer transition-colors"
          aria-label="Open command palette"
        >
          <SearchIcon className="size-3" />
          <span>{t.common.search}</span>
          <kbd className="font-mono text-[10px] text-fg-subtle">⌘K</kbd>
        </button>

        <button
          type="button"
          onClick={() => setConfigOpen(true)}
          className="inline-flex h-6 items-center gap-1.5 rounded-md px-2 text-[11.5px] text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer transition-colors"
          title={t.common.connection}
        >
          <span
            className={cn(
              "size-1.5 rounded-full",
              settings.demoMode ? "bg-info" : isHealthy ? "bg-success" : "bg-danger",
            )}
          />
          <span>
            {settings.demoMode
              ? t.common.demoShort
              : isHealthy
                ? t.common.connected
                : t.common.disconnected}
          </span>
        </button>

        <div className="mx-0.5 h-3.5 w-px bg-[var(--border-chrome)]" aria-hidden="true" />

        <button
          type="button"
          onClick={() => setTheme(toggleTheme())}
          className="inline-flex size-6 items-center justify-center rounded-md text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer transition-colors"
          aria-label="Toggle theme"
          title={theme === "dark" ? "Switch to light mode" : "Switch to dark mode"}
        >
          {theme === "dark" ? <SunIcon className="size-3.5" /> : <MoonIcon className="size-3.5" />}
        </button>

        <button
          type="button"
          onClick={() => setLocale(locale === "en" ? "zh-CN" : "en")}
          className="inline-flex h-6 items-center justify-center rounded-md px-1.5 font-mono text-[11px] text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer transition-colors"
          aria-label="Switch language"
          title="Switch language"
        >
          {locale === "en" ? "EN" : "中"}
        </button>

        <button
          type="button"
          onClick={() => setConfigOpen(true)}
          className="inline-flex size-6 items-center justify-center rounded-md text-fg-muted hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer transition-colors"
          aria-label={t.common.connection}
          title={t.common.connection}
        >
          <Settings2Icon className="size-3.5" />
        </button>
      </div>
    </div>
  );
}
