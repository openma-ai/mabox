import { useState, type ComponentType } from "react";
import {
  DatabaseIcon,
  GitBranchIcon,
  GitMergeIcon,
  GitPullRequestIcon,
  LanguagesIcon,
  MoonIcon,
  PlayIcon,
  SearchIcon,
  Settings2Icon,
  SparklesIcon,
  SunIcon,
  WorkflowIcon,
} from "lucide-react";
import { NavLink, useLocation } from "react-router";
import { useQuery } from "@tanstack/react-query";

import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";
import { getTheme, toggleTheme, type Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { openCommandPalette } from "./CommandPalette";
import { MaboxLogo } from "./MaboxLogo";

interface NavItem {
  to: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  end?: boolean;
  chord: string;
}

export function AppSidebar() {
  const { pathname } = useLocation();
  const { t, locale, setLocale } = useI18n();
  const { settings, setConfigOpen } = useConnection();
  const [theme, setTheme] = useState<Theme>(getTheme);

  const healthQuery = useQuery({
    queryKey: ["healthz", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.getHealthz(signal),
    refetchInterval:
      !settings.demoMode && settings.pollIntervalMs > 0
        ? Math.max(settings.pollIntervalMs * 2, 10_000)
        : false,
  });

  const isHealthy = settings.demoMode || healthQuery.data?.status === "ok";

  const navGroups: Array<{ label: string; items: NavItem[] }> = [
    {
      label: t.nav.forge,
      items: [
        { to: "/", label: t.nav.repos, icon: GitBranchIcon, end: true, chord: "g r" },
        { to: "/changes", label: t.nav.changes, icon: GitPullRequestIcon, chord: "g m" },
        { to: "/issues", label: t.nav.issues, icon: PlayIcon, chord: "g i" },
        { to: "/queue", label: t.nav.queue, icon: GitMergeIcon, chord: "g q" },
      ],
    },
    {
      label: t.nav.flywheel,
      items: [
        { to: "/trajectories", label: t.nav.trajectories, icon: WorkflowIcon, chord: "g t" },
        { to: "/refs", label: t.nav.refs, icon: DatabaseIcon, chord: "g b" },
      ],
    },
  ];

  return (
    <aside className="console-sidebar" aria-label="mabox git navigation">
      <div className="console-sidebar-tenant">
        <button
          type="button"
          onClick={() => setConfigOpen(true)}
          className="console-sidebar-row console-sidebar-tenant-trigger cursor-pointer"
          aria-label="Open connection settings"
        >
          <span data-sidebar-track="icon">
            <MaboxLogo size={20} variant="badge" />
          </span>
          <span data-sidebar-track="label" className="flex items-center gap-1.5 font-medium text-fg">
            <span className="font-mono tracking-tight">mabox</span>
            <span className="rounded border border-[var(--border-chrome)] bg-bg-surface px-1 py-0.2 font-mono text-[10px] text-fg-muted">
              git
            </span>
          </span>
          <span
            className={cn(
              "size-1.5 rounded-full",
              settings.demoMode ? "bg-info" : isHealthy ? "bg-success" : "bg-danger",
            )}
          />
        </button>

        <button
          type="button"
          onClick={openCommandPalette}
          className="console-sidebar-search cursor-pointer"
          title="Command palette (⌘K)"
          aria-label="Command palette"
        >
          <SearchIcon className="size-3.5" />
        </button>
      </div>

      <nav className="console-sidebar-nav">
        {navGroups.map((group) => (
          <div key={group.label} className="console-sidebar-group">
            <div className="console-sidebar-group-label">{group.label}</div>
            {group.items.map((item) => {
              const Icon = item.icon;
              const active = item.end
                ? pathname === item.to
                : pathname === item.to || pathname.startsWith(`${item.to}/`);
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  data-active={active ? "true" : undefined}
                  className="console-sidebar-row"
                >
                  <span data-sidebar-track="icon">
                    <Icon className="size-3.5" />
                  </span>
                  <span data-sidebar-track="label">{item.label}</span>
                  <span className="font-mono text-[10px] text-fg-subtle">{item.chord}</span>
                </NavLink>
              );
            })}
          </div>
        ))}
      </nav>

      <div className="console-sidebar-footer space-y-0.5">
        <button
          type="button"
          onClick={() => setConfigOpen(true)}
          className="console-sidebar-row cursor-pointer"
        >
          <span data-sidebar-track="icon">
            {settings.demoMode ? (
              <SparklesIcon className="size-3.5 text-info" />
            ) : (
              <Settings2Icon className="size-3.5" />
            )}
          </span>
          <span data-sidebar-track="label">
            {settings.demoMode
              ? t.common.demoMode
              : isHealthy
                ? t.common.connected
                : t.common.disconnected}
          </span>
          <span className="font-mono text-[10px] text-fg-subtle">
            {settings.demoMode ? "SEED" : settings.endpoint ? "URL" : "PROXY"}
          </span>
        </button>

        <div className="grid grid-cols-2 gap-1 pt-1">
          <button
            type="button"
            onClick={() => setTheme(toggleTheme())}
            className="flex h-7 items-center justify-center gap-1.5 rounded-md border border-[var(--border-chrome)] bg-bg-surface text-[11px] text-fg-muted hover:text-fg cursor-pointer"
            aria-label="Toggle theme"
          >
            {theme === "dark" ? <MoonIcon className="size-3" /> : <SunIcon className="size-3" />}
            {theme === "dark" ? "Dark" : "Light"}
          </button>
          <button
            type="button"
            onClick={() => setLocale(locale === "en" ? "zh-CN" : "en")}
            className="flex h-7 items-center justify-center gap-1.5 rounded-md border border-[var(--border-chrome)] bg-bg-surface text-[11px] text-fg-muted hover:text-fg cursor-pointer"
            aria-label="Switch language"
          >
            <LanguagesIcon className="size-3" />
            {locale === "en" ? "EN" : "中文"}
          </button>
        </div>
      </div>
    </aside>
  );
}
