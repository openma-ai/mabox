import type { ComponentType } from "react";
import {
  Code2Icon,
  FolderGit2Icon,
  GitMergeIcon,
  GitPullRequestIcon,
  PlayIcon,
  WorkflowIcon,
} from "lucide-react";
import { Link, NavLink, useLocation } from "react-router";
import { useQuery } from "@tanstack/react-query";

import { maboxGitApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";
import { useRepoScope } from "@/lib/repo-scope";
import { MaboxLogo } from "./MaboxLogo";

interface NavItem {
  to: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  end?: boolean;
  chord: string;
  count?: number;
}

export function AppSidebar() {
  const { pathname } = useLocation();
  const { t } = useI18n();
  const { settings } = useConnection();
  const { activeRepo, setActiveRepo } = useRepoScope();

  const mirrorsQuery = useQuery({
    queryKey: ["mirrors", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listMirrors(signal),
  });

  const changesQuery = useQuery({
    queryKey: ["changes", settings.endpoint, settings.demoMode],
    queryFn: ({ signal }) => maboxGitApi.listChanges(undefined, signal),
  });

  const mirrors = mirrorsQuery.data?.mirrors ?? [];
  const openChangesCount = (changesQuery.data?.changes ?? []).filter(
    (c) => c.status !== "merged" && c.status !== "abandoned",
  ).length;

  const navGroups: Array<{ label: string; items: NavItem[] }> = [
    {
      label: t.nav.forge,
      items: [
        { to: "/", label: t.nav.repos, icon: FolderGit2Icon, end: true, chord: "g r" },
        {
          to: "/changes",
          label: t.nav.changes,
          icon: GitPullRequestIcon,
          chord: "g m",
          count: openChangesCount || undefined,
        },
        { to: "/issues", label: t.nav.issues, icon: PlayIcon, chord: "g i" },
        { to: "/queue", label: t.nav.queue, icon: GitMergeIcon, chord: "g q" },
      ],
    },
    {
      label: t.nav.flywheel,
      items: [
        { to: "/trajectories", label: t.nav.trajectories, icon: WorkflowIcon, chord: "g t" },
        { to: "/refs", label: t.nav.refs, icon: Code2Icon, chord: "g b" },
      ],
    },
  ];

  return (
    <aside className="console-sidebar" aria-label="mabox git navigation">
      <div className="console-sidebar-tenant">
        <Link
          to="/"
          className="flex min-w-0 items-center gap-2 text-fg no-underline hover:opacity-90"
        >
          <MaboxLogo size={18} variant="badge" />
          <span className="flex items-baseline gap-1 text-[13px] font-semibold tracking-tight">
            <span className="font-mono">mabox</span>
            <span className="font-mono text-[11px] font-normal text-fg-subtle">/ git</span>
          </span>
        </Link>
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
                  {item.count !== undefined ? (
                    <span className="font-mono text-[11px] text-fg-subtle tabular-nums">
                      {item.count}
                    </span>
                  ) : (
                    <span className="font-mono text-[10px] text-fg-subtle/70">{item.chord}</span>
                  )}
                </NavLink>
              );
            })}
          </div>
        ))}

        {mirrors.length > 0 && (
          <div className="console-sidebar-group">
            <div className="console-sidebar-group-label">Repositories</div>
            {mirrors.map((m) => {
              const isSelected = activeRepo === m.repo_id;
              return (
                <button
                  key={m.repo_id}
                  type="button"
                  onClick={() => setActiveRepo(isSelected ? "" : m.repo_id)}
                  data-active={isSelected ? "true" : undefined}
                  className="console-sidebar-row cursor-pointer"
                >
                  <span data-sidebar-track="icon">
                    <span
                      className={
                        m.main_template_id ?? m.current_main_template_id
                          ? "size-1.5 rounded-full bg-success"
                          : "size-1.5 rounded-full bg-fg-subtle"
                      }
                    />
                  </span>
                  <span data-sidebar-track="label" className="font-mono text-[12px]">
                    {m.repo_id}
                  </span>
                  <span className="font-mono text-[10px] text-fg-subtle">{m.default_branch}</span>
                </button>
              );
            })}
          </div>
        )}
      </nav>

      <div className="console-sidebar-footer">
        <div className="flex items-center justify-between px-1 text-[11px] text-fg-subtle">
          <span className="font-mono">⌘\ sidebar</span>
          <span className="font-mono">⌘K jump</span>
        </div>
      </div>
    </aside>
  );
}
