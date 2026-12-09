import { useEffect, useState } from "react";
import { Command } from "cmdk";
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
  WorkflowIcon,
} from "lucide-react";
import { useNavigate } from "react-router";

import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";
import { toggleTheme } from "@/lib/theme";

const OPEN_EVENT = "mabox-git:open-command-palette";

export function openCommandPalette() {
  window.dispatchEvent(new CustomEvent(OPEN_EVENT));
}

export function CommandPalette() {
  const [open, setOpen] = useState(false);
  const navigate = useNavigate();
  const { t, locale, setLocale } = useI18n();
  const { settings, updateSettings, setConfigOpen } = useConnection();

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
        event.preventDefault();
        setOpen((prev) => !prev);
      }
    };
    const onOpen = () => setOpen(true);
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener(OPEN_EVENT, onOpen);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener(OPEN_EVENT, onOpen);
    };
  }, []);

  const go = (path: string) => {
    setOpen(false);
    navigate(path);
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent className="max-w-lg overflow-hidden p-0">
        <DialogTitle className="sr-only">{t.command.title}</DialogTitle>
        <Command className="flex flex-col bg-bg-elevated text-fg">
          <div className="flex items-center gap-2 border-b border-[var(--border-chrome)] px-3.5 py-2.5">
            <SearchIcon className="size-4 text-fg-subtle" />
            <Command.Input
              placeholder={t.command.placeholder}
              className="w-full bg-transparent text-sm text-fg placeholder:text-fg-subtle focus:outline-none"
            />
          </div>

          <Command.List className="max-h-80 overflow-y-auto p-1.5">
            <Command.Empty className="py-6 text-center text-xs text-fg-subtle">
              No matching commands
            </Command.Empty>

            <Command.Group
              heading={t.command.navigate}
              className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-fg-subtle"
            >
              {[
                { label: t.nav.repos, path: "/", chord: "g r", icon: GitBranchIcon },
                { label: t.nav.changes, path: "/changes", chord: "g m", icon: GitPullRequestIcon },
                { label: t.nav.issues, path: "/issues", chord: "g i", icon: PlayIcon },
                { label: t.nav.queue, path: "/queue", chord: "g q", icon: GitMergeIcon },
                { label: t.nav.trajectories, path: "/trajectories", chord: "g t", icon: WorkflowIcon },
                { label: t.nav.refs, path: "/refs", chord: "g b", icon: DatabaseIcon },
              ].map((item) => {
                const Icon = item.icon;
                return (
                  <Command.Item
                    key={item.path}
                    onSelect={() => go(item.path)}
                    className="flex items-center justify-between rounded-md px-2.5 py-2 text-sm text-fg-muted aria-selected:bg-[var(--surface-row-selected)] aria-selected:text-fg cursor-pointer"
                  >
                    <span className="flex items-center gap-2">
                      <Icon className="size-3.5" />
                      {item.label}
                    </span>
                    <kbd className="rounded border border-[var(--border-chrome)] bg-bg-sidebar px-1.5 py-0.5 font-mono text-[10px] text-fg-subtle">
                      {item.chord}
                    </kbd>
                  </Command.Item>
                );
              })}
            </Command.Group>

            <Command.Group
              heading={t.command.actions}
              className="mt-1 [&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-fg-subtle"
            >
              <Command.Item
                onSelect={() => {
                  updateSettings({ demoMode: !settings.demoMode });
                  setOpen(false);
                }}
                className="flex items-center gap-2 rounded-md px-2.5 py-2 text-sm text-fg-muted aria-selected:bg-[var(--surface-row-selected)] aria-selected:text-fg cursor-pointer"
              >
                <SparklesIcon className="size-3.5" />
                {settings.demoMode ? "Switch to Live Server" : "Enable Live Demo / Seed Preview Mode"}
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  setOpen(false);
                  setConfigOpen(true);
                }}
                className="flex items-center gap-2 rounded-md px-2.5 py-2 text-sm text-fg-muted aria-selected:bg-[var(--surface-row-selected)] aria-selected:text-fg cursor-pointer"
              >
                <Settings2Icon className="size-3.5" />
                {t.common.connection}
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  toggleTheme();
                  setOpen(false);
                }}
                className="flex items-center gap-2 rounded-md px-2.5 py-2 text-sm text-fg-muted aria-selected:bg-[var(--surface-row-selected)] aria-selected:text-fg cursor-pointer"
              >
                <MoonIcon className="size-3.5" />
                Toggle Obsidian Dark / Light theme
              </Command.Item>
              <Command.Item
                onSelect={() => {
                  setLocale(locale === "en" ? "zh-CN" : "en");
                  setOpen(false);
                }}
                className="flex items-center gap-2 rounded-md px-2.5 py-2 text-sm text-fg-muted aria-selected:bg-[var(--surface-row-selected)] aria-selected:text-fg cursor-pointer"
              >
                <LanguagesIcon className="size-3.5" />
                Switch language ({locale === "en" ? "中文" : "English"})
              </Command.Item>
            </Command.Group>
          </Command.List>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
