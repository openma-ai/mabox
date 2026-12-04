import { useEffect, useState, type ComponentType } from "react";
import { useLocation, useNavigate } from "react-router";
import { useQuery } from "@tanstack/react-query";
import {
  ActivityIcon,
  BoxIcon,
  CameraIcon,
  CpuIcon,
  GaugeIcon,
  HardDriveIcon,
  KeyRoundIcon,
  LayersIcon,
  LayoutGridIcon,
  RocketIcon,
  SearchIcon,
  ServerIcon,
  Settings2Icon,
} from "lucide-react";
import { Command as CommandPrimitive } from "cmdk";

import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";

export const COMMAND_PALETTE_OPEN_EVENT = "mabox:command-palette";

export function openCommandPalette() {
  window.dispatchEvent(new Event(COMMAND_PALETTE_OPEN_EVENT));
}

interface NavCommand {
  label: string;
  to: string;
  icon: ComponentType<{ className?: string }>;
  aliases?: string;
  chord?: string;
}

const RECENT_KEY = "mabox-cmd-recent";

function readRecent(): string[] {
  try {
    const val = JSON.parse(localStorage.getItem(RECENT_KEY) ?? "[]");
    return Array.isArray(val) ? val.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

export function CommandPalette() {
  const [open, setOpen] = useState(false);
  const [recent, setRecent] = useState<string[]>(readRecent);
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const { t } = useI18n();
  const { settings, setConfigOpen } = useConnection();

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    staleTime: 30_000,
  });
  const tenantStoreEnabled = versionQuery.data?.tenant_store_enabled !== false;

  const commands: NavCommand[] = [
    { label: t.nav.dashboard, to: "/", icon: LayoutGridIcon, aliases: "home overview kpi", chord: "g d" },
    { label: t.nav.sandboxes, to: "/sandboxes", icon: BoxIcon, aliases: "vm microvm firecracker exec", chord: "g s" },
    { label: t.nav.templates, to: "/templates", icon: LayersIcon, aliases: "oci image build golden snapshot", chord: "g t" },
    { label: t.nav.profiles, to: "/profiles", icon: CpuIcon, aliases: "trimming uffd balloon", chord: "g p" },
    { label: t.nav.checkpoints, to: "/checkpoints", icon: CameraIcon, aliases: "snapshots restore fork", chord: "g c" },
    { label: t.nav.volumes, to: "/volumes", icon: HardDriveIcon, aliases: "disk storage ext4 persistent", chord: "g v" },
    { label: t.nav.nodes, to: "/nodes", icon: ServerIcon, aliases: "workers fleet capacity cordon drain defrag rebalance edges", chord: "g n" },
    { label: t.nav.releases, to: "/releases", icon: RocketIcon, aliases: "rollouts canary surge drain slo", chord: "g r" },
    { label: t.nav.operations, to: "/operations", icon: ActivityIcon, aliases: "audit events logs history", chord: "g o" },
    { label: t.nav.usage, to: "/usage", icon: GaugeIcon, aliases: "metering billing quotas egress", chord: "g u" },
    ...(tenantStoreEnabled
      ? [{ label: t.nav.apiKeys, to: "/api-keys", icon: KeyRoundIcon, aliases: "tokens auth rbac", chord: "g k" }]
      : []),
  ];

  const remember = (path: string) => {
    setRecent((prev) => {
      const next = [path, ...prev.filter((p) => p !== path)].slice(0, 4);
      try {
        localStorage.setItem(RECENT_KEY, JSON.stringify(next));
      } catch {
        // ignore
      }
      return next;
    });
  };

  useEffect(() => {
    const hit = commands.find((c) =>
      c.to === "/" ? pathname === "/" : pathname === c.to || pathname.startsWith(`${c.to}/`),
    );
    if (hit) remember(hit.to);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pathname]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((v) => !v);
      }
    };
    const onEvent = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener(COMMAND_PALETTE_OPEN_EVENT, onEvent);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener(COMMAND_PALETTE_OPEN_EVENT, onEvent);
    };
  }, []);

  const go = (to: string) => {
    remember(to);
    setOpen(false);
    navigate(to);
  };

  const recentCommands = recent
    .map((p) => commands.find((c) => c.to === p))
    .filter((c): c is NavCommand => Boolean(c));

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent showCloseButton={false} className="max-w-md p-0 overflow-hidden">
        <DialogTitle className="sr-only">{t.command.title}</DialogTitle>
        <DialogDescription className="sr-only">{t.command.description}</DialogDescription>
        <CommandPrimitive className="flex flex-col bg-popover text-popover-foreground">
          <div className="flex items-center gap-2 border-b border-[var(--border-chrome)] px-3.5">
            <SearchIcon className="size-4 shrink-0 text-fg-subtle" />
            <CommandPrimitive.Input
              placeholder={t.command.placeholder}
              className="h-11 w-full bg-transparent text-sm text-fg placeholder:text-fg-subtle outline-none"
            />
          </div>
          <CommandPrimitive.List className="max-h-80 overflow-y-auto p-1.5">
            <CommandPrimitive.Empty className="py-8 text-center text-xs text-fg-subtle">
              {t.common.noMatches}
            </CommandPrimitive.Empty>

            {recentCommands.length > 0 && (
              <CommandPrimitive.Group
                heading={t.command.recent}
                className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-fg-subtle"
              >
                {recentCommands.map((cmd) => (
                  <CommandPrimitive.Item
                    key={`recent:${cmd.to}`}
                    value={`recent ${cmd.label} ${cmd.aliases ?? ""}`}
                    onSelect={() => go(cmd.to)}
                    className="flex h-8 cursor-pointer items-center gap-2.5 rounded-md px-2 text-sm text-fg-muted aria-selected:bg-[var(--pill-hover-bg)] aria-selected:text-fg"
                  >
                    <cmd.icon className="size-3.5 opacity-70" />
                    <span className="flex-1 truncate">{cmd.label}</span>
                  </CommandPrimitive.Item>
                ))}
              </CommandPrimitive.Group>
            )}

            <CommandPrimitive.Group
              heading={t.command.navigate}
              className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-fg-subtle"
            >
              {commands.map((cmd) => (
                <CommandPrimitive.Item
                  key={cmd.to}
                  value={`${cmd.label} ${cmd.aliases ?? ""}`}
                  onSelect={() => go(cmd.to)}
                  className="flex h-8 cursor-pointer items-center gap-2.5 rounded-md px-2 text-sm text-fg-muted aria-selected:bg-[var(--pill-hover-bg)] aria-selected:text-fg"
                >
                  <cmd.icon className="size-3.5 opacity-70" />
                  <span className="flex-1 truncate">{cmd.label}</span>
                  {cmd.chord && (
                    <kbd className="rounded border border-[var(--border-chrome)] bg-bg-sidebar px-1.5 py-0.5 font-mono text-[10px] text-fg-subtle">
                      {cmd.chord}
                    </kbd>
                  )}
                </CommandPrimitive.Item>
              ))}
            </CommandPrimitive.Group>

            <CommandPrimitive.Group
              heading={t.command.actions}
              className="[&_[cmdk-group-heading]]:px-2 [&_[cmdk-group-heading]]:py-1.5 [&_[cmdk-group-heading]]:text-[11px] [&_[cmdk-group-heading]]:font-medium [&_[cmdk-group-heading]]:text-fg-subtle"
            >
              <CommandPrimitive.Item
                value="connection endpoint token auth settings"
                onSelect={() => {
                  setOpen(false);
                  setConfigOpen(true);
                }}
                className="flex h-8 cursor-pointer items-center gap-2.5 rounded-md px-2 text-sm text-fg-muted aria-selected:bg-[var(--pill-hover-bg)] aria-selected:text-fg"
              >
                <Settings2Icon className="size-3.5 opacity-70" />
                <span className="flex-1 truncate">{t.common.connection}</span>
              </CommandPrimitive.Item>
            </CommandPrimitive.Group>
          </CommandPrimitive.List>
        </CommandPrimitive>
      </DialogContent>
    </Dialog>
  );
}
