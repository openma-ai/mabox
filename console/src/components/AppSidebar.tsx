import { useState, type ComponentType } from "react";
import {
  ActivityIcon,
  BoxIcon,
  CameraIcon,
  ChevronDownIcon,
  CpuIcon,
  GaugeIcon,
  HardDriveIcon,
  KeyRoundIcon,
  LanguagesIcon,
  LayersIcon,
  LayoutGridIcon,
  MoonIcon,
  RocketIcon,
  SearchIcon,
  ServerIcon,
  Settings2Icon,
  SunIcon,
  UsersIcon,
} from "lucide-react";
import { NavLink, useLocation } from "react-router";
import { useQuery } from "@tanstack/react-query";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/overlays";
import { useScrollFade } from "@/hooks/useScrollFade";
import { maboxApi } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useI18n } from "@/lib/i18n";
import { useTenantVisibility } from "@/lib/tenants";
import { getTheme, toggleTheme, type Theme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { openCommandPalette } from "./CommandPalette";
import { MaboxLogo } from "./MaboxLogo";

interface NavItem {
  to: string;
  label: string;
  icon: ComponentType<{ className?: string }>;
  end?: boolean;
  chord?: string;
}

interface NavGroup {
  label: string;
  items: NavItem[];
}

export function AppSidebar() {
  const navFade = useScrollFade<HTMLElement>();
  const { pathname } = useLocation();
  const { t, locale, setLocale } = useI18n();
  const { settings, updateSettings, setConfigOpen } = useConnection();
  const { showTenants, tenants } = useTenantVisibility();
  const [theme, setTheme] = useState<Theme>(getTheme);

  const healthQuery = useQuery({
    queryKey: ["healthz", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getHealthz(signal),
    refetchInterval: settings.pollIntervalMs > 0 ? Math.max(settings.pollIntervalMs * 2, 10_000) : false,
  });

  const versionQuery = useQuery({
    queryKey: ["version", settings.endpoint],
    queryFn: ({ signal }) => maboxApi.getVersion(signal),
    staleTime: 30_000,
  });

  const tenantStoreEnabled = versionQuery.data?.tenant_store_enabled !== false;

  const navGroups: NavGroup[] = [
    {
      label: t.nav.overview,
      items: [
        { to: "/", label: t.nav.dashboard, icon: LayoutGridIcon, end: true, chord: "g d" },
      ],
    },
    {
      label: t.nav.compute,
      items: [
        { to: "/sandboxes", label: t.nav.sandboxes, icon: BoxIcon, chord: "g s" },
        { to: "/templates", label: t.nav.templates, icon: LayersIcon, chord: "g t" },
        { to: "/profiles", label: t.nav.profiles, icon: CpuIcon, chord: "g p" },
      ],
    },
    {
      label: t.nav.storage,
      items: [
        { to: "/checkpoints", label: t.nav.checkpoints, icon: CameraIcon, chord: "g c" },
        { to: "/volumes", label: t.nav.volumes, icon: HardDriveIcon, chord: "g v" },
      ],
    },
    {
      label: t.nav.infrastructure,
      items: [
        { to: "/nodes", label: t.nav.nodes, icon: ServerIcon, chord: "g n" },
        { to: "/releases", label: t.nav.releases, icon: RocketIcon, chord: "g r" },
      ],
    },
    {
      label: t.nav.observability,
      items: [
        { to: "/operations", label: t.nav.operations, icon: ActivityIcon, chord: "g o" },
        { to: "/usage", label: t.nav.usage, icon: GaugeIcon, chord: "g u" },
        ...(tenantStoreEnabled
          ? [{ to: "/api-keys", label: t.nav.apiKeys, icon: KeyRoundIcon, chord: "g k" }]
          : []),
      ],
    },
  ];

  const isHealthy = healthQuery.data?.status === "ok";

  return (
    <aside className="console-sidebar" aria-label="Console navigation">
      <div className="console-sidebar-tenant">
        <DropdownMenu>
          <DropdownMenuTrigger asChild>
            <button
              type="button"
              className="console-sidebar-row console-sidebar-tenant-trigger cursor-pointer"
              aria-label="Switch tenant or cluster"
            >
              <span data-sidebar-track="icon">
                <MaboxLogo size={20} variant="badge" />
              </span>
              <span data-sidebar-track="label" className="flex items-center gap-1.5 font-medium text-fg">
                <span className="font-mono tracking-tight">mabox</span>
                {showTenants && settings.tenant && (
                  <span className="truncate font-mono text-[11px] text-fg-subtle">
                    /{settings.tenant}
                  </span>
                )}
              </span>
              <ChevronDownIcon className="size-3.5 text-fg-subtle" />
            </button>
          </DropdownMenuTrigger>
          <DropdownMenuContent align="start" className="w-56">
            {showTenants && (
              <>
                <DropdownMenuLabel>{t.common.tenant}</DropdownMenuLabel>
                <DropdownMenuItem onSelect={() => updateSettings({ tenant: "" })}>
                  <span
                    className={cn(
                      "size-1.5 rounded-full",
                      settings.tenant === "" ? "bg-fg" : "bg-transparent",
                    )}
                  />
                  <span className="flex-1 truncate">{t.common.allTenants}</span>
                </DropdownMenuItem>
                {tenants.map((tenant) => (
                  <DropdownMenuItem
                    key={tenant}
                    onSelect={() => updateSettings({ tenant })}
                  >
                    <span
                      className={cn(
                        "size-1.5 rounded-full",
                        settings.tenant === tenant ? "bg-fg" : "bg-transparent",
                      )}
                    />
                    <span className="flex-1 truncate font-mono text-xs">{tenant}</span>
                  </DropdownMenuItem>
                ))}
                <DropdownMenuSeparator />
              </>
            )}
            <DropdownMenuItem
              onSelect={() =>
                updateSettings({ tenantMode: showTenants ? "off" : "on" })
              }
            >
              <UsersIcon className="size-3.5 text-fg-muted" />
              <span>{showTenants ? t.common.multiTenantHide : t.common.multiTenantShow}</span>
            </DropdownMenuItem>
            <DropdownMenuItem onSelect={() => setConfigOpen(true)}>
              <Settings2Icon className="size-3.5 text-fg-muted" />
              <span>{t.common.connection}…</span>
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>

        <Button
          variant="ghost"
          type="button"
          className="console-sidebar-search"
          aria-label={t.command.title}
          title="Command palette (⌘K)"
          onClick={openCommandPalette}
        >
          <SearchIcon className="size-3.5" aria-hidden="true" />
        </Button>
      </div>

      <nav
        ref={navFade.ref}
        className={cn("console-sidebar-nav console-scroll-fade", navFade.className)}
        aria-label="Primary"
      >
        {navGroups.map((group, idx) => (
          <section className="console-sidebar-group" key={group.label}>
            {idx > 0 && (
              <div className="console-sidebar-group-label" data-sidebar-track="label">
                {group.label}
              </div>
            )}
            {group.items.map((item) => {
              const active = item.end
                ? pathname === item.to
                : pathname === item.to || pathname.startsWith(`${item.to}/`);
              return (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.end}
                  className="console-sidebar-row"
                  data-active={active || undefined}
                  aria-current={active ? "page" : undefined}
                >
                  <span data-sidebar-track="icon">
                    <item.icon className="size-3.5" />
                  </span>
                  <span data-sidebar-track="label">{item.label}</span>
                </NavLink>
              );
            })}
          </section>
        ))}
      </nav>

      <footer className="console-sidebar-footer space-y-1">
        <button
          type="button"
          onClick={() => setConfigOpen(true)}
          className="console-sidebar-row cursor-pointer"
        >
          <span data-sidebar-track="icon">
            <span
              className={cn(
                "size-2 rounded-full",
                isHealthy ? "bg-success" : "bg-danger",
              )}
            />
          </span>
          <span data-sidebar-track="label" className="font-mono text-[11px]">
            {settings.endpoint || "local / proxy"}
          </span>
          <Settings2Icon className="size-3 text-fg-subtle" />
        </button>

        <div className="flex items-center gap-1 px-1 pt-0.5">
          <button
            type="button"
            onClick={() => setTheme(toggleTheme())}
            className="flex flex-1 items-center justify-center gap-1.5 rounded-md py-1 text-[11px] text-fg-muted transition-colors hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer"
            title="Toggle theme"
          >
            {theme === "dark" ? <MoonIcon className="size-3" /> : <SunIcon className="size-3" />}
            <span>{theme === "dark" ? "Obsidian" : "Light"}</span>
          </button>
          <button
            type="button"
            onClick={() => setLocale(locale === "en" ? "zh-CN" : "en")}
            className="flex flex-1 items-center justify-center gap-1.5 rounded-md py-1 text-[11px] text-fg-muted transition-colors hover:bg-[var(--surface-row-hover)] hover:text-fg cursor-pointer"
            title="Switch language"
          >
            <LanguagesIcon className="size-3" />
            <span>{locale === "en" ? "中文" : "EN"}</span>
          </button>
        </div>
      </footer>
    </aside>
  );
}
