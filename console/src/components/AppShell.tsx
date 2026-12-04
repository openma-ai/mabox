import { useEffect, useMemo, useState } from "react";
import { Outlet, useLocation, useNavigate } from "react-router";
import { useQueryClient } from "@tanstack/react-query";

import { TooltipProvider } from "@/components/ui/overlays";
import { MaboxApiError } from "@/lib/api";
import { useConnection } from "@/lib/connection";
import { useChordKeybinding, type ChordBinding } from "@/lib/useChordKeybinding";
import { AppTopbar } from "./AppBreadcrumb";
import { AppSidebar } from "./AppSidebar";
import { CommandPalette } from "./CommandPalette";
import { ConnectionDialog } from "./ConnectionDialog";
import { ConsoleShell } from "./ConsoleShell";

export interface AppOutletContext {
  pageHeaderSlot: HTMLDivElement | null;
}

const ROUTE_CHORDS: Record<string, string> = {
  "/": "d",
  "/sandboxes": "s",
  "/templates": "t",
  "/profiles": "p",
  "/checkpoints": "c",
  "/volumes": "v",
  "/nodes": "n",
  "/releases": "r",
  "/operations": "o",
  "/usage": "u",
  "/api-keys": "k",
};

export function AppShell() {
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const { setAuthRequired } = useConnection();
  const [pageHeaderSlot, setPageHeaderSlot] = useState<HTMLDivElement | null>(null);
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const cache = queryClient.getQueryCache();
    return cache.subscribe((event) => {
      if (event.type === "updated" && event.query.state.error instanceof MaboxApiError) {
        if (event.query.state.error.status === 401) {
          setAuthRequired(true);
        }
      }
    });
  }, [queryClient, setAuthRequired]);

  const chordBindings = useMemo<ChordBinding[]>(
    () =>
      Object.entries(ROUTE_CHORDS).map(([path, key]) => ({
        prefix: "g",
        key,
        handler: () => navigate(path),
        label: path,
      })),
    [navigate],
  );
  useChordKeybinding(chordBindings);

  const outletContext = useMemo<AppOutletContext>(() => ({ pageHeaderSlot }), [pageHeaderSlot]);

  return (
    <TooltipProvider delayDuration={250}>
      <CommandPalette />
      <ConnectionDialog />
      <ConsoleShell
        sidebar={<AppSidebar />}
        topbar={<AppTopbar />}
        pageHeaderSlotRef={setPageHeaderSlot}
        pageHeaderScrolled={scrolled}
      >
        <main
          key={pathname}
          className="console-route-main"
          onScroll={(e) => setScrolled(e.currentTarget.scrollTop > 0)}
        >
          <Outlet context={outletContext} />
        </main>
      </ConsoleShell>
    </TooltipProvider>
  );
}
