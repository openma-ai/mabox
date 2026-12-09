import { useMemo } from "react";
import { Outlet, useLocation, useNavigate } from "react-router";

import { RepoScopeProvider } from "@/lib/repo-scope";
import { useChordKeybinding, type ChordBinding } from "@/lib/useChordKeybinding";
import { AppSidebar } from "./AppSidebar";
import { AppTopbar } from "./AppTopbar";
import { CommandPalette } from "./CommandPalette";
import { ConnectionDialog } from "./ConnectionDialog";
import { ConsoleShell } from "./ConsoleShell";

const ROUTE_CHORDS: Record<string, string> = {
  "/": "r",
  "/changes": "m",
  "/issues": "i",
  "/queue": "q",
  "/trajectories": "t",
  "/refs": "b",
};

export function AppShell() {
  const { pathname } = useLocation();
  const navigate = useNavigate();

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

  return (
    <RepoScopeProvider>
      <CommandPalette />
      <ConnectionDialog />
      <ConsoleShell sidebar={<AppSidebar />} topbar={<AppTopbar />}>
        <main key={pathname} className="console-route-main">
          <Outlet />
        </main>
      </ConsoleShell>
    </RepoScopeProvider>
  );
}
